// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 与 peer 建立底层连接的模块。
//!
//! 本模块的核心是 [`Transport`] trait。它把入站监听和出站拨号都表示为异步
//! stream/future，使 TCP、memory transport、proxy protocol、Noise 和 handshake
//! 等步骤可以逐层组合。[`TransportExt`] 提供组合器，用来在已有 transport
//! 之上追加协议升级或适配逻辑。
//!
//! [`Transport`]: crate::transport::Transport
//! [`TransportExt`]: crate::transport::TransportExt

use aptos_types::{network_address::NetworkAddress, PeerId};
use futures::{future::Future, stream::Stream};
use serde::{Deserialize, Serialize};
use std::fmt;

pub mod and_then;
pub mod boxed;
#[cfg(any(test, feature = "testing", feature = "fuzzing"))]
pub mod memory;
pub mod proxy_protocol;
pub mod tcp;

/// 连接建立的方向。
#[derive(Clone, Copy, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub enum ConnectionOrigin {
    /// `Inbound` 表示本节点是这条连接的监听方。
    Inbound,
    /// `Outbound` 表示本节点主动拨号建立了这条连接。
    Outbound,
}

impl ConnectionOrigin {
    pub fn as_str(self) -> &'static str {
        match self {
            ConnectionOrigin::Inbound => "inbound",
            ConnectionOrigin::Outbound => "outbound",
        }
    }
}

impl fmt::Debug for ConnectionOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl fmt::Display for ConnectionOrigin {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// `Transport` 负责和远端 peer 建立连接。
///
/// 连接可以通过 [`listen_on`](Transport::listen_on) 被动接入，也可以通过
/// [`dial`](Transport::dial) 主动发起。被动接入的一侧通常称为 listener，
/// 主动发起的一侧称为 dialer。
///
/// `Transport` 只负责产出底层连接；额外协议可通过 [`TransportExt`] 组合器继续
/// 叠加。每一层升级都以 future 表示，因此 `poll` 只推进状态机并注册 waker，
/// 不应阻塞运行它的 Tokio runtime。
pub trait Transport {
    /// 连接建立完成后的输出。
    ///
    /// 通常是一个类似 socket 的读写流，也可能是经过 Noise、handshake 等升级后的
    /// 包装类型。
    type Output;

    /// 建立连接过程中可能产生的错误类型。
    type Error: ::std::error::Error + Send + Sync + 'static;

    /// 入站连接 future 及其 dialer 地址组成的 stream。
    ///
    /// 底层 transport 接收到连接时应产出一个条目。条目中的
    /// [`Inbound`](Transport::Inbound) future 会在所有协议升级完成后解析为
    /// [`Output`](Transport::Output)，从而避免 listener 在握手期间停止接收下一条连接。
    type Listener: Stream<Item = Result<(Self::Inbound, NetworkAddress), Self::Error>>
        + Send
        + Unpin;

    /// 从 [`Listener`](Transport::Listener) stream 取得的入站连接 future。
    ///
    /// 连接被 accept 后可能还要执行异步后处理，例如协议升级协商。这个 future
    /// 封装后处理生命周期；完成后产出连接建立流程的最终 [`Output`](Transport::Output)。
    type Inbound: Future<Output = Result<Self::Output, Self::Error>> + Send;

    /// 由 [`dial`](Transport::dial) 返回的出站连接 future。
    type Outbound: Future<Output = Result<Self::Output, Self::Error>> + Send;

    /// 在给定 [`NetworkAddress`] 上监听，并返回入站连接 stream。
    ///
    /// 返回的 [`NetworkAddress`] 是实际监听地址，用来反映 OS 分配端口等情况
    /// （例如监听端口 0 时）。
    fn listen_on(
        &self,
        addr: NetworkAddress,
    ) -> Result<(Self::Listener, NetworkAddress), Self::Error>
    where
        Self: Sized;

    /// 拨号给定 [`NetworkAddress`]，返回一个待完成的出站连接 future。
    fn dial(&self, peer_id: PeerId, addr: NetworkAddress) -> Result<Self::Outbound, Self::Error>
    where
        Self: Sized;
}

impl<T: ?Sized> TransportExt for T where T: Transport {}

/// 为 [`Transport`] 提供便捷组合器的扩展 trait。
///
/// 通过这些组合器可以在已有 [`Transport`] 之上叠加协议或适配逻辑。例如先把原始
/// TCP 连接升级为安全传输，再执行版本 handshake。每个方法都会返回新的
/// [`Transport`]，其连接建立流程按调用顺序串联，所以升级顺序会影响最终语义。
pub trait TransportExt: Transport {
    /// 将 [`Transport`] 转成类型擦除后的 boxed transport。
    fn boxed(self) -> boxed::BoxedTransport<Self::Output, Self::Error>
    where
        Self: Sized + Send + 'static,
        Self::Listener: Send + 'static,
        Self::Inbound: Send + 'static,
        Self::Outbound: Send + 'static,
    {
        boxed::BoxedTransport::new(self)
    }

    /// 对该 transport 创建的每条连接应用一个返回异步结果的函数。
    ///
    /// 这可用于临时协议升级，也可用于处理或适配前一层升级的输出。传入函数会收到
    /// 已有 transport 的输出、连接地址以及 [`ConnectionOrigin`]，以便区分入站和
    /// 出站连接路径。
    fn and_then<F, Fut, O>(self, f: F) -> and_then::AndThen<Self, F>
    where
        Self: Sized,
        F: FnOnce(Self::Output, NetworkAddress, ConnectionOrigin) -> Fut + Clone,
        // 暂时要求前后两层使用相同错误类型。
        // TODO 不再要求错误类型完全相同。
        Fut: Future<Output = Result<O, Self::Error>>,
    {
        and_then::AndThen::new(self, f)
    }
}
