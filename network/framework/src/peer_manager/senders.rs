// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PeerManager sender 是应用和内部 actor 访问 PeerManager 的轻量封装。clone sender 只复制
//! channel 发送端，适合多个协议组件共享；请求只有进入 PeerManager 队列后才算被本地网络栈
//! 接收，DirectSend 不承诺远端送达，RPC 还必须等待响应 oneshot 或超时。

use crate::{
    peer::DisconnectReason,
    peer_manager::{types::PeerManagerRequest, ConnectionRequest, PeerManagerError},
    protocols::{
        direct_send::Message,
        rpc::{error::RpcError, OutboundRpcRequest},
    },
    ProtocolId,
};
use aptos_channels::{self, aptos_channel};
use aptos_types::{network_address::NetworkAddress, PeerId};
use bytes::Bytes;
use futures::channel::oneshot;
use std::time::Duration;

/// PeerManager 请求发送端的便捷封装，便于应用发起通信并等待响应。
#[derive(Clone, Debug)]
pub struct PeerManagerRequestSender {
    inner: aptos_channel::Sender<(PeerId, ProtocolId), PeerManagerRequest>,
}

/// PeerManager 连接请求发送端的便捷封装，便于应用发起拨号/断连并等待响应。
#[derive(Clone, Debug)]
pub struct ConnectionRequestSender {
    inner: aptos_channel::Sender<PeerId, ConnectionRequest>,
}

impl PeerManagerRequestSender {
    /// 用原始 aptos_channel sender 构造 PeerManagerRequestSender。
    pub fn new(inner: aptos_channel::Sender<(PeerId, ProtocolId), PeerManagerRequest>) -> Self {
        Self { inner }
    }

    /// 向远端 peer 发送 fire-and-forget direct-send 消息。
    ///
    /// 方法在消息进入本地网络 actor 队列后返回，不提供远端可靠送达保证；队列关闭时返回错误。
    pub fn send_to(
        &self,
        peer_id: PeerId,
        protocol_id: ProtocolId,
        mdata: Bytes,
    ) -> Result<(), PeerManagerError> {
        self.inner.push(
            (peer_id, protocol_id),
            PeerManagerRequest::SendDirectSend(peer_id, Message { protocol_id, mdata }),
        )?;
        Ok(())
    }

    /// 使用 direct-send 协议把同一份消息发送给多个接收方。
    ///
    /// `Bytes` 是引用计数字节缓冲区，fan out 时可避免为每个 peer 重复拷贝 payload。
    /// 方法在所有发送请求进入本地队列后返回，不提供远端可靠送达保证。
    pub fn send_to_many(
        &self,
        recipients: impl Iterator<Item = PeerId>,
        protocol_id: ProtocolId,
        mdata: Bytes,
    ) -> Result<(), PeerManagerError> {
        let msg = Message { protocol_id, mdata };
        for recipient in recipients {
            // 发送失败通常意味着 PeerManager 队列已关闭，此时继续 fan out 没有意义，直接返回错误。
            self.inner.push(
                (recipient, protocol_id),
                PeerManagerRequest::SendDirectSend(recipient, msg.clone()),
            )?;
        }
        Ok(())
    }

    /// 向远端 peer 发送 unary RPC，并等待响应或超时。
    pub async fn send_rpc(
        &self,
        peer_id: PeerId,
        protocol_id: ProtocolId,
        req: Bytes,
        timeout: Duration,
    ) -> Result<Bytes, RpcError> {
        // 调用方等待的是这个 oneshot，而不是 PeerManager 队列本身。请求进入队列后仍可能因为
        // 连接关闭、RPC 超时或调用方取消而失败；这些结果都通过 `res_rx.await` 汇合。
        let (res_tx, res_rx) = oneshot::channel();
        let request = OutboundRpcRequest {
            protocol_id,
            data: req,
            res_tx,
            timeout,
        };
        self.inner.push(
            (peer_id, protocol_id),
            PeerManagerRequest::SendRpc(peer_id, request),
        )?;
        res_rx.await?
    }
}

impl ConnectionRequestSender {
    /// 用原始 aptos_channel sender 构造 ConnectionRequestSender。
    pub fn new(inner: aptos_channel::Sender<PeerId, ConnectionRequest>) -> Self {
        Self { inner }
    }

    pub async fn dial_peer(
        &self,
        peer: PeerId,
        addr: NetworkAddress,
    ) -> Result<(), PeerManagerError> {
        // dial 请求由 transport handler 异步完成；oneshot sender 随请求穿过 PeerManager，
        // 在拨号成功、失败或 PeerManager 已关闭时把结果交回调用方。
        let (oneshot_tx, oneshot_rx) = oneshot::channel();
        self.inner
            .push(peer, ConnectionRequest::DialPeer(peer, addr, oneshot_tx))?;
        oneshot_rx.await?
    }

    pub async fn disconnect_peer(
        &self,
        peer: PeerId,
        disconnect_reason: DisconnectReason,
    ) -> Result<(), PeerManagerError> {
        let (oneshot_tx, oneshot_rx) = oneshot::channel();
        self.inner.push(
            peer,
            ConnectionRequest::DisconnectPeer(peer, disconnect_reason, oneshot_tx),
        )?;
        oneshot_rx.await?
    }
}
