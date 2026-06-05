// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! NetworkProvider 把 PeerManager 的原始连接事件和协议消息整理成应用可消费的
//! `NetworkEvent`/`NetworkSender`。它负责按协议分发 DirectSend、RPC 和连接通知，
//! 并在应用通道满时体现背压或丢弃语义。

pub use crate::protocols::rpc::error::RpcError;
use crate::{
    error::NetworkError,
    peer::DisconnectReason,
    peer_manager::{ConnectionRequestSender, PeerManagerRequestSender},
    protocols::wire::messaging::v1::{IncomingRequest, NetworkMessage},
    ProtocolId,
};
use aptos_channels::aptos_channel;
use aptos_config::network_id::PeerNetworkId;
use aptos_logger::prelude::*;
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::{network_address::NetworkAddress, PeerId};
use bytes::Bytes;
use futures::{
    channel::oneshot,
    stream::{FusedStream, Stream, StreamExt},
    task::{Context, Poll},
};
use futures_util::ready;
use pin_project::pin_project;
use serde::{de::DeserializeOwned, Serialize};
use std::{cmp::min, fmt::Debug, future, marker::PhantomData, pin::Pin, sync::Arc, time::Duration};

pub trait Message: DeserializeOwned + Serialize {}
impl<T: DeserializeOwned + Serialize> Message for T {}

/// validator 内网络客户端收到的应用事件。
///
/// 每个使用方通常会定义一个聚合消息类型 `TMessage`，封装该模块会接收的 direct-send
/// 消息和 RPC 请求。网络层在交给应用前会先按 ProtocolId 反序列化到该类型。
#[derive(Debug)]
pub enum Event<TMessage> {
    /// 来自 peer 的入站 direct-send 消息。
    Message(PeerId, TMessage),
    /// 来自 peer 的入站 RPC 请求；应用通过 oneshot 发送序列化响应，由网络层写回 wire。
    RpcRequest(
        PeerId,
        TMessage,
        ProtocolId,
        oneshot::Sender<Result<Bytes, RpcError>>,
    ),
}

/// 为测试实现 PartialEq，RPC 响应 sender 不参与比较。
impl<TMessage: PartialEq> PartialEq for Event<TMessage> {
    fn eq(&self, other: &Event<TMessage>) -> bool {
        use Event::*;
        match (self, other) {
            (Message(pid1, msg1), Message(pid2, msg2)) => pid1 == pid2 && msg1 == msg2,
            // oneshot::Sender 没有有意义的值相等语义，比较时忽略。
            (RpcRequest(pid1, msg1, proto1, _), RpcRequest(pid2, msg2, proto2, _)) => {
                pid1 == pid2 && msg1 == msg2 && proto1 == proto2
            },
            _ => false,
        }
    }
}

/// AptosNet 应用客户端侧注册所需配置。
#[derive(Clone)]
pub struct NetworkClientConfig {
    /// direct-send 协议偏好，按从高到低排序。
    pub direct_send_protocols_and_preferences: Vec<ProtocolId>,
    /// RPC 协议偏好，按从高到低排序。
    pub rpc_protocols_and_preferences: Vec<ProtocolId>,
}

impl NetworkClientConfig {
    pub fn new(
        direct_send_protocols_and_preferences: Vec<ProtocolId>,
        rpc_protocols_and_preferences: Vec<ProtocolId>,
    ) -> Self {
        Self {
            direct_send_protocols_and_preferences,
            rpc_protocols_and_preferences,
        }
    }
}

/// AptosNet 应用服务端侧注册所需配置。
#[derive(Clone)]
pub struct NetworkServiceConfig {
    /// direct-send 协议偏好，按从高到低排序。
    pub direct_send_protocols_and_preferences: Vec<ProtocolId>,
    /// RPC 协议偏好，按从高到低排序。
    pub rpc_protocols_and_preferences: Vec<ProtocolId>,
    /// 从网络层送往应用层的入站队列配置。
    pub inbound_queue_config: aptos_channel::Config,
}

impl NetworkServiceConfig {
    pub fn new(
        direct_send_protocols_and_preferences: Vec<ProtocolId>,
        rpc_protocols_and_preferences: Vec<ProtocolId>,
        inbound_queue_config: aptos_channel::Config,
    ) -> Self {
        Self {
            direct_send_protocols_and_preferences,
            rpc_protocols_and_preferences,
            inbound_queue_config,
        }
    }
}

/// 应用向 network builder 注册时使用的完整配置，包含 client 和 service 两侧。
#[derive(Clone)]
pub struct NetworkApplicationConfig {
    pub network_client_config: NetworkClientConfig,
    pub network_service_config: NetworkServiceConfig,
}

impl NetworkApplicationConfig {
    pub fn new(
        network_client_config: NetworkClientConfig,
        network_service_config: NetworkServiceConfig,
    ) -> Self {
        Self {
            network_client_config,
            network_service_config,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ReceivedMessage {
    pub message: NetworkMessage,
    pub sender: PeerNetworkId,
    /// 收到消息时的 Unix 微秒时间戳。
    pub receive_timestamp_micros: u64,

    pub rpc_replier: Option<Arc<oneshot::Sender<Result<Bytes, RpcError>>>>,
}

impl ReceivedMessage {
    pub fn new(message: NetworkMessage, sender: PeerNetworkId) -> Self {
        let rx_at = unix_micros();
        Self {
            message,
            sender,
            receive_timestamp_micros: rx_at,
            rpc_replier: None,
        }
    }

    pub fn protocol_id(&self) -> Option<ProtocolId> {
        match &self.message {
            NetworkMessage::Error(_e) => None,
            NetworkMessage::RpcRequest(req) => Some(req.protocol_id),
            // RpcResponse 本身不携带 ProtocolId，只能通过 request id 在 RPC 层匹配。
            NetworkMessage::RpcResponse(_response) => None,
            NetworkMessage::DirectSendMsg(msg) => Some(msg.protocol_id),
        }
    }

    pub fn protocol_id_as_str(&self) -> &'static str {
        match &self.message {
            NetworkMessage::Error(_) => "error",
            NetworkMessage::RpcRequest(rr) => rr.protocol_id.as_str(),
            NetworkMessage::RpcResponse(_) => "rpc response",
            NetworkMessage::DirectSendMsg(dm) => dm.protocol_id.as_str(),
        }
    }
}

impl PartialEq for ReceivedMessage {
    fn eq(&self, other: &Self) -> bool {
        (self.message == other.message)
            && (self.receive_timestamp_micros == other.receive_timestamp_micros)
            && (self.sender == other.sender)
    }
}
#[pin_project]
pub struct NetworkEvents<TMessage> {
    /// 已合成的应用事件 stream。
    ///
    /// 反序列化任务可能在 blocking pool 中完成；该字段被 pin 后直接委托 `poll_next`，
    /// wake 注册由内部 stream 负责。
    #[pin]
    event_stream: Pin<Box<dyn Stream<Item = Event<TMessage>> + Send + Sync + 'static>>,
    /// 记录底层 stream 是否已经返回 `None`。
    ///
    /// 一旦结束，后续 poll 必须稳定返回 `None`，避免调用方在 fused 语义上看到重复唤醒。
    done: bool,
    _marker: PhantomData<TMessage>,
}
pub trait NewNetworkEvents {
    fn new(
        peer_mgr_notifs_rx: aptos_channel::Receiver<(PeerId, ProtocolId), ReceivedMessage>,
        max_parallel_deserialization_tasks: Option<usize>,
        allow_out_of_order_delivery: bool,
    ) -> Self;
}

impl<TMessage: Message + Send + Sync + 'static> NewNetworkEvents for NetworkEvents<TMessage> {
    fn new(
        peer_mgr_notifs_rx: aptos_channel::Receiver<(PeerId, ProtocolId), ReceivedMessage>,
        max_parallel_deserialization_tasks: Option<usize>,
        allow_out_of_order_delivery: bool,
    ) -> Self {
        // 没有显式配置时只使用单个反序列化任务，默认保持接收顺序。
        let max_parallel_deserialization_tasks = max_parallel_deserialization_tasks.unwrap_or(1);

        let data_event_stream = peer_mgr_notifs_rx.map(|notification| {
            tokio::task::spawn_blocking(move || received_message_to_event(notification))
        });

        let data_event_stream: Pin<
            Box<dyn Stream<Item = Event<TMessage>> + Send + Sync + 'static>,
        > = if allow_out_of_order_delivery {
            // 允许乱序时，先完成的反序列化结果可以先交付，用于降低慢消息阻塞。
            Box::pin(
                data_event_stream
                    .buffer_unordered(max_parallel_deserialization_tasks)
                    .filter_map(|res| future::ready(res.expect("JoinError from spawn blocking"))),
            )
        } else {
            // 默认保持网络接收顺序，避免同一 peer/protocol 的消息因反序列化耗时不同而重排。
            Box::pin(
                data_event_stream
                    .buffered(max_parallel_deserialization_tasks)
                    .filter_map(|res| future::ready(res.expect("JoinError from spawn blocking"))),
            )
        };

        Self {
            event_stream: data_event_stream,
            done: false,
            _marker: PhantomData,
        }
    }
}

impl<TMessage> Stream for NetworkEvents<TMessage> {
    type Item = Event<TMessage>;

    fn poll_next(self: Pin<&mut Self>, context: &mut Context) -> Poll<Option<Self::Item>> {
        let this = self.project();
        if *this.done {
            return Poll::Ready(None);
        }

        // `event_stream` 已经被 pin 投影，直接把 poll/wake 委托给内部 stream。这里不缓存
        // `Pending`，只在首次看到 `None` 时锁定结束状态。
        let item = ready!(this.event_stream.poll_next(context));
        if item.is_none() {
            *this.done = true;
        }
        Poll::Ready(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        self.event_stream.size_hint()
    }
}

fn unix_micros() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_micros() as u64
}

/// 将入站 direct-send/RPC 的字节消息反序列化为应用类型；反序列化失败时记录并丢弃。
fn received_message_to_event<TMessage: Message>(
    message: ReceivedMessage,
) -> Option<Event<TMessage>> {
    let peer_id = message.sender.peer_id();
    let ReceivedMessage {
        message,
        sender: _sender,
        receive_timestamp_micros: rx_at,
        rpc_replier,
    } = message;
    let dequeue_at = unix_micros();
    let dt_micros = dequeue_at - rx_at;
    let dt_seconds = (dt_micros as f64) / 1000000.0;
    match message {
        NetworkMessage::RpcRequest(rpc_req) => {
            crate::counters::inbound_queue_delay_observe(rpc_req.protocol_id, dt_seconds);
            let rpc_replier = Arc::into_inner(rpc_replier.unwrap()).unwrap();
            request_to_network_event(peer_id, &rpc_req)
                .map(|msg| Event::RpcRequest(peer_id, msg, rpc_req.protocol_id, rpc_replier))
        },
        NetworkMessage::DirectSendMsg(request) => {
            crate::counters::inbound_queue_delay_observe(request.protocol_id, dt_seconds);
            request_to_network_event(peer_id, &request).map(|msg| Event::Message(peer_id, msg))
        },
        _ => None,
    }
}

/// 将实现 IncomingRequest 的 wire request 转成应用层消息。
fn request_to_network_event<TMessage: Message, Request: IncomingRequest>(
    peer_id: PeerId,
    request: &Request,
) -> Option<TMessage> {
    match request.to_message() {
        Ok(msg) => Some(msg),
        Err(err) => {
            let data = request.data();
            warn!(
                SecurityEvent::InvalidNetworkEvent,
                error = ?err,
                remote_peer_id = peer_id.short_str(),
                protocol_id = request.protocol_id(),
                data_prefix = hex::encode(&data[..min(16, data.len())]),
            );
            None
        },
    }
}

impl<TMessage> FusedStream for NetworkEvents<TMessage> {
    fn is_terminated(&self) -> bool {
        self.done
    }
}

/// 上层网络应用调用底层网络的通用发送接口。
///
/// NetworkSender 是 PeerManagerRequestSender 和 ConnectionRequestSender 的薄封装，提供
/// direct-send、RPC、拨号和断连等更符合应用使用习惯的 API。
#[derive(Clone, Debug)]
pub struct NetworkSender<TMessage> {
    peer_mgr_reqs_tx: PeerManagerRequestSender,
    connection_reqs_tx: ConnectionRequestSender,
    _marker: PhantomData<TMessage>,
}

/// NetworkSender 构造函数的统一 trait 约束。
pub trait NewNetworkSender {
    fn new(
        peer_mgr_reqs_tx: PeerManagerRequestSender,
        connection_reqs_tx: ConnectionRequestSender,
    ) -> Self;
}

impl<TMessage> NewNetworkSender for NetworkSender<TMessage> {
    fn new(
        peer_mgr_reqs_tx: PeerManagerRequestSender,
        connection_reqs_tx: ConnectionRequestSender,
    ) -> Self {
        Self {
            peer_mgr_reqs_tx,
            connection_reqs_tx,
            _marker: PhantomData,
        }
    }
}

impl<TMessage> NetworkSender<TMessage> {
    /// 请求 PeerManager 拨号指定 peer，并等待请求执行完成。
    pub async fn dial_peer(&self, peer: PeerId, addr: NetworkAddress) -> Result<(), NetworkError> {
        self.connection_reqs_tx.dial_peer(peer, addr).await?;
        Ok(())
    }

    /// 请求 PeerManager 断开指定 peer，并等待请求执行完成。
    pub async fn disconnect_peer(
        &self,
        peer: PeerId,
        disconnect_reason: DisconnectReason,
    ) -> Result<(), NetworkError> {
        self.connection_reqs_tx
            .disconnect_peer(peer, disconnect_reason)
            .await?;
        Ok(())
    }
}

impl<TMessage: Message + Send + 'static> NetworkSender<TMessage> {
    /// 序列化应用消息并发送给单个接收方。
    pub fn send_to(
        &self,
        recipient: PeerId,
        protocol: ProtocolId,
        message: TMessage,
    ) -> Result<(), NetworkError> {
        let mdata = protocol.to_bytes(&message)?.into();
        self.send_to_raw(recipient, protocol, mdata)
    }

    /// 发送已经序列化好的 raw message 给单个接收方。
    pub fn send_to_raw(
        &self,
        recipient: PeerId,
        protocol: ProtocolId,
        message: Bytes,
    ) -> Result<(), NetworkError> {
        self.peer_mgr_reqs_tx
            .send_to(recipient, protocol, message)?;
        Ok(())
    }

    /// 序列化应用消息并发送给多个接收方。
    pub fn send_to_many(
        &self,
        recipients: impl Iterator<Item = PeerId>,
        protocol: ProtocolId,
        message: TMessage,
    ) -> Result<(), NetworkError> {
        // 只序列化一次，再由 PeerManager fan out 给多个接收方。
        let mdata = protocol.to_bytes(&message)?.into();
        self.peer_mgr_reqs_tx
            .send_to_many(recipients, protocol, mdata)?;
        Ok(())
    }

    /// 发送 RPC 请求并把响应反序列化为同一个应用消息类型。
    pub async fn send_rpc(
        &self,
        recipient: PeerId,
        protocol: ProtocolId,
        req_msg: TMessage,
        timeout: Duration,
    ) -> Result<TMessage, RpcError> {
        // 序列化可能较重，放到 blocking pool 中避免阻塞 async executor。
        let req_data = tokio::task::spawn_blocking(move || protocol.to_bytes(&req_msg))
            .await??
            .into();
        // 发送请求并等待 raw 响应。
        self.send_rpc_raw(recipient, protocol, req_data, timeout)
            .await
    }

    /// 发送已经序列化好的 RPC 请求，并将 raw 响应反序列化为应用消息类型。
    pub async fn send_rpc_raw(
        &self,
        recipient: PeerId,
        protocol: ProtocolId,
        req_msg: Bytes,
        timeout: Duration,
    ) -> Result<TMessage, RpcError> {
        // 通过 PeerManager 发送请求并等待对应 RpcResponse。
        let res_data = self
            .peer_mgr_reqs_tx
            .send_rpc(recipient, protocol, req_msg, timeout)
            .await?;
        // 反序列化可能较重，放到 blocking pool 中执行。
        let res_msg = tokio::task::spawn_blocking(move || protocol.from_bytes(&res_data)).await??;
        Ok(res_msg)
    }
}

/// DirectSend 和 RPC 请求共用的序列化请求接口。
pub trait SerializedRequest {
    fn protocol_id(&self) -> ProtocolId;
    fn data(&self) -> &Bytes;

    /// 根据 ProtocolId 把请求字节反序列化为应用消息类型。
    fn to_message<TMessage: DeserializeOwned>(&self) -> anyhow::Result<TMessage> {
        self.protocol_id().from_bytes(self.data())
    }
}
