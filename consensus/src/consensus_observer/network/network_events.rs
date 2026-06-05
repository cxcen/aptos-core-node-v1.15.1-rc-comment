// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::network::observer_message::{
    ConsensusObserverMessage, ConsensusObserverResponse,
};
use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_network::{
    application::interface::NetworkServiceEvents,
    protocols::{
        network::{Event, RpcError},
        wire::handshake::v1::ProtocolId,
    },
};
use bytes::Bytes;
use futures::{
    future,
    stream::{select_all, BoxStream, StreamExt},
    Stream,
};
use futures_channel::oneshot;
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// 网络层收到的单条 observer 消息。
///
/// direct send 没有 `response_sender`，RPC 请求必须携带 `response_sender`，这样后续
/// network handler 才能把 publisher 的 ACK 写回原始 RPC。
pub struct NetworkMessage {
    pub peer_network_id: PeerNetworkId,
    pub protocol_id: Option<ProtocolId>,
    pub consensus_observer_message: ConsensusObserverMessage,
    pub response_sender: Option<ResponseSender>,
}

/// 从所有 observer network 中合并出的消息流。
///
/// 每条消息都带有 network id 和 peer id；RPC 请求额外带回包通道。该层不校验消息
/// 内容，只把 Aptos network event 统一成 observer 子系统能消费的形态。
pub struct ConsensusObserverNetworkEvents {
    network_message_stream: BoxStream<'static, NetworkMessage>,
}

impl ConsensusObserverNetworkEvents {
    pub fn new(network_service_events: NetworkServiceEvents<ConsensusObserverMessage>) -> Self {
        // 给每个网络事件补上 network id，保留来源网络边界。
        let network_events: Vec<_> = network_service_events
            .into_network_and_events()
            .into_iter()
            .map(|(network_id, events)| events.map(move |event| (network_id, event)))
            .collect();
        let network_events = select_all(network_events).fuse();

        // 将 Aptos network event 转换成 observer 内部消息。
        let network_message_stream = network_events
            .filter_map(|(network_id, event)| {
                future::ready(Self::event_to_request(network_id, event))
            })
            .boxed();

        Self {
            network_message_stream,
        }
    }

    /// 将单个 network event 转换成 observer 内部消息。
    fn event_to_request(
        network_id: NetworkId,
        network_event: Event<ConsensusObserverMessage>,
    ) -> Option<NetworkMessage> {
        match network_event {
            Event::Message(peer_id, consensus_observer_message) => {
                // direct send 只需要来源 peer，不需要响应通道。
                let peer_network_id = PeerNetworkId::new(network_id, peer_id);
                let network_message = NetworkMessage {
                    peer_network_id,
                    protocol_id: None,
                    consensus_observer_message,
                    response_sender: None,
                };
                Some(network_message)
            },
            Event::RpcRequest(peer_id, consensus_observer_message, protocol_id, response_tx) => {
                // RPC 请求需要保留 response sender，供 publisher 返回 ACK。
                let response_sender = ResponseSender::new(response_tx);
                let peer_network_id = PeerNetworkId::new(network_id, peer_id);
                let network_message = NetworkMessage {
                    peer_network_id,
                    protocol_id: Some(protocol_id),
                    consensus_observer_message,
                    response_sender: Some(response_sender),
                };
                Some(network_message)
            },
        }
    }
}

impl Stream for ConsensusObserverNetworkEvents {
    type Item = NetworkMessage;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.network_message_stream).poll_next(cx)
    }
}

/// 用于完成一个待处理 consensus observer RPC 请求的回包通道。
pub struct ResponseSender {
    response_tx: oneshot::Sender<Result<Bytes, RpcError>>,
}

impl ResponseSender {
    pub fn new(response_tx: oneshot::Sender<Result<Bytes, RpcError>>) -> Self {
        Self { response_tx }
    }

    #[cfg(test)]
    /// Creates a new response sender for testing purposes.
    pub fn new_for_test() -> Self {
        Self {
            response_tx: oneshot::channel().0,
        }
    }

    /// 将响应序列化并发送给等待中的 RPC 请求。
    pub fn send(self, response: ConsensusObserverResponse) {
        // 构造并序列化 response 消息。
        let consensus_observer_message = ConsensusObserverMessage::Response(response);
        let result = bcs::to_bytes(&consensus_observer_message)
            .map(Bytes::from)
            .map_err(RpcError::BcsError);

        // 通过原始 oneshot channel 回写 RPC 响应。
        let _ = self.response_tx.send(result);
    }
}
