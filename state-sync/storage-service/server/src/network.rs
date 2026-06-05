// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_network::{
    application::interface::NetworkServiceEvents,
    protocols::network::{Event, RpcError},
    ProtocolId,
};
use aptos_storage_service_types::{
    requests::StorageServiceRequest, responses::StorageServiceResponse, Result,
    StorageServiceMessage,
};
use bytes::Bytes;
use futures::{
    channel::oneshot,
    future,
    stream::{select_all, BoxStream, Stream, StreamExt},
};
use std::{
    pin::Pin,
    task::{Context, Poll},
};

/// storage service 收到的单个网络请求。
///
/// 该结构把网络层的 peer、protocol、反向响应 channel 和反序列化后的 `StorageServiceRequest`
/// 绑定在一起，交给 handler 统一处理。
pub struct NetworkRequest {
    /// 请求来源 peer 及其网络类型。
    pub peer_network_id: PeerNetworkId,

    /// 承载该 RPC 的 protocol id，用于指标和兼容性判断。
    pub protocol_id: ProtocolId,

    /// 已解析的 storage service 请求。
    pub storage_service_request: StorageServiceRequest,

    /// 用于回复该 RPC 的一次性 sender。
    pub response_sender: ResponseSender,
}

/// 汇聚所有网络上的 storage service 请求事件。
///
/// 网络层为不同 network 提供独立 event stream。该类型把它们合并为单个 `Stream`，并只保留
/// RPC request 事件；连接事件和 direct send 事件不会进入 storage service handler。
pub struct StorageServiceNetworkEvents {
    network_request_stream: BoxStream<'static, NetworkRequest>,
}

impl StorageServiceNetworkEvents {
    pub fn new(network_service_events: NetworkServiceEvents<StorageServiceMessage>) -> Self {
        // 给每个底层事件附加 network id，后续才能构造 `PeerNetworkId`。
        let network_events: Vec<_> = network_service_events
            .into_network_and_events()
            .into_iter()
            .map(|(network_id, events)| events.map(move |event| (network_id, event)))
            .collect();
        let network_events = select_all(network_events).fuse();

        // 过滤并转换为 handler 可消费的 `NetworkRequest`。
        let network_request_stream = network_events
            .filter_map(|(network_id, event)| {
                future::ready(Self::event_to_request(network_id, event))
            })
            .boxed();

        Self {
            network_request_stream,
        }
    }

    /// 只保留 storage service RPC 请求事件。
    ///
    /// storage service 不使用 direct send，连接/断开事件由网络元数据层维护，因此这里直接丢弃。
    fn event_to_request(
        network_id: NetworkId,
        event: Event<StorageServiceMessage>,
    ) -> Option<NetworkRequest> {
        match event {
            Event::RpcRequest(
                peer_id,
                StorageServiceMessage::Request(storage_service_request),
                protocol_id,
                response_tx,
            ) => {
                let response_sender = ResponseSender::new(response_tx);
                let peer_network_id = PeerNetworkId::new(network_id, peer_id);
                Some(NetworkRequest {
                    peer_network_id,
                    protocol_id,
                    storage_service_request,
                    response_sender,
                })
            },
            // storage service 不处理 direct send 或连接事件。
            _ => None,
        }
    }
}

impl Stream for StorageServiceNetworkEvents {
    type Item = NetworkRequest;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // `network_request_stream` 已经合并并过滤底层网络事件；poll/wake 语义继续由该 boxed
        // stream 维护。返回 `None` 表示所有底层网络 event stream 都已结束。
        Pin::new(&mut self.network_request_stream).poll_next(cx)
    }
}

/// 用于完成一个 pending StorageService RPC 的响应 channel。
///
/// 网络层暴露的是原始 `Bytes` oneshot。该 wrapper 在发送时负责把 `StorageServiceResponse`
/// 包装成协议消息并 BCS 序列化，避免 handler 直接操作底层 RPC channel。
pub struct ResponseSender {
    response_tx: oneshot::Sender<Result<Bytes, RpcError>>,
}

impl ResponseSender {
    pub fn new(response_tx: oneshot::Sender<Result<Bytes, RpcError>>) -> Self {
        Self { response_tx }
    }

    pub fn send(self, response: Result<StorageServiceResponse>) {
        let msg = StorageServiceMessage::Response(response);
        let result = bcs::to_bytes(&msg)
            .map(Bytes::from)
            .map_err(RpcError::BcsError);

        // oneshot send 失败表示远端 RPC 调用已经超时、取消或连接关闭。handler 已经完成本地
        // 请求处理，无法再恢复该响应，因此这里只做尽力而为发送。
        let _ = self.response_tx.send(result);
    }
}
