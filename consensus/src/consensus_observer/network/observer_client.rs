// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::{
    common::{
        error::Error,
        logging::{LogEntry, LogEvent, LogSchema},
        metrics,
    },
    network::observer_message::{
        ConsensusObserverDirectSend, ConsensusObserverMessage, ConsensusObserverRequest,
        ConsensusObserverResponse,
    },
};
use aptos_config::network_id::PeerNetworkId;
use aptos_logger::{debug, warn};
use aptos_network::application::{interface::NetworkClientInterface, storage::PeersAndMetadata};
use aptos_time_service::{TimeService, TimeServiceTrait};
use bytes::Bytes;
use rand::Rng;
use std::{sync::Arc, time::Duration};

/// consensus publisher/observer 网络发送接口。
///
/// publisher 使用它发送已序列化 direct send；observer 使用它发送订阅 RPC。客户端只
/// 负责网络发送和响应类型检查，不负责证明网络 peer 的内容可信。
#[derive(Clone, Debug)]
pub struct ConsensusObserverClient<NetworkClient> {
    network_client: NetworkClient,
    time_service: TimeService,
}

impl<NetworkClient: NetworkClientInterface<ConsensusObserverMessage>>
    ConsensusObserverClient<NetworkClient>
{
    pub fn new(network_client: NetworkClient) -> Self {
        let time_service = TimeService::real();
        Self {
            network_client,
            time_service,
        }
    }

    /// 向指定 peer 发送已经序列化好的 direct send 消息。
    pub fn send_serialized_message_to_peer(
        &self,
        peer_network_id: &PeerNetworkId,
        message: Bytes,
        message_label: &str,
    ) -> Result<(), Error> {
        // 先更新发送计数，便于失败路径也能被观测。
        metrics::increment_counter(
            &metrics::PUBLISHER_SENT_MESSAGES,
            message_label,
            peer_network_id,
        );

        // 记录发送事件。
        debug!(LogSchema::new(LogEntry::SendDirectSendMessage)
            .event(LogEvent::SendDirectSendMessage)
            .message_type(message_label)
            .peer(peer_network_id));

        // 通过底层 network client 发送 raw bytes。
        let result = self
            .network_client
            .send_to_peer_raw(message, *peer_network_id)
            .map_err(|error| Error::NetworkError(error.to_string()));

        // 发送失败时记录日志并更新错误指标。
        if let Err(error) = result {
            // 记录发送失败。
            warn!(LogSchema::new(LogEntry::SendDirectSendMessage)
                .event(LogEvent::NetworkError)
                .message_type(message_label)
                .peer(peer_network_id)
                .message(&format!("Failed to send message: {:?}", error)));

            // 更新 direct send 发送错误指标。
            metrics::increment_counter(
                &metrics::PUBLISHER_SENT_MESSAGE_ERRORS,
                error.get_label(),
                peer_network_id,
            );

            Err(Error::NetworkError(error.to_string()))
        } else {
            Ok(())
        }
    }

    /// 针对指定 peer 的协议协商结果序列化 direct send 消息。
    pub fn serialize_message_for_peer(
        &self,
        peer_network_id: &PeerNetworkId,
        message: ConsensusObserverDirectSend,
    ) -> Result<Bytes, Error> {
        // 序列化为底层网络可发送的 bytes。
        let message_label = message.get_label();
        let message = ConsensusObserverMessage::DirectSend(message);
        let result = self
            .network_client
            .to_bytes_by_protocol(vec![*peer_network_id], message)
            .map_err(|error| Error::NetworkError(error.to_string()));

        // 处理序列化结果。
        match result {
            Ok(peer_to_serialized_bytes) => {
                // 取出目标 peer 对应的序列化结果。
                let serialized_bytes =
                    peer_to_serialized_bytes
                        .get(peer_network_id)
                        .ok_or_else(|| {
                            Error::NetworkError(format!(
                                "Failed to get serialized bytes for peer: {:?}!",
                                peer_network_id
                            ))
                        })?;

                Ok(serialized_bytes.clone())
            },
            Err(error) => {
                // 记录序列化失败。
                warn!(LogSchema::new(LogEntry::SendDirectSendMessage)
                    .event(LogEvent::NetworkError)
                    .message_type(message_label)
                    .peer(peer_network_id)
                    .message(&format!("Failed to serialize message: {:?}", error)));

                // 更新 direct send 序列化错误指标。
                metrics::increment_counter(
                    &metrics::PUBLISHER_SENT_MESSAGE_ERRORS,
                    error.get_label(),
                    peer_network_id,
                );

                Err(Error::NetworkError(error.to_string()))
            },
        }
    }

    /// 向指定 peer 发送 RPC 请求并返回响应。
    pub async fn send_rpc_request_to_peer(
        &self,
        peer_network_id: &PeerNetworkId,
        request: ConsensusObserverRequest,
        request_timeout_ms: u64,
    ) -> Result<ConsensusObserverResponse, Error> {
        // 生成仅用于日志关联的随机 request id。
        let request_id = rand::thread_rng().r#gen();

        // 更新 RPC 请求计数。
        metrics::increment_counter(
            &metrics::OBSERVER_SENT_REQUESTS,
            request.get_label(),
            peer_network_id,
        );

        // 记录 RPC 发送事件。
        debug!(LogSchema::new(LogEntry::SendRpcRequest)
            .event(LogEvent::SendRpcRequest)
            .request_type(request.get_label())
            .request_id(request_id)
            .peer(peer_network_id));

        // 发送请求并等待响应。
        let request_label = request.get_label();
        let result = self
            .send_rpc_request(
                *peer_network_id,
                request,
                Duration::from_millis(request_timeout_ms),
            )
            .await;

        // 按成功/失败结果更新指标。
        match result {
            Ok(consensus_observer_response) => {
                // 更新 RPC 成功响应指标。
                metrics::increment_counter(
                    &metrics::OBSERVER_RECEIVED_MESSAGE_RESPONSES,
                    request_label,
                    peer_network_id,
                );

                Ok(consensus_observer_response)
            },
            Err(error) => {
                // 记录 RPC 失败。
                warn!(LogSchema::new(LogEntry::SendRpcRequest)
                    .event(LogEvent::InvalidRpcResponse)
                    .request_type(request_label)
                    .request_id(request_id)
                    .peer(peer_network_id)
                    .error(&error));

                // 更新 RPC 错误指标。
                metrics::increment_counter(
                    &metrics::OBSERVER_SENT_MESSAGE_ERRORS,
                    error.get_label(),
                    peer_network_id,
                );

                Err(error)
            },
        }
    }

    /// 使用指定超时时间发送 RPC 请求。
    async fn send_rpc_request(
        &self,
        peer_network_id: PeerNetworkId,
        request: ConsensusObserverRequest,
        timeout: Duration,
    ) -> Result<ConsensusObserverResponse, Error> {
        // 启动请求耗时计时。
        let start_time = self.time_service.now();

        // 通过底层 network client 发送 request 并等待 response。
        let request_label = request.get_label();
        let response = self
            .network_client
            .send_to_peer_rpc(
                ConsensusObserverMessage::Request(request),
                timeout,
                peer_network_id,
            )
            .await
            .map_err(|error| Error::NetworkError(error.to_string()))?;

        // 计算 RPC 往返耗时。
        let request_duration_secs = start_time.elapsed().as_secs_f64();

        // 记录 RPC 请求耗时。
        metrics::observe_value_with_label(
            &metrics::OBSERVER_REQUEST_LATENCIES,
            request_label,
            &peer_network_id,
            request_duration_secs,
        );

        // 只接受 Response 变体；其他变体代表协议方向错误。
        match response {
            ConsensusObserverMessage::Response(response) => Ok(response),
            ConsensusObserverMessage::Request(request) => Err(Error::NetworkError(format!(
                "Got consensus observer request instead of response! Request: {:?}",
                request
            ))),
            ConsensusObserverMessage::DirectSend(message) => Err(Error::NetworkError(format!(
                "Got consensus observer direct send message instead of response! Message: {:?}",
                message
            ))),
        }
    }

    /// 返回底层 peers and metadata 句柄，供订阅选择和健康检查使用。
    pub fn get_peers_and_metadata(&self) -> Arc<PeersAndMetadata> {
        self.network_client.get_peers_and_metadata()
    }
}
