// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::{
    common::{
        logging::{LogEntry, LogEvent, LogSchema},
        metrics,
    },
    network::{
        network_handler::ConsensusPublisherNetworkMessage,
        observer_client::ConsensusObserverClient,
        observer_message::{
            ConsensusObserverDirectSend, ConsensusObserverMessage, ConsensusObserverRequest,
            ConsensusObserverResponse,
        },
    },
};
use aptos_channels::aptos_channel::Receiver;
use aptos_config::{config::ConsensusObserverConfig, network_id::PeerNetworkId};
use aptos_infallible::RwLock;
use aptos_logger::{error, info, warn};
use aptos_network::application::interface::NetworkClient;
use futures::StreamExt;
use futures_channel::mpsc;
use std::{collections::HashSet, sync::Arc, time::Duration};
use tokio::time::interval;
use tokio_stream::wrappers::IntervalStream;

/// consensus publisher 向下游 observer 推送共识更新。
///
/// publisher 运行在 validator consensus 路径旁边，只负责管理 subscriber 集合和发送
/// direct send。observer 端仍必须验证所有 proof 和 payload digest。
#[derive(Clone)]
pub struct ConsensusPublisher {
    // 发送 observer 网络消息的 client。
    consensus_observer_client:
        Arc<ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>>,

    // observer/publisher 配置。
    consensus_observer_config: ConsensusObserverConfig,

    // 已订阅共识更新的 active subscribers。
    active_subscribers: Arc<RwLock<HashSet<PeerNetworkId>>>,

    // 发往异步序列化/发送任务的 outbound message sender。
    outbound_message_sender: mpsc::Sender<(PeerNetworkId, ConsensusObserverDirectSend)>,
}

impl ConsensusPublisher {
    pub fn new(
        consensus_observer_config: ConsensusObserverConfig,
        consensus_observer_client: Arc<
            ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
        >,
    ) -> (
        Self,
        mpsc::Receiver<(PeerNetworkId, ConsensusObserverDirectSend)>,
    ) {
        // 创建 outbound message channel，容量由 observer 配置限制。
        let max_network_channel_size = consensus_observer_config.max_network_channel_size as usize;
        let (outbound_message_sender, outbound_message_receiver) =
            mpsc::channel(max_network_channel_size);

        // 组装 publisher。
        let consensus_publisher = Self {
            consensus_observer_client,
            consensus_observer_config,
            active_subscribers: Arc::new(RwLock::new(HashSet::new())),
            outbound_message_sender,
        };

        // 返回 publisher 和发送任务需要消费的 receiver。
        (consensus_publisher, outbound_message_receiver)
    }

    #[cfg(test)]
    /// 使用指定 active subscribers 创建测试用 publisher。
    pub fn new_with_active_subscribers(
        consensus_observer_config: ConsensusObserverConfig,
        consensus_observer_client: Arc<
            ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
        >,
        active_subscribers: HashSet<PeerNetworkId>,
    ) -> Self {
        // 创建 publisher。
        let (consensus_publisher, _) =
            ConsensusPublisher::new(consensus_observer_config, consensus_observer_client);

        // 写入测试指定的 active subscribers。
        *consensus_publisher.active_subscribers.write() = active_subscribers;

        // 返回测试 publisher。
        consensus_publisher
    }

    /// 将给定 peer 加入 active subscribers。
    fn add_active_subscriber(&self, peer_network_id: PeerNetworkId) {
        self.active_subscribers.write().insert(peer_network_id);
    }

    /// GC 已断连 peer 对应的 subscriber。
    fn garbage_collect_subscriptions(&self) {
        // 获取 active subscribers 快照。
        let active_subscribers = self.get_active_subscribers();

        // 获取当前已连接 peers 和 metadata。
        let peers_and_metadata = self.consensus_observer_client.get_peers_and_metadata();
        let connected_peers_and_metadata =
            match peers_and_metadata.get_connected_peers_and_metadata() {
                Ok(connected_peers_and_metadata) => connected_peers_and_metadata,
                Err(error) => {
                    // metadata 获取失败时无法安全判断断连 subscriber。
                    warn!(LogSchema::new(LogEntry::ConsensusPublisher)
                        .event(LogEvent::UnexpectedError)
                        .message(&format!(
                            "Failed to get connected peers and metadata! Error: {:?}",
                            error
                        )));
                    return;
                },
            };

        // 找出 active subscribers 中已经不再连接的 peers。
        let connected_peers: HashSet<PeerNetworkId> =
            connected_peers_and_metadata.keys().cloned().collect();
        let disconnected_subscribers: HashSet<PeerNetworkId> = active_subscribers
            .difference(&connected_peers)
            .cloned()
            .collect();

        // 移除已断连 peers 的订阅。
        for peer_network_id in &disconnected_subscribers {
            self.remove_active_subscriber(peer_network_id);
            info!(LogSchema::new(LogEntry::ConsensusPublisher)
                .event(LogEvent::Subscription)
                .message(&format!(
                    "Removed peer subscription due to disconnection! Peer: {:?}",
                    peer_network_id
                )));
        }

        // 按 network 更新 active subscriber 数量。
        let active_subscribers = self.get_active_subscribers();
        for network_id in peers_and_metadata.get_registered_networks() {
            // 计算该 network 上的 active subscribers。
            let num_active_subscribers = active_subscribers
                .iter()
                .filter(|peer_network_id| peer_network_id.network_id() == network_id)
                .count() as i64;

            // 更新 active subscriber 指标。
            metrics::set_gauge(
                &metrics::PUBLISHER_NUM_ACTIVE_SUBSCRIBERS,
                &network_id,
                num_active_subscribers,
            );
        }
    }

    /// 返回 active subscribers 的快照克隆。
    pub fn get_active_subscribers(&self) -> HashSet<PeerNetworkId> {
        self.active_subscribers.read().clone()
    }

    /// 从 active subscribers 中移除指定 peer。
    fn remove_active_subscriber(&self, peer_network_id: &PeerNetworkId) {
        self.active_subscribers.write().remove(peer_network_id);
    }

    /// 处理 publisher 收到的订阅 RPC 请求。
    fn process_network_message(&self, network_message: ConsensusPublisherNetworkMessage) {
        // 拆出来源 peer、请求和响应通道。
        let (peer_network_id, message, response_sender) = network_message.into_parts();

        // 更新 publisher 收到 RPC 请求的指标。
        metrics::increment_counter(
            &metrics::PUBLISHER_RECEIVED_REQUESTS,
            message.get_label(),
            &peer_network_id,
        );

        // 根据请求类型更新 active subscriber 集合并回 ACK。
        match message {
            ConsensusObserverRequest::Subscribe => {
                // Subscribe 请求会把 peer 加入 active subscribers。
                self.add_active_subscriber(peer_network_id);
                info!(LogSchema::new(LogEntry::ConsensusPublisher)
                    .event(LogEvent::Subscription)
                    .message(&format!(
                        "New peer subscribed to consensus updates! Peer: {:?}",
                        peer_network_id
                    )));

                // 返回订阅 ACK。
                response_sender.send(ConsensusObserverResponse::SubscribeAck);
            },
            ConsensusObserverRequest::Unsubscribe => {
                // Unsubscribe 请求会把 peer 从 active subscribers 移除。
                self.remove_active_subscriber(&peer_network_id);
                info!(LogSchema::new(LogEntry::ConsensusPublisher)
                    .event(LogEvent::Subscription)
                    .message(&format!(
                        "Peer unsubscribed from consensus updates! Peer: {:?}",
                        peer_network_id
                    )));

                // 返回取消订阅 ACK。
                response_sender.send(ConsensusObserverResponse::UnsubscribeAck);
            },
        }
    }

    /// 向所有 active subscribers 发布 direct send 消息。
    ///
    /// 该方法是非阻塞的，避免 validator consensus 路径在发布 observer 消息时被网络
    /// 序列化或发送阻塞。
    pub fn publish_message(&self, message: ConsensusObserverDirectSend) {
        // 获取 active subscribers 快照。
        let active_subscribers = self.get_active_subscribers();

        // 为每个 subscriber 入队一条 outbound 消息。
        for peer_network_id in &active_subscribers {
            // 发送给异步 publisher 发送任务。
            let mut outbound_message_sender = self.outbound_message_sender.clone();
            if let Err(error) =
                outbound_message_sender.try_send((*peer_network_id, message.clone()))
            {
                // outbound channel 满或关闭时记录失败。
                warn!(LogSchema::new(LogEntry::ConsensusPublisher)
                        .event(LogEvent::SendDirectSendMessage)
                        .message(&format!(
                            "Failed to send outbound message to the receiver for peer {:?}! Error: {:?}",
                            peer_network_id, error
                    )));
            }
        }
    }

    /// 启动 consensus publisher。
    pub async fn start(
        self,
        outbound_message_receiver: mpsc::Receiver<(PeerNetworkId, ConsensusObserverDirectSend)>,
        mut publisher_message_receiver: Receiver<(), ConsensusPublisherNetworkMessage>,
    ) {
        // 启动消息序列化和发送任务。
        spawn_message_serializer_and_sender(
            self.consensus_observer_client.clone(),
            self.consensus_observer_config,
            outbound_message_receiver,
        );

        // 创建 subscriber GC 定时器。
        let mut garbage_collection_interval = IntervalStream::new(interval(Duration::from_millis(
            self.consensus_observer_config
                .garbage_collection_interval_ms,
        )))
        .fuse();

        // 启动 publisher 主循环，处理订阅 RPC 和定期 GC。
        info!(LogSchema::new(LogEntry::ConsensusPublisher)
            .message("Starting the consensus publisher garbage collection loop!"));
        loop {
            tokio::select! {
                Some(network_message) = publisher_message_receiver.next() => {
                    self.process_network_message(network_message);
                },
                _ = garbage_collection_interval.select_next_some() => {
                    self.garbage_collect_subscriptions();
                },
                else => {
                    break; // publisher channel 关闭，退出主循环。
                }
            }
        }

        // publisher 主循环异常退出时记录错误。
        error!(LogSchema::new(LogEntry::ConsensusPublisher)
            .message("The consensus publisher loop exited unexpectedly!"));
    }
}

/// 启动 publisher outbound 消息序列化和发送任务。
///
/// 序列化在 blocking task 中并行执行，`buffered` 保持输出顺序，避免慢序列化阻塞
/// consensus 调用方，同时不打乱 outbound channel 的消息顺序。
fn spawn_message_serializer_and_sender(
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    consensus_observer_config: ConsensusObserverConfig,
    outbound_message_receiver: mpsc::Receiver<(PeerNetworkId, ConsensusObserverDirectSend)>,
) {
    tokio::spawn(async move {
        // 为每条 outbound 消息创建序列化任务。
        let consensus_observer_client_clone = consensus_observer_client.clone();
        let serialization_task =
            outbound_message_receiver.map(move |(peer_network_id, message)| {
                // 序列化可能较重，放到 blocking task 中执行。
                let consensus_observer_client_clone = consensus_observer_client_clone.clone();
                tokio::task::spawn_blocking(move || {
                    let message_label = message.get_label();
                    let serialized_message = consensus_observer_client_clone
                        .serialize_message_for_peer(&peer_network_id, message);
                    (peer_network_id, serialized_message, message_label)
                })
            });

        // 按配置的并行度执行序列化，并保持发送顺序。
        let consensus_observer_client_clone = consensus_observer_client.clone();
        serialization_task
            .buffered(consensus_observer_config.max_parallel_serialization_tasks)
            .map(|serialization_result| {
                // 尝试把序列化结果发送给目标 peer。
                match serialization_result {
                    Ok((peer_network_id, serialized_message, message_label)) => {
                        match serialized_message {
                            Ok(serialized_message) => {
                                // 发送已序列化 direct send bytes。
                                if let Err(error) = consensus_observer_client_clone
                                    .send_serialized_message_to_peer(
                                        &peer_network_id,
                                        serialized_message,
                                        message_label,
                                    )
                                {
                                    // 网络发送失败。
                                    warn!(LogSchema::new(LogEntry::ConsensusPublisher)
                                        .event(LogEvent::SendDirectSendMessage)
                                        .message(&format!(
                                            "Failed to send message to peer: {:?}. Error: {:?}",
                                            peer_network_id, error
                                        )));
                                }
                            },
                            Err(error) => {
                                // 序列化失败。
                                warn!(LogSchema::new(LogEntry::ConsensusPublisher)
                                    .event(LogEvent::SendDirectSendMessage)
                                    .message(&format!(
                                        "Failed to serialize message for peer: {:?}. Error: {:?}",
                                        peer_network_id, error
                                    )));
                            },
                        }
                    },
                    Err(error) => {
                        // blocking 序列化任务 join 失败。
                        warn!(LogSchema::new(LogEntry::ConsensusPublisher)
                            .event(LogEvent::SendDirectSendMessage)
                            .message(&format!("Failed to spawn the serializer task: {:?}", error)));
                    },
                }
            })
            .collect::<()>()
            .await;
    });
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::consensus_observer::network::{
        network_events::ResponseSender, observer_message::BlockTransactionPayload,
    };
    use aptos_config::network_id::NetworkId;
    use aptos_crypto::HashValue;
    use aptos_network::{
        application::{metadata::ConnectionState, storage::PeersAndMetadata},
        transport::ConnectionMetadata,
    };
    use aptos_types::{
        aggregate_signature::AggregateSignature,
        block_info::BlockInfo,
        ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
        PeerId,
    };
    use futures::FutureExt;
    use maplit::hashmap;
    use tokio_stream::StreamExt;

    #[test]
    pub fn test_garbage_collect_subscriptions() {
        // Create a network client
        let network_id = NetworkId::Public;
        let peers_and_metadata = PeersAndMetadata::new(&[network_id]);
        let network_client =
            NetworkClient::new(vec![], vec![], hashmap![], peers_and_metadata.clone());
        let consensus_observer_client = Arc::new(ConsensusObserverClient::new(network_client));

        // Create a consensus publisher
        let (consensus_publisher, _) = ConsensusPublisher::new(
            ConsensusObserverConfig::default(),
            consensus_observer_client,
        );

        // Add a peer to the peers and metadata
        let peer_network_id_1 = PeerNetworkId::new(network_id, PeerId::random());
        let connection_metadata = ConnectionMetadata::mock(peer_network_id_1.peer_id());
        peers_and_metadata
            .insert_connection_metadata(peer_network_id_1, connection_metadata)
            .unwrap();

        // Add the peer to the active subscribers
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_1);

        // Garbage collect the subscriptions and verify that the peer is still an active subscriber
        consensus_publisher.garbage_collect_subscriptions();
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_1], vec![]);

        // Add another peer to the active subscribers
        let peer_network_id_2 = PeerNetworkId::new(network_id, PeerId::random());
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_2);

        // Garbage collect the subscriptions and verify that the second peer
        // is removed but not the first (we have no metadata for the second peer).
        consensus_publisher.garbage_collect_subscriptions();
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_1], vec![
            &peer_network_id_2,
        ]);

        // Add another peer to the peers and metadata
        let peer_network_id_3 = PeerNetworkId::new(network_id, PeerId::random());
        let connection_metadata = ConnectionMetadata::mock(peer_network_id_3.peer_id());
        peers_and_metadata
            .insert_connection_metadata(peer_network_id_3, connection_metadata)
            .unwrap();

        // Add the peer to the active subscribers
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_3);

        // Garbage collect the subscriptions and verify that both peers are active
        consensus_publisher.garbage_collect_subscriptions();
        verify_active_subscribers(
            &consensus_publisher,
            2,
            vec![&peer_network_id_1, &peer_network_id_3],
            vec![],
        );

        // Update the connection state for the first peer (to disconnected)
        peers_and_metadata
            .update_connection_state(peer_network_id_1, ConnectionState::Disconnected)
            .unwrap();

        // Garbage collect the subscriptions and verify that the first peer is removed
        consensus_publisher.garbage_collect_subscriptions();
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_3], vec![
            &peer_network_id_1,
        ]);
    }

    #[test]
    fn test_handle_subscription_request() {
        // Create a network client
        let network_id = NetworkId::Public;
        let peers_and_metadata = PeersAndMetadata::new(&[network_id]);
        let network_client =
            NetworkClient::new(vec![], vec![], hashmap![], peers_and_metadata.clone());
        let consensus_observer_client = Arc::new(ConsensusObserverClient::new(network_client));

        // Create a consensus publisher
        let (consensus_publisher, _) = ConsensusPublisher::new(
            ConsensusObserverConfig::default(),
            consensus_observer_client,
        );

        // Subscribe a new peer to consensus updates and verify the subscription
        let peer_network_id_1 = PeerNetworkId::new(network_id, PeerId::random());
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_1);
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_1], vec![]);

        // Subscribe the same peer again and verify that the subscription is still active
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_1);
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_1], vec![]);

        // Subscribe another peer to consensus updates and verify the subscription
        let peer_network_id_2 = PeerNetworkId::new(network_id, PeerId::random());
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_2);
        verify_active_subscribers(
            &consensus_publisher,
            2,
            vec![&peer_network_id_1, &peer_network_id_2],
            vec![],
        );

        // Unsubscribe the first peer from consensus updates and verify the unsubscription
        process_unsubscription_for_peer(&consensus_publisher, &peer_network_id_1);
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_2], vec![
            &peer_network_id_1,
        ]);

        // Unsubscribe the first peer again and verify that the subscription is removed
        process_unsubscription_for_peer(&consensus_publisher, &peer_network_id_1);
        verify_active_subscribers(&consensus_publisher, 1, vec![&peer_network_id_2], vec![
            &peer_network_id_1,
        ]);

        // Unsubscribe the second peer and verify that the subscription is removed
        process_unsubscription_for_peer(&consensus_publisher, &peer_network_id_2);
        verify_active_subscribers(&consensus_publisher, 0, vec![], vec![
            &peer_network_id_1,
            &peer_network_id_2,
        ]);
    }

    #[tokio::test]
    async fn test_publish_message() {
        // Create a network client
        let network_id = NetworkId::Public;
        let peers_and_metadata = PeersAndMetadata::new(&[network_id]);
        let network_client =
            NetworkClient::new(vec![], vec![], hashmap![], peers_and_metadata.clone());
        let consensus_observer_client = Arc::new(ConsensusObserverClient::new(network_client));

        // Create a consensus publisher
        let (consensus_publisher, mut outbound_message_receiver) = ConsensusPublisher::new(
            ConsensusObserverConfig::default(),
            consensus_observer_client,
        );

        // Subscribe a new peer to consensus updates
        let peer_network_id_1 = PeerNetworkId::new(network_id, PeerId::random());
        process_subscription_for_peer(&consensus_publisher, &peer_network_id_1);

        // Publish a message to the active subscribers
        let ordered_block_message = ConsensusObserverMessage::new_ordered_block_message(
            vec![],
            LedgerInfoWithSignatures::new(
                LedgerInfo::new(BlockInfo::empty(), HashValue::zero()),
                AggregateSignature::empty(),
            ),
            false,
        );
        consensus_publisher.publish_message(ordered_block_message.clone());

        // Verify that the message was sent to the outbound message receiver
        let (peer_network_id, message) = outbound_message_receiver.next().await.unwrap();
        assert_eq!(peer_network_id, peer_network_id_1);
        assert_eq!(message, ordered_block_message);

        // Add several peers to the active subscribers
        let mut additional_peer_network_ids = vec![];
        for _ in 0..10 {
            let peer_network_id = PeerNetworkId::new(network_id, PeerId::random());
            process_subscription_for_peer(&consensus_publisher, &peer_network_id);
            additional_peer_network_ids.push(peer_network_id);
        }

        // Publish a message to the active subscribers
        let transaction_payload = BlockTransactionPayload::new_quorum_store_inline_hybrid(
            vec![],
            vec![],
            Some(10),
            Some(10_000),
            vec![],
            true,
        );
        let block_payload_message = ConsensusObserverMessage::new_block_payload_message(
            BlockInfo::empty(),
            transaction_payload,
        );
        consensus_publisher.publish_message(block_payload_message.clone());

        // Verify that the message was sent to all active subscribers
        let num_expected_messages = additional_peer_network_ids.len() + 1;
        for _ in 0..num_expected_messages {
            let (peer_network_id, message) = outbound_message_receiver.next().await.unwrap();
            assert!(
                additional_peer_network_ids.contains(&peer_network_id)
                    || peer_network_id == peer_network_id_1
            );
            assert_eq!(message, block_payload_message);
        }

        // Unsubscribe the first peer from consensus updates
        process_unsubscription_for_peer(&consensus_publisher, &peer_network_id_1);

        // Publish another message to the active subscribers
        let commit_decision_message =
            ConsensusObserverMessage::new_commit_decision_message(LedgerInfoWithSignatures::new(
                LedgerInfo::new(BlockInfo::empty(), HashValue::zero()),
                AggregateSignature::empty(),
            ));
        consensus_publisher.publish_message(commit_decision_message.clone());

        // Verify that the message was sent to all active subscribers except the first peer
        for _ in 0..additional_peer_network_ids.len() {
            let (peer_network_id, message) = outbound_message_receiver.next().await.unwrap();
            assert!(additional_peer_network_ids.contains(&peer_network_id));
            assert_eq!(message, commit_decision_message);
        }

        // Unsubscribe the remaining peers from consensus updates
        for peer_network_id in additional_peer_network_ids {
            process_unsubscription_for_peer(&consensus_publisher, &peer_network_id);
        }

        // Publish another message to the active subscribers
        let block_payload_message = ConsensusObserverMessage::new_block_payload_message(
            BlockInfo::empty(),
            BlockTransactionPayload::empty(),
        );
        consensus_publisher.publish_message(block_payload_message.clone());

        // Verify that no messages were sent to the outbound message receiver
        assert!(outbound_message_receiver.next().now_or_never().is_none());
    }

    /// Processes a subscription request for the given peer
    fn process_subscription_for_peer(
        consensus_publisher: &ConsensusPublisher,
        peer_network_id: &PeerNetworkId,
    ) {
        // Create the subscribe message
        let network_message = ConsensusPublisherNetworkMessage::new(
            *peer_network_id,
            ConsensusObserverRequest::Subscribe,
            ResponseSender::new_for_test(),
        );

        // Process the subscription request
        consensus_publisher.process_network_message(network_message);
    }

    /// Processes an unsubscription request for the given peer
    fn process_unsubscription_for_peer(
        consensus_publisher: &ConsensusPublisher,
        peer_network_id: &PeerNetworkId,
    ) {
        // Create the unsubscribe message
        let network_message = ConsensusPublisherNetworkMessage::new(
            *peer_network_id,
            ConsensusObserverRequest::Unsubscribe,
            ResponseSender::new_for_test(),
        );

        // Process the unsubscription request
        consensus_publisher.process_network_message(network_message);
    }

    /// Verifies the active subscribers has the expected size and contains the expected peers
    fn verify_active_subscribers(
        consensus_publisher: &ConsensusPublisher,
        expected_size: usize,
        expected_peers: Vec<&PeerNetworkId>,
        unexpected_peers: Vec<&PeerNetworkId>,
    ) {
        // Verify the number of active subscribers
        let active_subscribers = consensus_publisher.get_active_subscribers();
        assert_eq!(active_subscribers.len(), expected_size);

        // Verify that the active subscribers contains the expected peers
        for peer_network_id in expected_peers {
            assert!(active_subscribers.contains(peer_network_id));
        }

        // Verify that the active subscribers does not contain the unexpected peers
        for peer_network_id in unexpected_peers {
            assert!(!active_subscribers.contains(peer_network_id));
        }
    }
}
