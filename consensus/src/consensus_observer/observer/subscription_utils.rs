// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::{
    common::logging::{LogEntry, LogSchema},
    network::{
        observer_client::ConsensusObserverClient,
        observer_message::{
            ConsensusObserverMessage, ConsensusObserverRequest, ConsensusObserverResponse,
        },
    },
    observer::subscription::ConsensusObserverSubscription,
    publisher::consensus_publisher::ConsensusPublisher,
};
use aptos_config::{config::ConsensusObserverConfig, network_id::PeerNetworkId};
use aptos_logger::{error, info, warn};
use aptos_network::{
    application::{interface::NetworkClient, metadata::PeerMetadata},
    ProtocolId,
};
use aptos_storage_interface::DbReader;
use aptos_time_service::TimeService;
use ordered_float::OrderedFloat;
use std::{
    collections::{BTreeMap, HashMap},
    sync::Arc,
};

// 缺少 ping latency 元数据时使用的最大延迟占位值。
const MAX_PING_LATENCY_SECS: f64 = 10_000.0;

/// 尝试从已连接 peers 中创建指定数量的新订阅。
///
/// active subscriptions、不健康 subscriptions，以及已经订阅本节点 publisher 的 peers
/// 都会被排除，避免双向订阅或立即重试失败 peer。
pub async fn create_new_subscriptions(
    consensus_observer_config: ConsensusObserverConfig,
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    db_reader: Arc<dyn DbReader>,
    time_service: TimeService,
    connected_peers_and_metadata: HashMap<PeerNetworkId, PeerMetadata>,
    num_subscriptions_to_create: usize,
    active_subscription_peers: Vec<PeerNetworkId>,
    unhealthy_subscription_peers: Vec<PeerNetworkId>,
) -> Vec<ConsensusObserverSubscription> {
    // 按订阅优先级排序候选 peers。
    let mut sorted_potential_peers = match sort_peers_for_subscriptions(
        connected_peers_and_metadata,
        active_subscription_peers,
        unhealthy_subscription_peers,
        consensus_publisher,
    ) {
        Some(sorted_peers) => sorted_peers,
        None => {
            error!(LogSchema::new(LogEntry::ConsensusObserver)
                .message("Failed to sort peers for subscription requests!"));
            return vec![];
        },
    };

    // 没有候选 peer 时直接返回。
    if sorted_potential_peers.is_empty() {
        warn!(LogSchema::new(LogEntry::ConsensusObserver)
            .message("There are no potential peers to subscribe to!"));
        return vec![];
    }

    // 按排序结果依次尝试创建订阅。
    let mut created_subscriptions = vec![];
    for _ in 0..num_subscriptions_to_create {
        // 候选 peer 耗尽时提前结束。
        if sorted_potential_peers.is_empty() {
            info!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "There are no more potential peers to subscribe to! \
                    Num created subscriptions: {:?}",
                    created_subscriptions.len()
                ))
            );
            break;
        }

        // 尝试创建一个新订阅。
        let (observer_subscription, failed_subscription_peers) = create_single_subscription(
            consensus_observer_config,
            consensus_observer_client.clone(),
            db_reader.clone(),
            sorted_potential_peers.clone(),
            time_service.clone(),
        )
        .await;

        // 从候选集中移除本轮失败的 peers，避免重复请求。
        sorted_potential_peers.retain(|peer| !failed_subscription_peers.contains(peer));

        // 处理创建成功的订阅。
        if let Some(observer_subscription) = observer_subscription {
            // 从候选集中移除已成功订阅的 peer。
            sorted_potential_peers
                .retain(|peer| *peer != observer_subscription.get_peer_network_id());

            // 将新订阅加入结果列表。
            created_subscriptions.push(observer_subscription);
        }
    }

    // 返回成功创建的订阅列表。
    created_subscriptions
}

/// 从排序后的候选 peer 列表中创建一个订阅。
///
/// 返回成功创建的订阅，以及本次尝试失败的 peers，供调用方从候选集中剔除。
async fn create_single_subscription(
    consensus_observer_config: ConsensusObserverConfig,
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    db_reader: Arc<dyn DbReader>,
    sorted_potential_peers: Vec<PeerNetworkId>,
    time_service: TimeService,
) -> (Option<ConsensusObserverSubscription>, Vec<PeerNetworkId>) {
    let mut peers_with_failed_attempts = vec![];
    for potential_peer in sorted_potential_peers {
        // 记录订阅尝试。
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Attempting to subscribe to potential peer: {}!",
                potential_peer
            ))
        );

        // 发送 Subscribe RPC 并等待 ACK。
        let subscription_request = ConsensusObserverRequest::Subscribe;
        let request_timeout_ms = consensus_observer_config.network_request_timeout_ms;
        let response = consensus_observer_client
            .send_rpc_request_to_peer(&potential_peer, subscription_request, request_timeout_ms)
            .await;

        // 根据响应决定是否创建本地订阅状态。
        match response {
            Ok(ConsensusObserverResponse::SubscribeAck) => {
                // 记录订阅成功。
                info!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Successfully subscribed to peer: {}!",
                        potential_peer
                    ))
                );

                // 创建本地 subscription 对象。
                let subscription = ConsensusObserverSubscription::new(
                    consensus_observer_config,
                    db_reader.clone(),
                    potential_peer,
                    time_service.clone(),
                );

                // 返回成功订阅及此前失败 peers。
                return (Some(subscription), peers_with_failed_attempts);
            },
            Ok(response) => {
                // 收到非预期响应，视为该 peer 订阅失败。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Got unexpected response type for subscription request: {:?}",
                        response.get_label()
                    ))
                );

                // 记录失败 peer。
                peers_with_failed_attempts.push(potential_peer);
            },
            Err(error) => {
                // 发送订阅 RPC 失败。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to send subscription request to peer: {}! Error: {:?}",
                        potential_peer, error
                    ))
                );

                // 记录失败 peer。
                peers_with_failed_attempts.push(potential_peer);
            },
        }
    }

    // 所有候选 peer 都尝试失败。
    (None, peers_with_failed_attempts)
}

/// 从 peer metadata 读取该 peer 距 validator set 的距离。
fn get_distance_for_peer(
    peer_network_id: &PeerNetworkId,
    peer_metadata: &PeerMetadata,
) -> Option<u64> {
    // 读取 peer monitoring metadata 中的 validator distance。
    let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
    let distance = peer_monitoring_metadata
        .latest_network_info_response
        .as_ref()
        .map(|response| response.distance_from_validators);

    // 缺少 distance 时记录告警。
    if distance.is_none() {
        warn!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Unable to get distance for peer! Peer: {:?}",
                peer_network_id
            ))
        );
    }

    distance
}

/// 从 peer metadata 读取该 peer 的平均 ping latency。
fn get_latency_for_peer(
    peer_network_id: &PeerNetworkId,
    peer_metadata: &PeerMetadata,
) -> Option<f64> {
    // 读取 peer monitoring metadata 中的 ping latency。
    let peer_monitoring_metadata = peer_metadata.get_peer_monitoring_metadata();
    let latency = peer_monitoring_metadata.average_ping_latency_secs;

    // 缺少 latency 时记录告警。
    if latency.is_none() {
        warn!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Unable to get latency for peer! Peer: {:?}",
                peer_network_id
            ))
        );
    }

    latency
}

/// 生成用于订阅请求的排序 peer 列表。
///
/// active、不健康和已经订阅本节点的 peers 都会被排除。
fn sort_peers_for_subscriptions(
    mut connected_peers_and_metadata: HashMap<PeerNetworkId, PeerMetadata>,
    active_subscription_peers: Vec<PeerNetworkId>,
    unhealthy_subscription_peers: Vec<PeerNetworkId>,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
) -> Option<Vec<PeerNetworkId>> {
    // 排除已经订阅的 peers。
    for active_subscription_peer in active_subscription_peers {
        let _ = connected_peers_and_metadata.remove(&active_subscription_peer);
    }

    // 排除刚被判定不健康的 peers。
    for unhealthy_peer in unhealthy_subscription_peers {
        let _ = connected_peers_and_metadata.remove(&unhealthy_peer);
    }

    // 排除当前已经订阅本节点 publisher 的 peers，避免互相订阅。
    if let Some(consensus_publisher) = consensus_publisher {
        for peer_network_id in consensus_publisher.get_active_subscribers() {
            let _ = connected_peers_and_metadata.remove(&peer_network_id);
        }
    }

    // 按订阅最优性排序剩余 peers。
    let sorted_peers = sort_peers_by_subscription_optimality(&connected_peers_and_metadata);

    // 返回排序后的 peers。
    Some(sorted_peers)
}

/// 按订阅最优性对 peers 排序。
///
/// 排序先看距离 validator set 的距离，再看 ping latency，两个值越低越优。没有
/// consensus observer 协议支持的 peer 会被过滤；缺少 metadata 的 peer 使用较差的
/// 默认值，因此优先级较低。
pub fn sort_peers_by_subscription_optimality(
    peers_and_metadata: &HashMap<PeerNetworkId, PeerMetadata>,
) -> Vec<PeerNetworkId> {
    // 按 validator distance 分组 peers，即 distance -> [(peer, latency)]。
    let mut unsupported_peers = Vec::new();
    let mut peers_and_latencies_by_distance = BTreeMap::new();
    for (peer_network_id, peer_metadata) in peers_and_metadata {
        // 只考虑同时支持 observer direct send 和 RPC 的 peers。
        if !supports_consensus_observer(peer_metadata) {
            unsupported_peers.push(*peer_network_id);
            continue; // 跳过不支持 consensus observer 的 peer。
        }

        // 获取该 peer 的 distance 和 latency。
        let distance = get_distance_for_peer(peer_network_id, peer_metadata);
        let latency = get_latency_for_peer(peer_network_id, peer_metadata);

        // 缺少 distance 时使用最大 distance。
        let distance =
            distance.unwrap_or(aptos_peer_monitoring_service_types::MAX_DISTANCE_FROM_VALIDATORS);

        // 缺少 latency 时使用较大的 latency。
        let latency = latency.unwrap_or(MAX_PING_LATENCY_SECS);

        // 将 peer 和 latency 加入对应 distance 分组。
        peers_and_latencies_by_distance
            .entry(distance)
            .or_insert_with(Vec::new)
            .push((*peer_network_id, OrderedFloat(latency)));
    }

    // 记录不支持 consensus observer 的 peers。
    if !unsupported_peers.is_empty() {
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Found {} peers that don't support consensus observer! Peers: {:?}",
                unsupported_peers.len(),
                unsupported_peers
            ))
        );
    }

    // BTreeMap 按 distance 升序遍历；每个 distance 分组内部再按 latency 升序排序。
    let mut sorted_peers_and_latencies = Vec::new();
    for (_, mut peers_and_latencies) in peers_and_latencies_by_distance {
        // 按 latency 排序同 distance peers。
        peers_and_latencies.sort_by_key(|(_, latency)| *latency);

        // 按排序结果追加到总列表。
        sorted_peers_and_latencies.extend(peers_and_latencies);
    }

    // 记录排序结果，便于诊断订阅选择。
    info!(
        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
            "Sorted {} peers by subscription optimality! Peers and latencies: {:?}",
            sorted_peers_and_latencies.len(),
            sorted_peers_and_latencies
        ))
    );

    // 只返回 peer id，不暴露排序用 latency。
    sorted_peers_and_latencies
        .into_iter()
        .map(|(peer, _)| peer)
        .collect()
}

/// 当 peer metadata 显示同时支持 observer direct send 和 RPC 时返回 true。
fn supports_consensus_observer(peer_metadata: &PeerMetadata) -> bool {
    peer_metadata.supports_protocol(ProtocolId::ConsensusObserver)
        && peer_metadata.supports_protocol(ProtocolId::ConsensusObserverRpc)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_channels::{aptos_channel, message_queues::QueueStyle};
    use aptos_config::{config::PeerRole, network_id::NetworkId};
    use aptos_netcore::transport::ConnectionOrigin;
    use aptos_network::{
        application::storage::PeersAndMetadata,
        peer_manager::{ConnectionRequestSender, PeerManagerRequest, PeerManagerRequestSender},
        protocols::{
            network::{NetworkSender, NewNetworkSender},
            wire::handshake::v1::{MessagingProtocolVersion, ProtocolIdSet},
        },
        transport::{ConnectionId, ConnectionMetadata},
    };
    use aptos_peer_monitoring_service_types::{
        response::NetworkInformationResponse, PeerMonitoringMetadata,
    };
    use aptos_storage_interface::Result;
    use aptos_types::{network_address::NetworkAddress, transaction::Version, PeerId};
    use bytes::Bytes;
    use futures::StreamExt;
    use mockall::mock;
    use std::collections::HashSet;

    // This is a simple mock of the DbReader (it generates a MockDatabaseReader)
    mock! {
        pub DatabaseReader {}
        impl DbReader for DatabaseReader {
            fn get_latest_ledger_info_version(&self) -> Result<Version>;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_create_new_subscriptions() {
        // Create a consensus observer config and client
        let consensus_observer_config = ConsensusObserverConfig::default();
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, mut peer_manager_request_receivers) =
            create_consensus_observer_client(network_ids);

        // Create a list of connected peers (one per network)
        let mut connected_peers = vec![];
        for network_id in &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public] {
            // Create a new peer
            let peer_network_id = create_peer_and_connection(
                *network_id,
                peers_and_metadata.clone(),
                get_distance_from_validators(network_id),
                None,
                true,
            );

            // Add the peer to the list of sorted peers
            connected_peers.push(peer_network_id);
        }

        // Get the connected peers and metadata
        let connected_peers_and_metadata = peers_and_metadata
            .get_connected_peers_and_metadata()
            .unwrap();

        // Spawn the subscription creation task to create 2 subscriptions
        let num_subscriptions_to_create = 2;
        let subscription_creation_handle = tokio::spawn(async move {
            create_new_subscriptions(
                consensus_observer_config,
                consensus_observer_client.clone(),
                None,
                Arc::new(MockDatabaseReader::new()),
                TimeService::mock(),
                connected_peers_and_metadata,
                num_subscriptions_to_create,
                vec![],
                vec![],
            )
            .await
        });

        // Handle the peer manager requests made by the subscription creation task.
        // The VFN peer should fail the subscription request.
        for connected_peer in &connected_peers {
            let network_id = connected_peer.network_id();
            handle_next_subscription_request(
                network_id,
                &mut peer_manager_request_receivers,
                network_id != NetworkId::Vfn, // The VFN peer should fail the subscription request
            )
            .await;
        }

        // Wait for the subscription creation task to complete
        let consensus_observer_subscriptions = subscription_creation_handle.await.unwrap();

        // Verify the number of created subscriptions
        assert_eq!(
            consensus_observer_subscriptions.len(),
            num_subscriptions_to_create
        );

        // Verify the created subscription peers
        let first_peer = *connected_peers.first().unwrap();
        let last_peer = *connected_peers.last().unwrap();
        let expected_subscription_peers = [first_peer, last_peer];
        for consensus_observer_subscription in consensus_observer_subscriptions {
            let peer_network_id = consensus_observer_subscription.get_peer_network_id();
            assert!(expected_subscription_peers.contains(&peer_network_id));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_create_new_subscriptions_active_peers() {
        // Create a consensus observer config and client
        let consensus_observer_config = ConsensusObserverConfig::default();
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, mut peer_manager_request_receivers) =
            create_consensus_observer_client(network_ids);

        // Create a list of connected peers (one per network)
        let mut connected_peers = vec![];
        for network_id in &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public] {
            // Create a new peer
            let peer_network_id = create_peer_and_connection(
                *network_id,
                peers_and_metadata.clone(),
                get_distance_from_validators(network_id),
                None,
                true,
            );

            // Add the peer to the list of sorted peers
            connected_peers.push(peer_network_id);
        }

        // Get the connected peers and metadata
        let connected_peers_and_metadata = peers_and_metadata
            .get_connected_peers_and_metadata()
            .unwrap();

        // Spawn the subscription creation task to create 2 subscriptions,
        // but mark the validator peer as an active subscription.
        let num_subscriptions_to_create = 2;
        let active_subscription_peers = vec![connected_peers[0]];
        let subscription_creation_handle = tokio::spawn(async move {
            create_new_subscriptions(
                consensus_observer_config,
                consensus_observer_client.clone(),
                None,
                Arc::new(MockDatabaseReader::new()),
                TimeService::mock(),
                connected_peers_and_metadata,
                num_subscriptions_to_create,
                active_subscription_peers,
                vec![],
            )
            .await
        });

        // Handle the peer manager requests made by the subscription creation task
        for connected_peer in &connected_peers {
            // If the peer is the validator, we should not expect a subscription request
            let network_id = connected_peer.network_id();
            if network_id.is_validator_network() {
                continue;
            }

            // Otherwise, handle the subscription request
            handle_next_subscription_request(network_id, &mut peer_manager_request_receivers, true)
                .await;
        }

        // Wait for the subscription creation task to complete
        let consensus_observer_subscriptions = subscription_creation_handle.await.unwrap();

        // Verify the number of created subscriptions
        assert_eq!(
            consensus_observer_subscriptions.len(),
            num_subscriptions_to_create
        );

        // Verify the created subscription peers
        let first_peer = connected_peers[1];
        let last_peer = connected_peers[2];
        let expected_subscription_peers = [first_peer, last_peer];
        for consensus_observer_subscription in consensus_observer_subscriptions {
            let peer_network_id = consensus_observer_subscription.get_peer_network_id();
            assert!(expected_subscription_peers.contains(&peer_network_id));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_create_new_subscriptions_unhealthy_peers() {
        // Create a consensus observer config and client
        let consensus_observer_config = ConsensusObserverConfig::default();
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, mut peer_manager_request_receivers) =
            create_consensus_observer_client(network_ids);

        // Create a list of connected peers (one per network)
        let mut connected_peers = vec![];
        for network_id in &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public] {
            // Create a new peer
            let peer_network_id = create_peer_and_connection(
                *network_id,
                peers_and_metadata.clone(),
                get_distance_from_validators(network_id),
                None,
                true,
            );

            // Add the peer to the list of sorted peers
            connected_peers.push(peer_network_id);
        }

        // Get the connected peers and metadata
        let connected_peers_and_metadata = peers_and_metadata
            .get_connected_peers_and_metadata()
            .unwrap();

        // Spawn the subscription creation task to create 2 subscriptions,
        // but mark the VFN peer as an unhealthy subscription.
        let num_subscriptions_to_create = 2;
        let unhealthy_subscription_peers = vec![connected_peers[1]];
        let subscription_creation_handle = tokio::spawn(async move {
            create_new_subscriptions(
                consensus_observer_config,
                consensus_observer_client.clone(),
                None,
                Arc::new(MockDatabaseReader::new()),
                TimeService::mock(),
                connected_peers_and_metadata,
                num_subscriptions_to_create,
                vec![],
                unhealthy_subscription_peers,
            )
            .await
        });

        // Handle the peer manager requests made by the subscription creation task
        for connected_peer in &connected_peers {
            // If the peer is the VFN, we should not expect a subscription request
            let network_id = connected_peer.network_id();
            if network_id.is_vfn_network() {
                continue;
            }

            // Otherwise, handle the subscription request
            handle_next_subscription_request(network_id, &mut peer_manager_request_receivers, true)
                .await;
        }

        // Wait for the subscription creation task to complete
        let consensus_observer_subscriptions = subscription_creation_handle.await.unwrap();

        // Verify the number of created subscriptions
        assert_eq!(
            consensus_observer_subscriptions.len(),
            num_subscriptions_to_create
        );

        // Verify the created subscription peers
        let first_peer = connected_peers[0];
        let last_peer = connected_peers[2];
        let expected_subscription_peers = [first_peer, last_peer];
        for consensus_observer_subscription in consensus_observer_subscriptions {
            let peer_network_id = consensus_observer_subscription.get_peer_network_id();
            assert!(expected_subscription_peers.contains(&peer_network_id));
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_create_new_subscriptions_multiple() {
        // Create a consensus observer config and client
        let consensus_observer_config = ConsensusObserverConfig::default();
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, mut peer_manager_request_receivers) =
            create_consensus_observer_client(network_ids);

        // Create a list of connected peers (one per network)
        let mut connected_peers = vec![];
        for network_id in &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public] {
            // Create a new peer
            let peer_network_id = create_peer_and_connection(
                *network_id,
                peers_and_metadata.clone(),
                get_distance_from_validators(network_id),
                None,
                true,
            );

            // Add the peer to the list of sorted peers
            connected_peers.push(peer_network_id);
        }

        // Create multiple sets of subscriptions and verify the results
        for num_subscriptions_to_create in [0, 1, 2, 3, 10] {
            // Determine the expected subscription peers
            let expected_subscription_peers = connected_peers
                .iter()
                .take(num_subscriptions_to_create)
                .cloned()
                .collect();

            // Create the subscriptions and verify the result
            create_and_verify_subscriptions(
                consensus_observer_config,
                peers_and_metadata.clone(),
                consensus_observer_client.clone(),
                &mut peer_manager_request_receivers,
                num_subscriptions_to_create,
                expected_subscription_peers,
            )
            .await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn test_create_single_subscription() {
        // Create a consensus observer config and client
        let consensus_observer_config = ConsensusObserverConfig::default();
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, mut peer_manager_request_receivers) =
            create_consensus_observer_client(network_ids);

        // Create a list of connected peers (one per network)
        let mut connected_peers = vec![];
        for network_id in &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public] {
            // Create a new peer
            let peer_network_id =
                create_peer_and_connection(*network_id, peers_and_metadata.clone(), 0, None, true);

            // Add the peer to the list of sorted peers
            connected_peers.push(peer_network_id);
        }

        // Spawn the subscription creation task
        let sorted_potential_peers = connected_peers.clone();
        let subscription_creation_handle = tokio::spawn(async move {
            create_single_subscription(
                consensus_observer_config,
                consensus_observer_client.clone(),
                Arc::new(MockDatabaseReader::new()),
                sorted_potential_peers,
                TimeService::mock(),
            )
            .await
        });

        // Handle the peer manager requests made by the subscription creation task.
        // We should only respond successfully to the peer on the public network.
        handle_next_subscription_request(
            NetworkId::Validator,
            &mut peer_manager_request_receivers,
            false,
        )
        .await;
        handle_next_subscription_request(
            NetworkId::Vfn,
            &mut peer_manager_request_receivers,
            false,
        )
        .await;
        handle_next_subscription_request(
            NetworkId::Public,
            &mut peer_manager_request_receivers,
            true,
        )
        .await;

        // Wait for the subscription creation task to complete
        let (observer_subscription, failed_subscription_peers) =
            subscription_creation_handle.await.unwrap();

        // Verify that the public peer was successfully subscribed to
        assert_eq!(
            &observer_subscription.unwrap().get_peer_network_id(),
            connected_peers.last().unwrap()
        );

        // Verify that the other peers failed our subscription attempts
        let expected_failed_peers = connected_peers.iter().take(2).cloned().collect::<Vec<_>>();
        assert_eq!(failed_subscription_peers, expected_failed_peers);
    }

    #[test]
    fn test_sort_peers_by_distance_and_latency() {
        // Sort an empty list of peers
        let peers_and_metadata = HashMap::new();
        assert!(sort_peers_by_subscription_optimality(&peers_and_metadata).is_empty());

        // Create a list of peers with empty metadata
        let peers_and_metadata = create_peers_and_metadata(true, true, true, 10);

        // Sort the peers and verify the results
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers.len(), 10);

        // Create a list of peers with valid metadata
        let peers_and_metadata = create_peers_and_metadata(false, false, true, 10);

        // Sort the peers
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);

        // Verify the order of the peers
        verify_increasing_distance_latencies(&peers_and_metadata, &sorted_peers);
        assert_eq!(sorted_peers.len(), 10);

        // Create a list of peers with and without metadata
        let mut peers_and_metadata = create_peers_and_metadata(false, false, true, 10);
        peers_and_metadata.extend(create_peers_and_metadata(true, false, true, 10));
        peers_and_metadata.extend(create_peers_and_metadata(false, true, true, 10));
        peers_and_metadata.extend(create_peers_and_metadata(true, true, true, 10));

        // Sort the peers
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers.len(), 40);

        // Verify the order of the first 20 peers
        let (first_20_peers, sorted_peers) = sorted_peers.split_at(20);
        verify_increasing_distance_latencies(&peers_and_metadata, first_20_peers);

        // Verify that the next 10 peers only have latency metadata
        let (next_10_peers, sorted_peers) = sorted_peers.split_at(10);
        for sorted_peer in next_10_peers {
            let peer_metadata = peers_and_metadata.get(sorted_peer).unwrap();
            assert!(get_distance_for_peer(sorted_peer, peer_metadata).is_none());
            assert!(get_latency_for_peer(sorted_peer, peer_metadata).is_some());
        }

        // Verify that the last 10 peers have no metadata
        let (last_10_peers, remaining_peers) = sorted_peers.split_at(10);
        for sorted_peer in last_10_peers {
            let peer_metadata = peers_and_metadata.get(sorted_peer).unwrap();
            assert!(get_distance_for_peer(sorted_peer, peer_metadata).is_none());
            assert!(get_latency_for_peer(sorted_peer, peer_metadata).is_none());
        }
        assert!(remaining_peers.is_empty());
    }

    #[test]
    fn test_sort_peers_by_distance_and_latency_filter() {
        // Sort an empty list of peers
        let peers_and_metadata = HashMap::new();
        assert!(sort_peers_by_subscription_optimality(&peers_and_metadata).is_empty());

        // Create a list of peers with empty metadata (with consensus observer support)
        let peers_and_metadata = create_peers_and_metadata(true, true, true, 10);

        // Sort the peers and verify the results
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers.len(), 10);

        // Create a list of peers with empty metadata (without consensus observer support)
        let peers_and_metadata = create_peers_and_metadata(true, true, false, 10);

        // Sort the peers and verify the results
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert!(sorted_peers.is_empty());

        // Create a list of peers with valid metadata (without consensus observer support)
        let peers_and_metadata = create_peers_and_metadata(false, false, false, 10);

        // Sort the peers and verify the results
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert!(sorted_peers.is_empty());

        // Create a list of peers with empty metadata (with and without consensus observer support)
        let mut peers_and_metadata = create_peers_and_metadata(true, true, true, 5);
        peers_and_metadata.extend(create_peers_and_metadata(true, true, false, 50));

        // Sort the peers and verify the results (only the supported peers are sorted)
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers.len(), 5);

        // Create a list of peers with valid metadata (with and without consensus observer support)
        let mut peers_and_metadata = create_peers_and_metadata(false, false, true, 50);
        peers_and_metadata.extend(create_peers_and_metadata(false, false, false, 10));

        // Sort the peers and verify the results (only the supported peers are sorted)
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers.len(), 50);

        // Create a list of peers with valid metadata (with and without consensus observer support)
        let supported_peer_and_metadata = create_peers_and_metadata(false, false, true, 1);
        let unsupported_peer_and_metadata = create_peers_and_metadata(false, false, false, 1);
        let mut peers_and_metadata = HashMap::new();
        peers_and_metadata.extend(supported_peer_and_metadata.clone());
        peers_and_metadata.extend(unsupported_peer_and_metadata);

        // Sort the peers and verify the results (only the supported peer is sorted)
        let supported_peer = supported_peer_and_metadata.keys().next().unwrap();
        let sorted_peers = sort_peers_by_subscription_optimality(&peers_and_metadata);
        assert_eq!(sorted_peers, vec![*supported_peer]);
    }

    #[tokio::test]
    async fn test_sort_peers_for_subscriptions() {
        // Create a consensus observer client
        let network_ids = &[NetworkId::Validator, NetworkId::Vfn, NetworkId::Public];
        let (peers_and_metadata, consensus_observer_client, _) =
            create_consensus_observer_client(network_ids);

        // Create a consensus publisher
        let consensus_observer_config = ConsensusObserverConfig::default();
        let (consensus_publisher, _) =
            ConsensusPublisher::new(consensus_observer_config, consensus_observer_client.clone());
        let consensus_publisher = Arc::new(consensus_publisher);

        // Sort the peers and verify that no peers are returned
        let sorted_peers = sort_subscription_peers(
            consensus_publisher.clone(),
            peers_and_metadata.clone(),
            vec![],
            vec![],
        );
        assert!(sorted_peers.is_empty());

        // Add a connected validator peer, VFN peer and public peer
        for network_id in network_ids {
            create_peer_and_connection(
                *network_id,
                peers_and_metadata.clone(),
                get_distance_from_validators(network_id),
                None,
                true,
            );
        }

        // Sort the peers and verify the ordering (according to distance)
        let sorted_peers = sort_subscription_peers(
            consensus_publisher.clone(),
            peers_and_metadata.clone(),
            vec![],
            vec![],
        );
        assert_eq!(sorted_peers[0].network_id(), NetworkId::Validator);
        assert_eq!(sorted_peers[1].network_id(), NetworkId::Vfn);
        assert_eq!(sorted_peers[2].network_id(), NetworkId::Public);
        assert_eq!(sorted_peers.len(), 3);

        // Sort the peers, but mark the validator as unhealthy (so it's ignored)
        let sorted_peer_subset = sort_subscription_peers(
            consensus_publisher.clone(),
            peers_and_metadata.clone(),
            vec![],
            vec![sorted_peers[0]],
        );
        assert_eq!(sorted_peer_subset[0].network_id(), NetworkId::Vfn);
        assert_eq!(sorted_peer_subset[1].network_id(), NetworkId::Public);
        assert_eq!(sorted_peer_subset.len(), 2);

        // Sort the peers, but mark the VFN and validator as active subscriptions (so they're ignored)
        let sorted_peer_subset = sort_subscription_peers(
            consensus_publisher.clone(),
            peers_and_metadata.clone(),
            vec![sorted_peers[0], sorted_peers[1]],
            vec![],
        );
        assert_eq!(sorted_peer_subset[0].network_id(), NetworkId::Public);
        assert_eq!(sorted_peer_subset.len(), 1);

        // Create a consensus publisher with the PFN as an active subscriber
        let consensus_publisher_with_subscribers =
            Arc::new(ConsensusPublisher::new_with_active_subscribers(
                consensus_observer_config,
                consensus_observer_client.clone(),
                HashSet::from_iter(vec![sorted_peers[2]]),
            ));

        // Sort the peers, and verify the PFN is ignored (since it's an active subscriber)
        let sorted_peer_subset = sort_subscription_peers(
            consensus_publisher_with_subscribers,
            peers_and_metadata.clone(),
            vec![],
            vec![],
        );
        assert_eq!(sorted_peer_subset[0].network_id(), NetworkId::Validator);
        assert_eq!(sorted_peer_subset[1].network_id(), NetworkId::Vfn);
        assert_eq!(sorted_peer_subset.len(), 2);

        // Remove all the peers and verify that no peers are returned upon sorting
        for peer_network_id in sorted_peers {
            remove_peer_and_connection(peers_and_metadata.clone(), peer_network_id);
        }
        let sorted_peers = sort_subscription_peers(
            consensus_publisher.clone(),
            peers_and_metadata.clone(),
            vec![],
            vec![],
        );
        assert!(sorted_peers.is_empty());

        // Add multiple validator peers, with different latencies
        let mut validator_peers = vec![];
        for ping_latency_secs in [0.9, 0.8, 0.5, 0.1, 0.05] {
            let validator_peer = create_peer_and_connection(
                NetworkId::Validator,
                peers_and_metadata.clone(),
                0,
                Some(ping_latency_secs),
                true,
            );
            validator_peers.push(validator_peer);
        }

        // Sort the peers and verify the ordering (according to latency)
        let sorted_peers = sort_subscription_peers(
            consensus_publisher,
            peers_and_metadata.clone(),
            vec![],
            vec![],
        );
        let expected_peers = validator_peers.into_iter().rev().collect::<Vec<_>>();
        assert_eq!(sorted_peers, expected_peers);
    }

    /// Creates new subscriptions and verifies the results
    async fn create_and_verify_subscriptions(
        consensus_observer_config: ConsensusObserverConfig,
        peers_and_metadata: Arc<PeersAndMetadata>,
        consensus_observer_client: Arc<
            ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
        >,
        peer_manager_request_receivers: &mut HashMap<
            NetworkId,
            aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
        >,
        num_subscriptions_to_create: usize,
        expected_subscription_peers: Vec<PeerNetworkId>,
    ) {
        // Get the connected peers and metadata
        let connected_peers_and_metadata = peers_and_metadata
            .get_connected_peers_and_metadata()
            .unwrap();

        // Spawn the subscription creation task
        let subscription_creation_handle = tokio::spawn(async move {
            create_new_subscriptions(
                consensus_observer_config,
                consensus_observer_client.clone(),
                None,
                Arc::new(MockDatabaseReader::new()),
                TimeService::mock(),
                connected_peers_and_metadata,
                num_subscriptions_to_create,
                vec![],
                vec![],
            )
            .await
        });

        // Handle the peer manager requests made by the subscription creation task
        for expected_subscription_peer in &expected_subscription_peers {
            handle_next_subscription_request(
                expected_subscription_peer.network_id(),
                peer_manager_request_receivers,
                true,
            )
            .await;
        }

        // Wait for the subscription creation task to complete
        let consensus_observer_subscriptions = subscription_creation_handle.await.unwrap();

        // Verify the created subscriptions
        assert_eq!(
            consensus_observer_subscriptions.len(),
            expected_subscription_peers.len()
        );
        for subscription in consensus_observer_subscriptions {
            assert!(expected_subscription_peers.contains(&subscription.get_peer_network_id()));
        }
    }

    /// Creates a new connection metadata for testing
    fn create_connection_metadata(
        peer_network_id: PeerNetworkId,
        support_consensus_observer: bool,
    ) -> ConnectionMetadata {
        if support_consensus_observer {
            // Create a protocol set that supports consensus observer
            let protocol_set = ProtocolIdSet::from_iter(vec![
                ProtocolId::ConsensusObserver,
                ProtocolId::ConsensusObserverRpc,
            ]);

            // Create the connection metadata with the protocol set
            ConnectionMetadata::new(
                peer_network_id.peer_id(),
                ConnectionId::default(),
                NetworkAddress::mock(),
                ConnectionOrigin::Inbound,
                MessagingProtocolVersion::V1,
                protocol_set,
                PeerRole::PreferredUpstream,
            )
        } else {
            ConnectionMetadata::mock(peer_network_id.peer_id())
        }
    }

    /// Creates a new consensus observer client, along with the
    /// associated network senders and peers and metadata.
    fn create_consensus_observer_client(
        network_ids: &[NetworkId],
    ) -> (
        Arc<PeersAndMetadata>,
        Arc<ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>>,
        HashMap<NetworkId, aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>>,
    ) {
        // Create the network senders and receivers for each network
        let mut network_senders = HashMap::new();
        let mut peer_manager_request_receivers = HashMap::new();
        for network_id in network_ids {
            // Create the request managers
            let queue_cfg = aptos_channel::Config::new(10).queue_style(QueueStyle::FIFO);
            let (peer_manager_request_sender, peer_manager_request_receiver) = queue_cfg.build();
            let (connected_request_sender, _) = queue_cfg.build();

            // Create the network sender
            let network_sender = NetworkSender::new(
                PeerManagerRequestSender::new(peer_manager_request_sender),
                ConnectionRequestSender::new(connected_request_sender),
            );

            // Save the network sender and the request receiver
            network_senders.insert(*network_id, network_sender);
            peer_manager_request_receivers.insert(*network_id, peer_manager_request_receiver);
        }

        // Create the network client
        let peers_and_metadata = PeersAndMetadata::new(network_ids);
        let network_client = NetworkClient::new(
            vec![ProtocolId::ConsensusObserver],
            vec![ProtocolId::ConsensusObserverRpc],
            network_senders,
            peers_and_metadata.clone(),
        );

        // Create the consensus observer client
        let consensus_observer_client = Arc::new(ConsensusObserverClient::new(network_client));

        (
            peers_and_metadata,
            consensus_observer_client,
            peer_manager_request_receivers,
        )
    }

    /// Creates a new peer with the specified connection metadata
    fn create_peer_and_connection(
        network_id: NetworkId,
        peers_and_metadata: Arc<PeersAndMetadata>,
        distance_from_validators: u64,
        ping_latency_secs: Option<f64>,
        support_consensus_observer: bool,
    ) -> PeerNetworkId {
        // Create the connection metadata
        let peer_network_id = PeerNetworkId::new(network_id, PeerId::random());
        let connection_metadata = if support_consensus_observer {
            // Create a protocol set that supports consensus observer
            let protocol_set = ProtocolIdSet::from_iter(vec![
                ProtocolId::ConsensusObserver,
                ProtocolId::ConsensusObserverRpc,
            ]);

            // Create the connection metadata with the protocol set
            ConnectionMetadata::new(
                peer_network_id.peer_id(),
                ConnectionId::default(),
                NetworkAddress::mock(),
                ConnectionOrigin::Inbound,
                MessagingProtocolVersion::V1,
                protocol_set,
                PeerRole::PreferredUpstream,
            )
        } else {
            ConnectionMetadata::mock(peer_network_id.peer_id())
        };

        // Insert the connection into peers and metadata
        peers_and_metadata
            .insert_connection_metadata(peer_network_id, connection_metadata.clone())
            .unwrap();

        // Update the peer monitoring metadata
        let latest_network_info_response = NetworkInformationResponse {
            connected_peers: BTreeMap::new(),
            distance_from_validators,
        };
        let monitoring_metdata = PeerMonitoringMetadata::new(
            ping_latency_secs,
            ping_latency_secs,
            Some(latest_network_info_response),
            None,
            None,
        );
        peers_and_metadata
            .update_peer_monitoring_metadata(peer_network_id, monitoring_metdata.clone())
            .unwrap();

        peer_network_id
    }

    /// Creates a new peer and metadata for testing
    fn create_peer_and_metadata(
        latency: Option<f64>,
        distance_from_validators: Option<u64>,
        support_consensus_observer: bool,
    ) -> (PeerNetworkId, PeerMetadata) {
        // Create a random peer
        let peer_network_id = PeerNetworkId::random();

        // Create a new peer metadata with the given latency and distance
        let connection_metadata =
            create_connection_metadata(peer_network_id, support_consensus_observer);
        let network_information_response =
            distance_from_validators.map(|distance| NetworkInformationResponse {
                connected_peers: BTreeMap::new(),
                distance_from_validators: distance,
            });
        let peer_monitoring_metadata =
            PeerMonitoringMetadata::new(latency, None, network_information_response, None, None);
        let peer_metadata =
            PeerMetadata::new_for_test(connection_metadata, peer_monitoring_metadata);

        (peer_network_id, peer_metadata)
    }

    /// Creates a list of peers and metadata for testing
    fn create_peers_and_metadata(
        empty_latency: bool,
        empty_distance: bool,
        support_consensus_observer: bool,
        num_peers: u64,
    ) -> HashMap<PeerNetworkId, PeerMetadata> {
        let mut peers_and_metadata = HashMap::new();
        for i in 1..num_peers + 1 {
            // Determine the distance for the peer
            let distance = if empty_distance { None } else { Some(i) };

            // Determine the latency for the peer
            let latency = if empty_latency { None } else { Some(i as f64) };

            // Create a new peer and metadata
            let (peer_network_id, peer_metadata) =
                create_peer_and_metadata(latency, distance, support_consensus_observer);
            peers_and_metadata.insert(peer_network_id, peer_metadata);
        }
        peers_and_metadata
    }

    /// Returns the distance from the validators for the specified network
    fn get_distance_from_validators(network_id: &NetworkId) -> u64 {
        match network_id {
            NetworkId::Validator => 0,
            NetworkId::Vfn => 1,
            NetworkId::Public => 2,
        }
    }

    /// Fetches and handles the next subscription request from the peer manager
    async fn handle_next_subscription_request(
        network_id: NetworkId,
        peer_manager_request_receivers: &mut HashMap<
            NetworkId,
            aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
        >,
        return_successfully: bool,
    ) {
        // Get the request receiver for the given network
        let peer_manager_request_receiver =
            peer_manager_request_receivers.get_mut(&network_id).unwrap();

        // Wait for the next subscription request
        match peer_manager_request_receiver.next().await {
            Some(PeerManagerRequest::SendRpc(_, network_request)) => {
                // Parse the network request
                let data = network_request.data;
                let response_sender = network_request.res_tx;
                let message: ConsensusObserverMessage = bcs::from_bytes(data.as_ref()).unwrap();

                // Process the network message
                match message {
                    ConsensusObserverMessage::Request(request) => {
                        // Verify the request is for a new subscription
                        match request {
                            ConsensusObserverRequest::Subscribe => (),
                            _ => panic!(
                                "Unexpected consensus observer request received: {:?}!",
                                request
                            ),
                        }

                        // Determine the response to send
                        let response = if return_successfully {
                            // Ack the subscription request
                            ConsensusObserverResponse::SubscribeAck
                        } else {
                            // Respond with the wrong message type
                            ConsensusObserverResponse::UnsubscribeAck
                        };
                        let response_message = ConsensusObserverMessage::Response(response);

                        // Send the response to the peer
                        let response_bytes =
                            bcs::to_bytes(&response_message).map(Bytes::from).unwrap();
                        let _ = response_sender.send(Ok(response_bytes));
                    },
                    _ => panic!(
                        "Unexpected consensus observer message type received: {:?}!",
                        message
                    ),
                }
            },
            Some(PeerManagerRequest::SendDirectSend(_, _)) => {
                panic!("Unexpected direct send message received!")
            },
            None => panic!("No subscription request received!"),
        }
    }

    /// Removes the peer and connection metadata for the given peer
    fn remove_peer_and_connection(
        peers_and_metadata: Arc<PeersAndMetadata>,
        peer_network_id: PeerNetworkId,
    ) {
        let peer_metadata = peers_and_metadata
            .get_metadata_for_peer(peer_network_id)
            .unwrap();
        let connection_id = peer_metadata.get_connection_metadata().connection_id;
        peers_and_metadata
            .remove_peer_metadata(peer_network_id, connection_id)
            .unwrap();
    }

    /// A simple helper method that sorts the given peers for a subscription
    fn sort_subscription_peers(
        consensus_publisher: Arc<ConsensusPublisher>,
        peers_and_metadata: Arc<PeersAndMetadata>,
        active_subscription_peers: Vec<PeerNetworkId>,
        unhealthy_subscription_peers: Vec<PeerNetworkId>,
    ) -> Vec<PeerNetworkId> {
        // Get the connected peers and metadata
        let connected_peers_and_metadata = peers_and_metadata
            .get_connected_peers_and_metadata()
            .unwrap();

        // Sort the peers for subscription requests
        sort_peers_for_subscriptions(
            connected_peers_and_metadata,
            unhealthy_subscription_peers,
            active_subscription_peers,
            Some(consensus_publisher),
        )
        .unwrap()
    }

    /// Verifies that the distance and latencies for the peers are in
    /// increasing order (with the distance taking precedence over the latency).
    fn verify_increasing_distance_latencies(
        peers_and_metadata: &HashMap<PeerNetworkId, PeerMetadata>,
        sorted_peers: &[PeerNetworkId],
    ) {
        let mut previous_latency = None;
        let mut previous_distance = 0;
        for sorted_peer in sorted_peers {
            // Get the distance and latency for the peer
            let peer_metadata = peers_and_metadata.get(sorted_peer).unwrap();
            let distance = get_distance_for_peer(sorted_peer, peer_metadata).unwrap();
            let latency = get_latency_for_peer(sorted_peer, peer_metadata);

            // Verify the order of the peers
            if distance == previous_distance {
                if let Some(latency) = latency {
                    if let Some(previous_latency) = previous_latency {
                        assert!(latency >= previous_latency);
                    }
                }
            } else {
                assert!(distance > previous_distance);
            }

            // Update the previous latency and distance
            previous_latency = latency;
            previous_distance = distance;
        }
    }
}
