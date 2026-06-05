// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::{
    common::{
        error::Error,
        logging::{LogEntry, LogSchema},
        metrics,
    },
    network::{
        observer_client::ConsensusObserverClient,
        observer_message::{
            ConsensusObserverMessage, ConsensusObserverRequest, ConsensusObserverResponse,
        },
    },
    observer::{subscription::ConsensusObserverSubscription, subscription_utils},
    publisher::consensus_publisher::ConsensusPublisher,
};
use aptos_config::{
    config::ConsensusObserverConfig,
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_infallible::Mutex;
use aptos_logger::{info, warn};
use aptos_network::application::{interface::NetworkClient, metadata::PeerMetadata};
use aptos_storage_interface::DbReader;
use aptos_time_service::TimeService;
use itertools::Itertools;
use std::{collections::HashMap, sync::Arc};
use strum::IntoEnumIterator;
use tokio::task::JoinHandle;

/// consensus observer 订阅管理器。
///
/// 它维护 active subscriptions，定期检查健康状态，终止不健康订阅并异步创建新的
/// 订阅。只有来自 active subscription 的 direct send 才会被 observer 接受。
pub struct SubscriptionManager {
    // 当前 active observer subscriptions。
    active_observer_subscriptions:
        Arc<Mutex<HashMap<PeerNetworkId, ConsensusObserverSubscription>>>,

    // 当前正在运行的订阅创建任务。
    active_subscription_creation_task: Arc<Mutex<Option<JoinHandle<()>>>>,

    // 用于发送订阅/取消订阅 RPC 的 observer client。
    consensus_observer_client:
        Arc<ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>>,

    // observer 配置。
    consensus_observer_config: ConsensusObserverConfig,

    // 本节点 publisher 句柄，用于避免订阅已经订阅本节点的 peer。
    consensus_publisher: Option<Arc<ConsensusPublisher>>,

    // storage 读句柄，用于订阅同步进度检查。
    db_reader: Arc<dyn DbReader>,

    // 时间服务，用于订阅超时和进度检查。
    time_service: TimeService,
}

impl SubscriptionManager {
    pub fn new(
        consensus_observer_client: Arc<
            ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
        >,
        consensus_observer_config: ConsensusObserverConfig,
        consensus_publisher: Option<Arc<ConsensusPublisher>>,
        db_reader: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        Self {
            active_observer_subscriptions: Arc::new(Mutex::new(HashMap::new())),
            active_subscription_creation_task: Arc::new(Mutex::new(None)),
            consensus_observer_client,
            consensus_observer_config,
            consensus_publisher,
            db_reader,
            time_service,
        }
    }

    /// 检查指定 peer 的 active subscription 是否健康。
    fn check_subscription_health(
        &mut self,
        connected_peers_and_metadata: &HashMap<PeerNetworkId, PeerMetadata>,
        peer_network_id: PeerNetworkId,
        skip_peer_optimality_check: bool,
    ) -> Result<(), Error> {
        // 获取该 peer 的 active subscription。
        let mut active_observer_subscriptions = self.active_observer_subscriptions.lock();
        let active_subscription = active_observer_subscriptions.get_mut(&peer_network_id);

        // 执行订阅健康检查。
        match active_subscription {
            Some(active_subscription) => active_subscription.check_subscription_health(
                connected_peers_and_metadata,
                skip_peer_optimality_check,
            ),
            None => Err(Error::UnexpectedError(format!(
                "The subscription to peer: {:?} is not active!",
                peer_network_id
            ))),
        }
    }

    /// 检查全部 active subscriptions，并按需终止与补建。
    ///
    /// 如果所有订阅都被终止，返回错误让 observer 主循环感知订阅集重置，必要时触发
    /// fallback 或等待重建。
    pub async fn check_and_manage_subscriptions(&mut self) -> Result<(), Error> {
        // 获取当前订阅集合和已连接 peers。
        let initial_subscription_peers = self.get_active_subscription_peers();
        let connected_peers_and_metadata = self.get_connected_peers_and_metadata();

        // 终止不健康订阅。
        let terminated_subscriptions =
            self.terminate_unhealthy_subscriptions(&connected_peers_and_metadata);

        // 判断本轮是否终止了所有订阅。
        let num_terminated_subscriptions = terminated_subscriptions.len();
        let all_subscriptions_terminated = num_terminated_subscriptions > 0
            && num_terminated_subscriptions == initial_subscription_peers.len();

        // 计算需要补建的订阅数量。
        let remaining_subscription_peers = self.get_active_subscription_peers();
        let max_concurrent_subscriptions =
            self.consensus_observer_config.max_concurrent_subscriptions as usize;
        let num_subscriptions_to_create =
            max_concurrent_subscriptions.saturating_sub(remaining_subscription_peers.len());

        // 更新当前 active subscription 指标。
        update_total_subscription_metrics(&remaining_subscription_peers);

        // 异步创建新订阅，避免阻塞 observer 主循环。
        self.spawn_subscription_creation_task(
            num_subscriptions_to_create,
            remaining_subscription_peers,
            terminated_subscriptions,
            connected_peers_and_metadata,
        )
        .await;

        // 所有订阅都被终止时返回错误。
        if all_subscriptions_terminated {
            Err(Error::SubscriptionsReset(format!(
                "All {:?} subscriptions were unhealthy and terminated!",
                num_terminated_subscriptions,
            )))
        } else {
            Ok(())
        }
    }

    /// 返回当前 active subscription peers。
    fn get_active_subscription_peers(&self) -> Vec<PeerNetworkId> {
        let active_observer_subscriptions = self.active_observer_subscriptions.lock();
        active_observer_subscriptions.keys().cloned().collect()
    }

    /// 获取已连接 peers 和 metadata；失败时记录日志并返回空 map。
    fn get_connected_peers_and_metadata(&self) -> HashMap<PeerNetworkId, PeerMetadata> {
        self.consensus_observer_client
            .get_peers_and_metadata()
            .get_connected_peers_and_metadata()
            .unwrap_or_else(|error| {
                // 记录 metadata 获取失败。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to get connected peers and metadata! Error: {:?}",
                        error
                    ))
                );

                // 返回空 map，使后续健康检查自然终止不可确认的订阅。
                HashMap::new()
            })
    }

    /// 启动异步任务创建指定数量的新订阅。
    async fn spawn_subscription_creation_task(
        &mut self,
        num_subscriptions_to_create: usize,
        active_subscription_peers: Vec<PeerNetworkId>,
        terminated_subscriptions: Vec<(PeerNetworkId, Error)>,
        connected_peers_and_metadata: HashMap<PeerNetworkId, PeerMetadata>,
    ) {
        // 没有缺口时无需创建订阅。
        if num_subscriptions_to_create == 0 {
            return;
        }

        // 已有创建任务运行时避免并发创建。
        if let Some(subscription_creation_task) = &*self.active_subscription_creation_task.lock() {
            if !subscription_creation_task.is_finished() {
                return; // 订阅创建任务仍在运行。
            }
        }

        // 克隆任务需要的共享状态。
        let active_observer_subscriptions = self.active_observer_subscriptions.clone();
        let consensus_observer_config = self.consensus_observer_config;
        let consensus_observer_client = self.consensus_observer_client.clone();
        let consensus_publisher = self.consensus_publisher.clone();
        let db_reader = self.db_reader.clone();
        let time_service = self.time_service.clone();

        // 启动新的订阅创建任务。
        let subscription_creation_task = tokio::spawn(async move {
            // 提取本轮已终止的 peers，避免马上重试同一批不健康 peer。
            let terminated_subscription_peers = terminated_subscriptions
                .iter()
                .map(|(peer, _)| *peer)
                .collect();

            // 创建新订阅。
            let new_subscriptions = subscription_utils::create_new_subscriptions(
                consensus_observer_config,
                consensus_observer_client,
                consensus_publisher,
                db_reader,
                time_service,
                connected_peers_and_metadata,
                num_subscriptions_to_create,
                active_subscription_peers,
                terminated_subscription_peers,
            )
            .await;

            // 记录成功创建的订阅 peers。
            let new_subscription_peers = new_subscriptions
                .iter()
                .map(|subscription| subscription.get_peer_network_id())
                .collect::<Vec<_>>();

            // 将新订阅加入 active subscription map。
            for subscription in new_subscriptions {
                active_observer_subscriptions
                    .lock()
                    .insert(subscription.get_peer_network_id(), subscription);
            }

            // 未能创建足够订阅时记录告警。
            let num_subscriptions_created = new_subscription_peers.len();
            if num_subscriptions_created < num_subscriptions_to_create {
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to create the requested number of subscriptions! Number of subscriptions \
                        requested: {:?}, number of subscriptions created: {:?}.",
                        num_subscriptions_to_create,
                        num_subscriptions_created
                    ))
                );
            }

            // 更新订阅创建/终止指标。
            update_subscription_change_metrics(new_subscription_peers, terminated_subscriptions);
        });

        // 保存 active subscription creation task handle。
        *self.active_subscription_creation_task.lock() = Some(subscription_creation_task);
    }

    /// 终止所有 active subscriptions。
    pub fn terminate_all_subscriptions(&mut self) {
        for peer_network_id in self.get_active_subscription_peers() {
            self.unsubscribe_from_peer(peer_network_id);
        }
    }

    /// 终止不健康订阅，并返回被终止的 peer 与原因。
    fn terminate_unhealthy_subscriptions(
        &mut self,
        connected_peers_and_metadata: &HashMap<PeerNetworkId, PeerMetadata>,
    ) -> Vec<(PeerNetworkId, Error)> {
        // 遍历 active subscriptions，终止不健康项。
        let mut terminated_subscriptions = vec![];
        for subscription_peer in self.get_active_subscription_peers() {
            // 一轮中已经终止过订阅后，跳过后续 peer 最优性检查，降低批量 churn。
            let skip_peer_optimality_check = !terminated_subscriptions.is_empty();

            // 检查订阅健康状态，不健康时终止。
            if let Err(error) = self.check_subscription_health(
                connected_peers_and_metadata,
                subscription_peer,
                skip_peer_optimality_check,
            ) {
                // 记录订阅终止原因。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Terminating subscription to peer: {:?}! Termination reason: {:?}",
                        subscription_peer, error
                    ))
                );

                // 向 peer 发送 unsubscribe 并从 active map 移除。
                self.unsubscribe_from_peer(subscription_peer);

                // 记录本轮终止的订阅。
                terminated_subscriptions.push((subscription_peer, error));
            }
        }

        terminated_subscriptions
    }

    /// 向指定 peer 发送 unsubscribe，并从 active subscriptions 移除。
    fn unsubscribe_from_peer(&mut self, peer_network_id: PeerNetworkId) {
        // 先从 active subscriptions 移除，阻止后续消息继续被接受。
        self.active_observer_subscriptions
            .lock()
            .remove(&peer_network_id);

        // 异步发送 unsubscribe；observer 不需要等待 ACK 才继续主循环。
        let consensus_observer_client = self.consensus_observer_client.clone();
        let consensus_observer_config = self.consensus_observer_config;
        tokio::spawn(async move {
            // 发送 unsubscribe RPC。
            let unsubscribe_request = ConsensusObserverRequest::Unsubscribe;
            let response = consensus_observer_client
                .send_rpc_request_to_peer(
                    &peer_network_id,
                    unsubscribe_request,
                    consensus_observer_config.network_request_timeout_ms,
                )
                .await;

            // 处理 unsubscribe 响应。
            match response {
                Ok(ConsensusObserverResponse::UnsubscribeAck) => {
                    info!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Successfully unsubscribed from peer: {}!",
                            peer_network_id
                        ))
                    );
                },
                Ok(response) => {
                    // 收到非预期响应。
                    warn!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Got unexpected response type: {:?}",
                            response.get_label()
                        ))
                    );
                },
                Err(error) => {
                    // unsubscribe RPC 发送失败。
                    warn!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Failed to send unsubscribe request to peer: {}! Error: {:?}",
                            peer_network_id, error
                        ))
                    );
                },
            }
        });
    }

    /// 校验消息是否来自 active subscription。
    ///
    /// 这是 observer 的来源信任边界：非 active peer 即使能连上网络，也不能向本地
    /// observer 注入 ordered blocks 或 payload。
    pub fn verify_message_for_subscription(
        &mut self,
        message_sender: PeerNetworkId,
    ) -> Result<(), Error> {
        // 只有 active subscription peer 的消息可继续处理。
        if let Some(active_subscription) = self
            .active_observer_subscriptions
            .lock()
            .get_mut(&message_sender)
        {
            // 刷新最近消息时间，维持订阅健康。
            active_subscription.update_last_message_receive_time();
            return Ok(());
        }

        // 非 active peer 的消息会触发 unsubscribe，并作为无效输入返回错误。
        self.unsubscribe_from_peer(message_sender);
        Err(Error::InvalidMessageError(format!(
            "Received message from unexpected peer, and not an active subscription: {}!",
            message_sender
        )))
    }
}

/// 更新订阅创建和终止指标。
fn update_subscription_change_metrics(
    new_subscription_peers: Vec<PeerNetworkId>,
    terminated_subscription_peers: Vec<(PeerNetworkId, Error)>,
) {
    // 更新创建订阅指标。
    for peer_network_id in new_subscription_peers {
        metrics::increment_counter(
            &metrics::OBSERVER_CREATED_SUBSCRIPTIONS,
            metrics::CREATED_SUBSCRIPTION_LABEL,
            &peer_network_id,
        );
    }

    // 更新终止订阅指标。
    for (peer_network_id, termination_reason) in terminated_subscription_peers {
        metrics::increment_counter(
            &metrics::OBSERVER_TERMINATED_SUBSCRIPTIONS,
            termination_reason.get_label(),
            &peer_network_id,
        );
    }
}

/// 按 network id 更新 active subscription 总数指标。
fn update_total_subscription_metrics(active_subscription_peers: &[PeerNetworkId]) {
    // 先将所有 network id 的 gauge 归零，避免旧值残留。
    for network_id in NetworkId::iter() {
        metrics::set_gauge(&metrics::OBSERVER_NUM_ACTIVE_SUBSCRIPTIONS, &network_id, 0);
    }

    // 再按 active subscription 所属 network id 写入当前数量。
    for (network_id, active_subscription_peers) in &active_subscription_peers
        .iter()
        .chunk_by(|peer_network_id| peer_network_id.network_id())
    {
        metrics::set_gauge(
            &metrics::OBSERVER_NUM_ACTIVE_SUBSCRIPTIONS,
            &network_id,
            active_subscription_peers.collect::<Vec<_>>().len() as i64,
        );
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_config::{config::PeerRole, network_id::NetworkId};
    use aptos_netcore::transport::ConnectionOrigin;
    use aptos_network::{
        application::storage::PeersAndMetadata,
        protocols::wire::handshake::v1::{MessagingProtocolVersion, ProtocolId, ProtocolIdSet},
        transport::{ConnectionId, ConnectionMetadata},
    };
    use aptos_peer_monitoring_service_types::{
        response::NetworkInformationResponse, PeerMonitoringMetadata,
    };
    use aptos_types::{network_address::NetworkAddress, transaction::Version, PeerId};
    use claims::assert_matches;
    use maplit::hashmap;
    use mockall::mock;
    use std::{collections::BTreeMap, time::Duration};

    // This is a simple mock of the DbReader (it generates a MockDatabaseReader)
    mock! {
        pub DatabaseReader {}
        impl DbReader for DatabaseReader {
            fn get_latest_ledger_info_version(&self) -> aptos_storage_interface::Result<Version>;
        }
    }

    #[tokio::test]
    async fn test_check_and_manage_subscriptions() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Verify that no subscriptions are active
        verify_active_subscription_peers(&subscription_manager, vec![]);

        // Check and manage the subscriptions
        let result = subscription_manager.check_and_manage_subscriptions().await;

        // Verify that no subscriptions were terminated
        assert!(result.is_ok());
        verify_active_subscription_peers(&subscription_manager, vec![]);

        // Add a new connected peer and subscription
        let connected_peer_1 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            connected_peer_1,
            time_service.clone(),
        );

        // Add another connected peer and subscription
        let connected_peer_2 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 2, None, true);
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            connected_peer_2,
            TimeService::mock(), // Use a different time service (to avoid timeouts!)
        );

        // Check and manage the subscriptions
        subscription_manager
            .check_and_manage_subscriptions()
            .await
            .unwrap();

        // Verify that the subscriptions are still active
        verify_active_subscription_peers(&subscription_manager, vec![
            connected_peer_1,
            connected_peer_2,
        ]);

        // Elapse time to simulate a timeout for peer 1
        let mock_time_service = time_service.into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.max_subscription_timeout_ms + 1,
        ));

        // Check and manage the subscriptions
        subscription_manager
            .check_and_manage_subscriptions()
            .await
            .unwrap();

        // Verify that the first subscription was terminated
        verify_active_subscription_peers(&subscription_manager, vec![connected_peer_2]);

        // Disconnect the second peer
        remove_peer_and_connection(peers_and_metadata.clone(), connected_peer_2);

        // Check and manage the subscriptions
        let result = subscription_manager.check_and_manage_subscriptions().await;

        // Verify that the second subscription was terminated and an error was returned
        verify_active_subscription_peers(&subscription_manager, vec![]);
        assert_matches!(result, Err(Error::SubscriptionsReset(_)));
    }

    #[tokio::test]
    async fn test_check_subscription_health_connected() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            TimeService::mock(),
        );

        // Create a new subscription
        let peer_network_id = PeerNetworkId::random();
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            peer_network_id,
            TimeService::mock(),
        );

        // Check the active subscription and verify that it unhealthy (the peer is not connected)
        check_subscription_connection(&mut subscription_manager, peer_network_id, false);

        // Terminate unhealthy subscriptions and verify the subscription was removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![peer_network_id]);

        // Add a new connected peer
        let connected_peer =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);

        // Create a subscription to the new peer
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader,
            connected_peer,
            TimeService::mock(),
        );

        // Check the active subscription is still healthy
        check_subscription_connection(&mut subscription_manager, connected_peer, true);

        // Terminate unhealthy subscriptions and verify none are removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![]);

        // Verify that the active subscription is still present
        verify_active_subscription_peers(&subscription_manager, vec![connected_peer]);
    }

    #[tokio::test]
    async fn test_check_subscription_health_progress_stopped() {
        // Create a consensus observer config
        let consensus_observer_config = ConsensusObserverConfig {
            max_subscription_timeout_ms: 100_000_000, // Use a large value so that we don't time out
            ..ConsensusObserverConfig::default()
        };

        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Add a new connected peer
        let connected_peer =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);

        // Create a subscription to the new peer
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            connected_peer,
            time_service.clone(),
        );

        // Check the active subscription and verify that it is healthy
        check_subscription_progress(&mut subscription_manager, connected_peer, true);

        // Terminate unhealthy subscriptions and verify none are removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![]);

        // Elapse time to simulate a DB progress error
        let mock_time_service = time_service.clone().into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.max_subscription_sync_timeout_ms + 1,
        ));

        // Check the active subscription and verify that it is unhealthy (the DB is not syncing)
        check_subscription_progress(&mut subscription_manager, connected_peer, false);

        // Terminate unhealthy subscriptions and verify the subscription was removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![connected_peer]);

        // Verify the active subscription is no longer present
        verify_active_subscription_peers(&subscription_manager, vec![]);
    }

    #[tokio::test]
    async fn test_check_subscription_health_timeout() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Add a new connected peer
        let connected_peer =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);

        // Create a subscription to the new peer
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            connected_peer,
            time_service.clone(),
        );

        // Check the active subscription and verify that it is healthy
        check_subscription_timeout(&mut subscription_manager, connected_peer, true);

        // Terminate unhealthy subscriptions and verify none are removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![]);

        // Elapse time to simulate a timeout
        let mock_time_service = time_service.clone().into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.max_subscription_timeout_ms + 1,
        ));

        // Check the active subscription and verify that it is unhealthy (the subscription timed out)
        check_subscription_timeout(&mut subscription_manager, connected_peer, false);

        // Terminate unhealthy subscriptions and verify the subscription was removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![connected_peer]);

        // Verify the active subscription is no longer present
        verify_active_subscription_peers(&subscription_manager, vec![]);
    }

    #[tokio::test]
    async fn test_check_subscription_health_suboptimal() {
        // Create a consensus observer config
        let consensus_observer_config = ConsensusObserverConfig {
            max_subscription_timeout_ms: 100_000_000, // Use a large value so that we don't time out
            max_concurrent_subscriptions: 1,          // Only allow one subscription
            max_subscription_sync_timeout_ms: 100_000_000, // Use a large value so that we don't get DB progress errors
            ..ConsensusObserverConfig::default()
        };

        // Create a consensus observer client
        let network_id = NetworkId::Validator;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Add an optimal validator peer
        create_peer_and_connection(network_id, peers_and_metadata.clone(), 0, Some(0.1), true);

        // Add a suboptimal validator peer
        let suboptimal_peer =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);

        // Create a new subscription to the suboptimal peer
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            suboptimal_peer,
            time_service.clone(),
        );

        // Check the active subscription and verify that it is healthy
        check_subscription_optimality(&mut subscription_manager, suboptimal_peer, true);

        // Terminate unhealthy subscriptions and verify none are removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![]);

        // Elapse enough time to trigger the peer optimality check
        let mock_time_service = time_service.clone().into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.subscription_peer_change_interval_ms + 1,
        ));

        // Check the active subscription and verify that it is unhealthy (the peer is suboptimal)
        check_subscription_optimality(&mut subscription_manager, suboptimal_peer, false);

        // Elapse enough time to trigger the peer optimality check again
        let mock_time_service = time_service.clone().into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.subscription_refresh_interval_ms + 1,
        ));

        // Terminate any unhealthy subscriptions and verify the subscription was removed
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![suboptimal_peer]);

        // Verify the active subscription is no longer present
        verify_active_subscription_peers(&subscription_manager, vec![]);
    }

    #[tokio::test]
    #[allow(clippy::await_holding_lock)] // Required to wait on the subscription creation task
    async fn test_spawn_subscription_creation_task() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (_, consensus_observer_client) = create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Verify that the active subscription creation task is empty
        verify_subscription_creation_task(&subscription_manager, false);

        // Spawn a subscription creation task with 0 subscriptions to create
        subscription_manager
            .spawn_subscription_creation_task(0, vec![], vec![], hashmap![])
            .await;

        // Verify that the active subscription creation task is still empty (no task was spawned)
        verify_subscription_creation_task(&subscription_manager, false);

        // Spawn a subscription creation task with 1 subscription to create
        subscription_manager
            .spawn_subscription_creation_task(1, vec![], vec![], hashmap![])
            .await;

        // Verify that the active subscription creation task is now populated
        verify_subscription_creation_task(&subscription_manager, true);

        // Wait for the active subscription creation task to finish
        if let Some(active_task) = subscription_manager
            .active_subscription_creation_task
            .lock()
            .as_mut()
        {
            active_task.await.unwrap();
        }

        // Verify that the active subscription creation task is still present
        verify_subscription_creation_task(&subscription_manager, true);

        // Verify that the active subscription creation task is finished
        if let Some(active_task) = subscription_manager
            .active_subscription_creation_task
            .lock()
            .as_ref()
        {
            assert!(active_task.is_finished());
        }

        // Spawn a subscription creation task with 2 subscriptions to create
        subscription_manager
            .spawn_subscription_creation_task(2, vec![], vec![], hashmap![])
            .await;

        // Verify the new active subscription creation task is not finished
        if let Some(active_task) = subscription_manager
            .active_subscription_creation_task
            .lock()
            .as_ref()
        {
            assert!(!active_task.is_finished());
        };
    }

    #[tokio::test]
    async fn test_terminate_all_subscriptions() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Verify that no subscriptions are active
        verify_active_subscription_peers(&subscription_manager, vec![]);

        // Create two new subscriptions
        let subscription_peer_1 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        let subscription_peer_2 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        for peer in &[subscription_peer_1, subscription_peer_2] {
            // Create the subscription
            create_observer_subscription(
                &mut subscription_manager,
                consensus_observer_config,
                db_reader.clone(),
                *peer,
                time_service.clone(),
            );
        }

        // Verify the subscriptions are active
        verify_active_subscription_peers(&subscription_manager, vec![
            subscription_peer_1,
            subscription_peer_2,
        ]);

        // Terminate all subscriptions
        subscription_manager.terminate_all_subscriptions();

        // Verify that no subscriptions are active
        verify_active_subscription_peers(&subscription_manager, vec![]);
    }

    #[tokio::test]
    async fn test_terminate_unhealthy_subscriptions_multiple() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (peers_and_metadata, consensus_observer_client) =
            create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = create_mock_db_reader();
        let time_service = TimeService::mock();
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            time_service.clone(),
        );

        // Create two new subscriptions
        let subscription_peer_1 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        let subscription_peer_2 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        for peer in &[subscription_peer_1, subscription_peer_2] {
            // Create the subscription
            create_observer_subscription(
                &mut subscription_manager,
                consensus_observer_config,
                db_reader.clone(),
                *peer,
                time_service.clone(),
            );
        }

        // Terminate unhealthy subscriptions and verify that both subscriptions are still healthy
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![]);

        // Create another subscription
        let subscription_peer_3 =
            create_peer_and_connection(network_id, peers_and_metadata.clone(), 1, None, true);
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            subscription_peer_3,
            TimeService::mock(), // Use a different time service (to avoid timeouts)
        );

        // Elapse time to simulate a timeout (on the first two subscriptions)
        let mock_time_service = time_service.into_mock();
        mock_time_service.advance(Duration::from_millis(
            consensus_observer_config.max_subscription_timeout_ms + 1,
        ));

        // Terminate unhealthy subscriptions and verify the first two subscriptions were terminated
        verify_terminated_unhealthy_subscriptions(&mut subscription_manager, vec![
            subscription_peer_1,
            subscription_peer_2,
        ]);

        // Verify the third subscription is still active
        verify_active_subscription_peers(&subscription_manager, vec![subscription_peer_3]);
    }

    #[tokio::test]
    async fn test_unsubscribe_from_peer() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (_, consensus_observer_client) = create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = Arc::new(MockDatabaseReader::new());
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            TimeService::mock(),
        );

        // Verify that no subscriptions are active
        verify_active_subscription_peers(&subscription_manager, vec![]);

        // Create a new subscription
        let subscription_peer_1 = PeerNetworkId::random();
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            subscription_peer_1,
            TimeService::mock(),
        );

        // Verify the subscription is active
        verify_active_subscription_peers(&subscription_manager, vec![subscription_peer_1]);

        // Create another subscription
        let subscription_peer_2 = PeerNetworkId::random();
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            subscription_peer_2,
            TimeService::mock(),
        );

        // Verify the second subscription is active
        verify_active_subscription_peers(&subscription_manager, vec![
            subscription_peer_1,
            subscription_peer_2,
        ]);

        // Unsubscribe from the first peer
        subscription_manager.unsubscribe_from_peer(subscription_peer_1);

        // Verify that the first subscription is no longer active
        verify_active_subscription_peers(&subscription_manager, vec![subscription_peer_2]);
    }

    #[tokio::test]
    async fn test_verify_message_for_subscription() {
        // Create a consensus observer client
        let network_id = NetworkId::Public;
        let (_, consensus_observer_client) = create_consensus_observer_client(&[network_id]);

        // Create a new subscription manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let db_reader = Arc::new(MockDatabaseReader::new());
        let mut subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            None,
            db_reader.clone(),
            TimeService::mock(),
        );

        // Check that message verification fails (we have no active subscriptions)
        check_message_verification_result(
            &mut subscription_manager,
            PeerNetworkId::random(),
            false,
        );

        // Create a new subscription
        let subscription_peer = PeerNetworkId::random();
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            subscription_peer,
            TimeService::mock(),
        );

        // Check that message verification passes for the subscription
        check_message_verification_result(&mut subscription_manager, subscription_peer, true);

        // Create another subscription
        let second_subscription_peer = PeerNetworkId::random();
        create_observer_subscription(
            &mut subscription_manager,
            consensus_observer_config,
            db_reader.clone(),
            second_subscription_peer,
            TimeService::mock(),
        );

        // Check that message verification passes for the second subscription
        check_message_verification_result(
            &mut subscription_manager,
            second_subscription_peer,
            true,
        );

        // Check that message verification fails if the peer doesn't match either subscription
        check_message_verification_result(
            &mut subscription_manager,
            PeerNetworkId::random(),
            false,
        );
    }

    /// Checks the result of verifying a message from a given peer
    fn check_message_verification_result(
        subscription_manager: &mut SubscriptionManager,
        peer_network_id: PeerNetworkId,
        pass_verification: bool,
    ) {
        // Verify the message for the given peer
        let result = subscription_manager.verify_message_for_subscription(peer_network_id);

        // Ensure the result matches the expected value
        if pass_verification {
            assert!(result.is_ok());
        } else {
            assert_matches!(result, Err(Error::InvalidMessageError(_)));
        }
    }

    /// Checks the health of a subscription and verifies the connection status
    fn check_subscription_connection(
        subscription_manager: &mut SubscriptionManager,
        subscription_peer: PeerNetworkId,
        expect_connected: bool,
    ) {
        // Check the health of the subscription
        let connected_peers_and_metadata = subscription_manager.get_connected_peers_and_metadata();
        let result = subscription_manager.check_subscription_health(
            &connected_peers_and_metadata,
            subscription_peer,
            false,
        );

        // Check the result based on the expected connection status
        if expect_connected {
            assert!(result.is_ok());
        } else {
            assert_matches!(result, Err(Error::SubscriptionDisconnected(_)));
        }
    }

    /// Checks the health of a subscription and verifies the optimality status
    fn check_subscription_optimality(
        subscription_manager: &mut SubscriptionManager,
        subscription_peer: PeerNetworkId,
        expect_optimal: bool,
    ) {
        // Check the health of the subscription
        let connected_peers_and_metadata = subscription_manager.get_connected_peers_and_metadata();
        let result = subscription_manager.check_subscription_health(
            &connected_peers_and_metadata,
            subscription_peer,
            false,
        );

        // Check the result based on the expected optimality status
        if expect_optimal {
            assert!(result.is_ok());
        } else {
            assert_matches!(result, Err(Error::SubscriptionSuboptimal(_)));
        }
    }

    /// Checks the health of a subscription and verifies the progress status
    fn check_subscription_progress(
        subscription_manager: &mut SubscriptionManager,
        subscription_peer: PeerNetworkId,
        expect_progress: bool,
    ) {
        // Check the health of the subscription
        let connected_peers_and_metadata = subscription_manager.get_connected_peers_and_metadata();
        let result = subscription_manager.check_subscription_health(
            &connected_peers_and_metadata,
            subscription_peer,
            false,
        );

        // Check the result based on the expected progress status
        if expect_progress {
            assert!(result.is_ok());
        } else {
            assert_matches!(result, Err(Error::SubscriptionProgressStopped(_)));
        }
    }

    /// Checks the health of a subscription and verifies the timeout status
    fn check_subscription_timeout(
        subscription_manager: &mut SubscriptionManager,
        subscription_peer: PeerNetworkId,
        expect_timeout: bool,
    ) {
        // Check the health of the subscription
        let connected_peers_and_metadata = subscription_manager.get_connected_peers_and_metadata();
        let result = subscription_manager.check_subscription_health(
            &connected_peers_and_metadata,
            subscription_peer,
            false,
        );

        // Check the result based on the expected timeout status
        if expect_timeout {
            assert!(result.is_ok());
        } else {
            assert_matches!(result, Err(Error::SubscriptionTimeout(_)));
        }
    }

    /// Creates a new consensus observer client and a peers and metadata container
    fn create_consensus_observer_client(
        network_ids: &[NetworkId],
    ) -> (
        Arc<PeersAndMetadata>,
        Arc<ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>>,
    ) {
        let peers_and_metadata = PeersAndMetadata::new(network_ids);
        let network_client =
            NetworkClient::new(vec![], vec![], hashmap![], peers_and_metadata.clone());
        let consensus_observer_client = Arc::new(ConsensusObserverClient::new(network_client));

        (peers_and_metadata, consensus_observer_client)
    }

    /// Creates a mock DB reader that always returns 0 for the latest version
    fn create_mock_db_reader() -> Arc<MockDatabaseReader> {
        let mut mock_db_reader = MockDatabaseReader::new();
        mock_db_reader
            .expect_get_latest_ledger_info_version()
            .returning(move || Ok(0));
        Arc::new(mock_db_reader)
    }

    /// Creates a new observer subscription for the specified peer
    fn create_observer_subscription(
        subscription_manager: &mut SubscriptionManager,
        consensus_observer_config: ConsensusObserverConfig,
        db_reader: Arc<MockDatabaseReader>,
        subscription_peer: PeerNetworkId,
        time_service: TimeService,
    ) {
        let observer_subscription = ConsensusObserverSubscription::new(
            consensus_observer_config,
            db_reader.clone(),
            subscription_peer,
            time_service,
        );
        subscription_manager
            .active_observer_subscriptions
            .lock()
            .insert(subscription_peer, observer_subscription);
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

    /// Verifies the active subscription peers
    fn verify_active_subscription_peers(
        subscription_manager: &SubscriptionManager,
        expected_active_peers: Vec<PeerNetworkId>,
    ) {
        // Get the active subscription peers
        let active_peers = subscription_manager.get_active_subscription_peers();

        // Verify the active subscription peers
        for peer in &expected_active_peers {
            assert!(active_peers.contains(peer));
        }
        assert_eq!(active_peers.len(), expected_active_peers.len());
    }

    /// Verifies the status of the active subscription creation task
    fn verify_subscription_creation_task(
        subscription_manager: &SubscriptionManager,
        expect_active_task: bool,
    ) {
        let current_active_task = subscription_manager
            .active_subscription_creation_task
            .lock()
            .is_some();
        assert_eq!(current_active_task, expect_active_task);
    }

    /// Verifies the list of terminated unhealthy subscriptions
    fn verify_terminated_unhealthy_subscriptions(
        subscription_manager: &mut SubscriptionManager,
        expected_terminated_peers: Vec<PeerNetworkId>,
    ) {
        // Get the connected peers and metadata
        let connected_peers_and_metadata = subscription_manager.get_connected_peers_and_metadata();

        // Terminate any unhealthy subscriptions
        let terminated_subscriptions =
            subscription_manager.terminate_unhealthy_subscriptions(&connected_peers_and_metadata);

        // Verify the terminated subscriptions
        for (terminated_subscription_peer, _) in &terminated_subscriptions {
            assert!(expected_terminated_peers.contains(terminated_subscription_peer));
        }
        assert_eq!(
            terminated_subscriptions.len(),
            expected_terminated_peers.len()
        );
    }
}
