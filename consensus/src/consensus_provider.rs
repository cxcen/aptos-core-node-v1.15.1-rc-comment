// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus 运行时和 observer 的装配入口。
//!
//! 本模块把网络、执行、mempool、Quorum Store DB、epoch manager 和 consensus observer 组装到独立 runtime。
//! 返回的 runtime/handle 由 `aptos-node` 持有以维持后台任务存活；drop 这些所有者会结束对应任务或关闭 channel。

use crate::{
    consensus_observer::{
        network::{
            network_handler::ConsensusObserverNetworkMessage,
            observer_client::ConsensusObserverClient, observer_message::ConsensusObserverMessage,
        },
        observer::consensus_observer::ConsensusObserver,
        publisher::consensus_publisher::ConsensusPublisher,
    },
    counters,
    epoch_manager::EpochManager,
    network::NetworkTask,
    network_interface::{ConsensusMsg, ConsensusNetworkClient},
    persistent_liveness_storage::StorageWriteProxy,
    pipeline::execution_client::{DummyExecutionClient, ExecutionProxyClient, TExecutionClient},
    quorum_store::quorum_store_db::QuorumStoreDB,
    rand::rand_gen::storage::db::RandDb,
    state_computer::ExecutionProxy,
    txn_notifier::MempoolNotifier,
    util::time_service::ClockTimeService,
};
use aptos_bounded_executor::BoundedExecutor;
use aptos_channels::aptos_channel::Receiver;
use aptos_config::config::NodeConfig;
use aptos_consensus_notifications::ConsensusNotificationSender;
use aptos_event_notifications::{DbBackedOnChainConfig, ReconfigNotificationListener};
use aptos_executor::block_executor::BlockExecutor;
use aptos_logger::prelude::*;
use aptos_mempool::QuorumStoreRequest;
use aptos_network::application::interface::{NetworkClient, NetworkServiceEvents};
use aptos_storage_interface::DbReaderWriter;
use aptos_time_service::TimeService;
use aptos_validator_transaction_pool::VTxnPoolState;
use aptos_vm::aptos_vm::AptosVMBlockExecutor;
use futures::channel::mpsc;
use move_core_types::account_address::AccountAddress;
use std::{collections::HashMap, sync::Arc};
use tokio::runtime::Runtime;

/// 根据节点配置启动 consensus，并返回承载后台任务的 runtime。
///
/// 该函数创建 `ExecutionProxy`、`EpochManager`、网络任务、bounded executor、Quorum Store DB 和随机数存储。
/// 返回的 `StorageWriteProxy` 与 `QuorumStoreDB` 会被节点持有，保证 epoch 切换、提案生成和提交路径期间底层
/// 存储句柄不被提前释放。
#[allow(clippy::unwrap_used)]
pub fn start_consensus(
    node_config: &NodeConfig,
    network_client: NetworkClient<ConsensusMsg>,
    network_service_events: NetworkServiceEvents<ConsensusMsg>,
    state_sync_notifier: Arc<dyn ConsensusNotificationSender>,
    consensus_to_mempool_sender: mpsc::Sender<QuorumStoreRequest>,
    aptos_db: DbReaderWriter,
    reconfig_events: ReconfigNotificationListener<DbBackedOnChainConfig>,
    vtxn_pool: VTxnPoolState,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    num_worker_threads: usize,
) -> (Runtime, Arc<StorageWriteProxy>, Arc<QuorumStoreDB>) {
    let runtime = aptos_runtimes::spawn_named_runtime("consensus".into(), Some(num_worker_threads));
    let storage = Arc::new(StorageWriteProxy::new(node_config, aptos_db.reader.clone()));
    let quorum_store_db = Arc::new(QuorumStoreDB::new(node_config.storage.dir()));

    let txn_notifier = Arc::new(MempoolNotifier::new(
        consensus_to_mempool_sender.clone(),
        node_config.consensus.mempool_executed_txn_timeout_ms,
    ));

    let execution_proxy = ExecutionProxy::new(
        Arc::new(BlockExecutor::<AptosVMBlockExecutor>::new(aptos_db)),
        txn_notifier,
        state_sync_notifier,
        node_config.transaction_filters.execution_filter.clone(),
        node_config.consensus.enable_pre_commit,
    );

    let time_service = Arc::new(ClockTimeService::new(runtime.handle().clone()));

    let (timeout_sender, timeout_receiver) =
        aptos_channels::new(1_024, &counters::PENDING_ROUND_TIMEOUTS);
    let (self_sender, self_receiver) =
        aptos_channels::new_unbounded(&counters::PENDING_SELF_MESSAGES);
    let consensus_network_client = ConsensusNetworkClient::new(network_client);
    let bounded_executor = BoundedExecutor::new(
        node_config.consensus.num_bounded_executor_tasks as usize,
        runtime.handle().clone(),
    );
    let rand_storage = Arc::new(RandDb::new(node_config.storage.dir()));

    let execution_client = Arc::new(ExecutionProxyClient::new(
        node_config.consensus.clone(),
        Arc::new(execution_proxy),
        node_config.validator_network.as_ref().unwrap().peer_id(),
        self_sender.clone(),
        consensus_network_client.clone(),
        bounded_executor.clone(),
        rand_storage.clone(),
        node_config.consensus_observer,
        consensus_publisher.clone(),
    ));

    let epoch_mgr = EpochManager::new(
        node_config,
        time_service,
        self_sender,
        consensus_network_client,
        timeout_sender,
        consensus_to_mempool_sender,
        execution_client,
        storage.clone(),
        quorum_store_db.clone(),
        reconfig_events,
        bounded_executor,
        aptos_time_service::TimeService::real(),
        vtxn_pool,
        rand_storage,
        consensus_publisher,
    );

    let (network_task, network_receiver) = NetworkTask::new(network_service_events, self_receiver);

    runtime.spawn(network_task.start());
    runtime.spawn(epoch_mgr.start(timeout_receiver, network_receiver));

    debug!("Consensus started.");
    (runtime, storage, quorum_store_db)
}

/// 启动 consensus observer。
///
/// observer 可以在不参与本地 consensus proposer/voter 的情况下接收、验证和发布已排序 block。
/// 若 observer 未启用，会使用 `DummyExecutionClient` 占位，避免创建真实执行 pipeline。
pub fn start_consensus_observer(
    node_config: &NodeConfig,
    consensus_observer_runtime: &Runtime,
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    consensus_observer_message_receiver: Receiver<(), ConsensusObserverNetworkMessage>,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    state_sync_notifier: Arc<dyn ConsensusNotificationSender>,
    consensus_to_mempool_sender: mpsc::Sender<QuorumStoreRequest>,
    aptos_db: DbReaderWriter,
    reconfig_events: Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
) {
    // 创建 observer 使用的 consensus network client。该 client 不拥有 validator 网络发送队列，只暴露 observer peer 元数据。
    let (self_sender, _self_receiver) =
        aptos_channels::new_unbounded(&counters::PENDING_SELF_MESSAGES);
    let consensus_network_client = ConsensusNetworkClient::new(NetworkClient::new(
        vec![],
        vec![],
        HashMap::new(),
        consensus_observer_client.get_peers_and_metadata(),
    ));

    // observer 启用时创建真实 execution client，用于执行观察到的 ordered block；否则使用 dummy client 占位。
    let execution_client = if node_config.consensus_observer.observer_enabled {
        // 创建 observer 专用 execution proxy。它共享 DB reader/writer 和 state sync notifier，但不参与本地投票。
        let txn_notifier = Arc::new(MempoolNotifier::new(
            consensus_to_mempool_sender.clone(),
            node_config.consensus.mempool_executed_txn_timeout_ms,
        ));
        let execution_proxy = ExecutionProxy::new(
            Arc::new(BlockExecutor::<AptosVMBlockExecutor>::new(aptos_db.clone())),
            txn_notifier,
            state_sync_notifier,
            node_config.transaction_filters.execution_filter.clone(),
            node_config.consensus.enable_pre_commit,
        );

        // 创建 execution proxy client，供 observer pipeline 将 ordered block 送入执行阶段。
        let bounded_executor =
            BoundedExecutor::new(32, consensus_observer_runtime.handle().clone());
        let rand_storage = Arc::new(RandDb::new(node_config.storage.dir()));
        let execution_proxy_client = Arc::new(ExecutionProxyClient::new(
            node_config.consensus.clone(),
            Arc::new(execution_proxy),
            AccountAddress::ONE,
            self_sender.clone(),
            consensus_network_client,
            bounded_executor,
            rand_storage.clone(),
            node_config.consensus_observer,
            consensus_publisher.clone(),
        ));
        execution_proxy_client as Arc<dyn TExecutionClient>
    } else {
        Arc::new(DummyExecutionClient) as Arc<dyn TExecutionClient>
    };

    // 创建 consensus observer。state sync notification channel 用于把 observer 观察到的提交进度交给同步逻辑。
    let (state_sync_notification_sender, state_sync_notification_listener) =
        tokio::sync::mpsc::unbounded_channel();
    let consensus_observer = ConsensusObserver::new(
        node_config.clone(),
        consensus_observer_client,
        aptos_db.reader.clone(),
        execution_client,
        state_sync_notification_sender,
        reconfig_events,
        consensus_publisher,
        TimeService::real(),
    );

    // 在专用 runtime 上启动 observer 主循环；runtime 的所有权由上层节点 handle 保持。
    consensus_observer_runtime.spawn(consensus_observer.start(
        node_config.consensus_observer,
        consensus_observer_message_receiver,
        state_sync_notification_listener,
    ));
}
