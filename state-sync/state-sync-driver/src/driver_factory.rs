// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    driver::{DriverConfiguration, StateSyncDriver},
    driver_client::{ClientNotificationListener, DriverClient, DriverNotification},
    metadata_storage::MetadataStorageInterface,
    notification_handlers::{
        CommitNotification, CommitNotificationListener, ConsensusNotificationHandler,
        ErrorNotificationListener, MempoolNotificationHandler, StorageServiceNotificationHandler,
    },
    storage_synchronizer::StorageSynchronizer,
};
use aptos_config::config::NodeConfig;
use aptos_consensus_notifications::ConsensusNotificationListener;
use aptos_data_client::client::AptosDataClient;
use aptos_data_streaming_service::streaming_client::StreamingServiceClient;
use aptos_event_notifications::{EventNotificationSender, EventSubscriptionService};
use aptos_executor_types::ChunkExecutorTrait;
use aptos_infallible::Mutex;
use aptos_mempool_notifications::MempoolNotificationSender;
use aptos_storage_interface::DbReaderWriter;
use aptos_storage_service_notifications::StorageServiceNotificationSender;
use aptos_time_service::TimeService;
use aptos_types::waypoint::Waypoint;
use futures::{
    channel::{mpsc, mpsc::UnboundedSender},
    executor::block_on,
};
use std::sync::Arc;
use tokio::runtime::{Handle, Runtime};

/// 创建 state sync driver 并向外提供 driver client。
///
/// `DriverFactory` 只保存发往 driver 主循环的 client notification sender。driver 本体在
/// `create_and_spawn_driver_internal()` 中被创建并 spawn 到指定 runtime 或当前 Tokio runtime；
/// 只要 sender 仍被持有，外部组件就可以订阅 bootstrap 完成信号。
pub struct DriverFactory {
    client_notification_sender: mpsc::UnboundedSender<DriverNotification>,
}

impl DriverFactory {
    /// 创建并启动新的 state sync driver，然后返回 factory。
    ///
    /// 初始化顺序是：通知事件订阅服务初始 on-chain config，创建各类 notification handler，创建
    /// `StorageSynchronizer`，再组装并启动 `StateSyncDriver`。如果 `runtime` 为 `Some`，driver
    /// 会被 spawn 到该 handle；否则使用当前 Tokio runtime。该函数返回后，后台 driver 已经开始
    /// 接收 consensus、client、commit 和 storage error 通知。
    pub fn create_and_spawn_driver<
        ChunkExecutor: ChunkExecutorTrait + 'static,
        MempoolNotifier: MempoolNotificationSender + 'static,
        MetadataStorage: MetadataStorageInterface + Clone + Send + Sync + 'static,
        StorageServiceNotifier: StorageServiceNotificationSender + 'static,
    >(
        runtime: Option<Handle>,
        node_config: &NodeConfig,
        waypoint: Waypoint,
        storage: DbReaderWriter,
        chunk_executor: Arc<ChunkExecutor>,
        mempool_notification_sender: MempoolNotifier,
        storage_service_notification_sender: StorageServiceNotifier,
        metadata_storage: MetadataStorage,
        consensus_listener: ConsensusNotificationListener,
        event_subscription_service: EventSubscriptionService,
        aptos_data_client: AptosDataClient,
        streaming_service_client: StreamingServiceClient,
        time_service: TimeService,
    ) -> Self {
        let (driver_factory, _) = Self::create_and_spawn_driver_internal(
            runtime,
            node_config,
            waypoint,
            storage,
            chunk_executor,
            mempool_notification_sender,
            storage_service_notification_sender,
            metadata_storage,
            consensus_listener,
            event_subscription_service,
            aptos_data_client,
            streaming_service_client,
            time_service,
        );
        driver_factory
    }

    /// 创建 state sync driver，并同时返回 factory 与 commit notification sender。
    ///
    /// 该入口主要供测试使用，以便测试直接向 driver 注入 storage commit notification。生产路径
    /// 通过 `create_and_spawn_driver()` 丢弃 sender，只保留 client 创建能力。
    pub(crate) fn create_and_spawn_driver_internal<
        ChunkExecutor: ChunkExecutorTrait + 'static,
        MempoolNotifier: MempoolNotificationSender + 'static,
        MetadataStorage: MetadataStorageInterface + Clone + Send + Sync + 'static,
        StorageServiceNotifier: StorageServiceNotificationSender + 'static,
    >(
        runtime: Option<Handle>,
        node_config: &NodeConfig,
        waypoint: Waypoint,
        storage: DbReaderWriter,
        chunk_executor: Arc<ChunkExecutor>,
        mempool_notification_sender: MempoolNotifier,
        storage_service_notification_sender: StorageServiceNotifier,
        metadata_storage: MetadataStorage,
        consensus_listener: ConsensusNotificationListener,
        mut event_subscription_service: EventSubscriptionService,
        aptos_data_client: AptosDataClient,
        streaming_service_client: StreamingServiceClient,
        time_service: TimeService,
    ) -> (Self, UnboundedSender<CommitNotification>) {
        // 在 driver 启动前先把最新 state checkpoint 处的 on-chain config 推送给事件订阅服务。
        // 若这里失败，后续订阅者会在同步开始前缺少配置基线，因此直接 panic 阻止节点继续启动。
        match storage.reader.get_latest_state_checkpoint_version() {
            Ok(Some(synced_version)) => {
                if let Err(error) =
                    event_subscription_service.notify_initial_configs(synced_version)
                {
                    panic!(
                        "Failed to notify subscribers of initial on-chain configs: {:?}",
                        error
                    )
                }
            },
            Ok(None) => {
                panic!("Latest state checkpoint version not found.")
            },
            Err(error) => panic!("Failed to fetch the initial synced version: {:?}", error),
        }

        // 创建 driver 主循环要监听的 channel 和 handler。每个 handler 只持有对应 sender/listener
        // 或外部服务句柄，不拥有交易或状态同步数据本身。
        let (client_notification_sender, client_notification_receiver) = mpsc::unbounded();
        let client_notification_listener =
            ClientNotificationListener::new(client_notification_receiver);
        let (commit_notification_sender, commit_notification_listener) =
            CommitNotificationListener::new();
        let consensus_notification_handler =
            ConsensusNotificationHandler::new(consensus_listener, time_service.clone());
        let (error_notification_sender, error_notification_listener) =
            ErrorNotificationListener::new();
        let mempool_notification_handler =
            MempoolNotificationHandler::new(mempool_notification_sender);
        let storage_service_notification_handler =
            StorageServiceNotificationHandler::new(storage_service_notification_sender);

        // 创建 storage synchronizer。它会进一步启动 executor、ledger updater、committer 和
        // post-processor pipeline；driver 通过 commit/error channel 与这些后台任务交互。
        let event_subscription_service = Arc::new(Mutex::new(event_subscription_service));
        let (storage_synchronizer, _) = StorageSynchronizer::new(
            node_config.state_sync.state_sync_driver,
            chunk_executor,
            commit_notification_sender.clone(),
            error_notification_sender,
            event_subscription_service.clone(),
            mempool_notification_handler.clone(),
            storage_service_notification_handler.clone(),
            metadata_storage.clone(),
            storage.clone(),
            runtime.clone(),
        );

        // 固化 driver 运行配置，后续 bootstrapper 和 continuous syncer 都通过该副本判断节点角色、
        // waypoint 和 consensus observer 行为。
        let driver_configuration = DriverConfiguration::new(
            node_config.state_sync.state_sync_driver,
            node_config.consensus_observer,
            node_config.base.role,
            waypoint,
        );

        // 组装 driver 本体。此时所有输入 channel 和下游 notifier 都已经创建完成，避免 driver
        // 主循环启动后看到未初始化的依赖。
        let state_sync_driver = StateSyncDriver::new(
            client_notification_listener,
            commit_notification_listener,
            consensus_notification_handler,
            driver_configuration,
            error_notification_listener,
            event_subscription_service,
            mempool_notification_handler,
            metadata_storage,
            storage_service_notification_handler,
            storage_synchronizer,
            aptos_data_client,
            streaming_service_client,
            storage.reader,
            time_service,
        );

        // 启动 driver 主循环。该 future 持有各 handler 和 synchronizer；spawn handle 不需要保存，
        // 节点生命周期由 runtime 和 channel 所有权共同保证。
        if let Some(runtime) = &runtime {
            runtime.spawn(state_sync_driver.start_driver());
        } else {
            tokio::spawn(state_sync_driver.start_driver());
        }

        // 返回 factory；外部只能通过 client sender 与 driver 通信，不能直接访问 driver 内部状态。
        let driver_factory = Self {
            client_notification_sender,
        };

        (driver_factory, commit_notification_sender)
    }

    /// 返回一个可向 driver 发送 client notification 的客户端。
    ///
    /// client clone 的只是 unbounded sender；driver drop 或 runtime 关闭后，后续发送会返回 channel
    /// 错误，调用方需要把它视为 state sync 不再可用。
    pub fn create_driver_client(&self) -> DriverClient {
        DriverClient::new(self.client_notification_sender.clone())
    }
}

/// 持有 state sync 专用 runtime 和 driver factory 的封装。
///
/// `_runtime` 字段的存在即表示 runtime 被保活；如果该结构被 drop，runtime 上的 driver 任务也会随
/// 之停止。`block_until_initialized()` 通过 driver client 等待 bootstrap 完成信号。
pub struct StateSyncRuntime {
    _runtime: Runtime,
    state_sync: DriverFactory,
}

impl StateSyncRuntime {
    pub fn new(runtime: Runtime, state_sync: DriverFactory) -> Self {
        Self {
            _runtime: runtime,
            state_sync,
        }
    }

    pub fn block_until_initialized(&self) {
        let state_sync_client = self.state_sync.create_driver_client();
        block_on(state_sync_client.notify_once_bootstrapped())
            .expect("State sync v2 initialization failure");
    }
}
