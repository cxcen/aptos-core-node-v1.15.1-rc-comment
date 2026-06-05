// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    bootstrapper::Bootstrapper,
    continuous_syncer::ContinuousSyncer,
    driver_client::{ClientNotificationListener, DriverNotification},
    error::Error,
    logging::{LogEntry, LogSchema},
    metadata_storage::MetadataStorageInterface,
    metrics,
    metrics::ExecutingComponent,
    notification_handlers::{
        CommitNotification, CommitNotificationListener, CommittedTransactions,
        ConsensusNotificationHandler, ErrorNotification, ErrorNotificationListener,
        MempoolNotificationHandler, StorageServiceNotificationHandler,
    },
    storage_synchronizer::StorageSynchronizerInterface,
    utils,
    utils::{OutputFallbackHandler, PENDING_DATA_LOG_FREQ_SECS},
};
use aptos_config::config::{ConsensusObserverConfig, RoleType, StateSyncDriverConfig};
use aptos_consensus_notifications::{
    ConsensusCommitNotification, ConsensusNotification, ConsensusSyncDurationNotification,
    ConsensusSyncTargetNotification,
};
use aptos_data_client::interface::AptosDataClientInterface;
use aptos_data_streaming_service::streaming_client::{
    DataStreamingClient, NotificationAndFeedback, NotificationFeedback,
};
use aptos_event_notifications::EventSubscriptionService;
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_mempool_notifications::MempoolNotificationSender;
use aptos_storage_interface::DbReader;
use aptos_storage_service_notifications::StorageServiceNotificationSender;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{contract_event::ContractEvent, waypoint::Waypoint};
use futures::StreamExt;
use std::{sync::Arc, time::Instant};
use tokio::{
    task::yield_now,
    time::{interval, Duration},
};
use tokio_stream::wrappers::IntervalStream;

// driver 日志节流常量，避免 progress loop 在网络缺少 peer 或同步失败时刷屏。
const DRIVER_INFO_LOG_FREQ_SECS: u64 = 2;
const DRIVER_ERROR_LOG_FREQ_SECS: u64 = 3;

/// state sync driver 的运行配置快照。
///
/// 该结构在 factory 创建 driver 时从 `NodeConfig` 和 waypoint 中拷贝出来，之后被 bootstrapper、
/// continuous syncer 和 driver 主循环共享。它不再跟随 `NodeConfig` 后续变化自动更新。
#[derive(Clone)]
pub struct DriverConfiguration {
    // driver 自身配置，例如 progress interval、bootstrap 策略和数据同步模式。
    pub config: StateSyncDriverConfig,

    // consensus observer 配置，用于判断 fullnode 是否也需要处理 observer 通知。
    pub consensus_observer_config: ConsensusObserverConfig,

    // 节点角色，决定 validator/fullnode 在 bootstrap 后是否让 consensus 或 observer 接管执行。
    pub role: RoleType,

    // 节点信任的 waypoint，bootstrap 阶段用它验证初始 ledger info 链。
    pub waypoint: Waypoint,
}

impl DriverConfiguration {
    pub fn new(
        config: StateSyncDriverConfig,
        consensus_observer_config: ConsensusObserverConfig,
        role: RoleType,
        waypoint: Waypoint,
    ) -> Self {
        Self {
            config,
            consensus_observer_config,
            role,
            waypoint,
        }
    }
}

/// 驱动节点状态同步进度的主组件。
///
/// driver 是一个长期运行的异步主循环，负责在五类输入之间仲裁：client bootstrap 等待、storage
/// commit notification、consensus/observer 通知、storage synchronizer 错误和周期性 progress
/// tick。它本身不直接执行 chunk，所有存储写入都委托给 `StorageSynchronizer`，并在 consensus
/// 交接时等待 synchronizer drain 后再响应上游。
pub struct StateSyncDriver<
    DataClient,
    MempoolNotifier,
    MetadataStorage,
    StorageServiceNotifier,
    StorageSyncer,
    StreamingClient,
> {
    // 节点初始 bootstrap 组件，完成前 consensus/observer 通知会被拒绝并响应错误。
    bootstrapper: Bootstrapper<MetadataStorage, StorageSyncer, StreamingClient>,

    // driver client 的通知监听器，当前用于订阅 bootstrap 完成信号。
    client_notification_listener: ClientNotificationListener,

    // storage synchronizer 发送的 commit notification 监听器。
    commit_notification_listener: CommitNotificationListener,

    // consensus 或 consensus observer 通知处理器，内部保存可能阻塞上游的 active sync request。
    consensus_notification_handler: ConsensusNotificationHandler,

    // bootstrap 完成后的连续同步组件，负责维护当前 data stream。
    continuous_syncer: ContinuousSyncer<StorageSyncer, StreamingClient>,

    // 用于读取 peer 全局数据摘要的 data client；driver 只用它判断是否有可用数据源。
    aptos_data_client: DataClient,

    // driver 配置快照。
    driver_configuration: DriverConfiguration,

    // storage synchronizer 的错误通知监听器；收到后会终止当前 stream 并触发回退。
    error_notification_listener: ErrorNotificationListener,

    // 事件订阅服务，commit 后由 driver 或 synchronizer post-processor 通知链上事件。
    event_subscription_service: Arc<Mutex<EventSubscriptionService>>,

    // 通知 mempool 已提交交易的 handler。
    mempool_notification_handler: MempoolNotificationHandler<MempoolNotifier>,

    // driver 开始执行的时间戳，用于 auto-bootstrap deadline。
    start_time: Option<Instant>,

    // 只读存储接口，用于查询最新 pre-commit/commit 版本和 ledger info。
    storage: Arc<dyn DbReader>,

    // 通知 storage service 有新提交数据的 handler，使服务端可唤醒 optimistic fetch。
    storage_service_notification_handler: StorageServiceNotificationHandler<StorageServiceNotifier>,

    // 执行、apply、ledger update 和 commit chunk 的存储同步器。
    storage_synchronizer: StorageSyncer,

    // 时间服务，测试可替换，生产用于 duration sync 和 deadline 判断。
    time_service: TimeService,
}

impl<
        DataClient: AptosDataClientInterface + Send + Clone + 'static,
        MempoolNotifier: MempoolNotificationSender,
        MetadataStorage: MetadataStorageInterface + Clone,
        StorageServiceNotifier: StorageServiceNotificationSender,
        StorageSyncer: StorageSynchronizerInterface + Clone,
        StreamingClient: DataStreamingClient + Clone,
    >
    StateSyncDriver<
        DataClient,
        MempoolNotifier,
        MetadataStorage,
        StorageServiceNotifier,
        StorageSyncer,
        StreamingClient,
    >
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        client_notification_listener: ClientNotificationListener,
        commit_notification_listener: CommitNotificationListener,
        consensus_notification_handler: ConsensusNotificationHandler,
        driver_configuration: DriverConfiguration,
        error_notification_listener: ErrorNotificationListener,
        event_subscription_service: Arc<Mutex<EventSubscriptionService>>,
        mempool_notification_handler: MempoolNotificationHandler<MempoolNotifier>,
        metadata_storage: MetadataStorage,
        storage_service_notification_handler: StorageServiceNotificationHandler<
            StorageServiceNotifier,
        >,
        storage_synchronizer: StorageSyncer,
        aptos_data_client: DataClient,
        streaming_client: StreamingClient,
        storage: Arc<dyn DbReader>,
        time_service: TimeService,
    ) -> Self {
        let output_fallback_handler =
            OutputFallbackHandler::new(driver_configuration.clone(), time_service.clone());
        let bootstrapper = Bootstrapper::new(
            driver_configuration.clone(),
            metadata_storage,
            output_fallback_handler.clone(),
            streaming_client.clone(),
            storage.clone(),
            storage_synchronizer.clone(),
        );
        let continuous_syncer = ContinuousSyncer::new(
            driver_configuration.clone(),
            streaming_client,
            output_fallback_handler,
            storage.clone(),
            storage_synchronizer.clone(),
        );

        Self {
            bootstrapper,
            client_notification_listener,
            commit_notification_listener,
            consensus_notification_handler,
            continuous_syncer,
            aptos_data_client,
            driver_configuration,
            error_notification_listener,
            event_subscription_service,
            mempool_notification_handler,
            start_time: None,
            storage,
            storage_service_notification_handler,
            storage_synchronizer,
            time_service,
        }
    }

    /// 启动 state sync driver 主循环。
    ///
    /// 主循环不会主动返回；关闭依赖 runtime 终止或所有输入 channel 被上层 drop。每个分支都必须
    /// 保持短时间处理或显式 `await`，避免阻塞其他通知，尤其是 consensus sync/commit 响应。
    pub async fn start_driver(mut self) {
        let mut progress_check_interval = IntervalStream::new(interval(Duration::from_millis(
            self.driver_configuration.config.progress_check_interval_ms,
        )))
        .fuse();

        // 记录启动时间并进入长期 select 循环。
        info!(LogSchema::new(LogEntry::Driver).message("Started the state sync v2 driver!"));
        self.start_time = Some(self.time_service.now());
        loop {
            ::futures::select! {
                notification = self.client_notification_listener.select_next_some() => {
                    self.handle_client_notification(notification).await;
                },
                notification = self.commit_notification_listener.select_next_some() => {
                    self.handle_snapshot_commit_notification(notification).await;
                }
                notification = self.consensus_notification_handler.select_next_some() => {
                    self.handle_consensus_or_observer_notification(notification).await;
                }
                notification = self.error_notification_listener.select_next_some() => {
                    self.handle_error_notification(notification).await;
                }
                _ = progress_check_interval.select_next_some() => {
                    self.drive_progress().await;
                }
            }
        }
    }

    /// 处理 consensus 或 consensus observer 发来的通知。
    ///
    /// 如果节点未启用相关组件或 bootstrap 尚未完成，必须对通知中的 oneshot 立即响应错误；否则
    /// 上游 consensus 可能一直等待 state sync ack。通过校验后再按 commit、sync target 或
    /// sync duration 分发。
    async fn handle_consensus_or_observer_notification(
        &mut self,
        notification: ConsensusNotification,
    ) {
        // 先检查当前节点是否允许处理该通知，以及 bootstrap 是否已经建立可信存储基线。
        let result = if !self.is_consensus_or_observer_enabled() {
            Err(Error::FullNodeConsensusNotification(format!(
                "Received consensus notification: {:?}",
                notification
            )))
        } else if !self.bootstrapper.is_bootstrapped() {
            Err(Error::BootstrapNotComplete(format!(
                "Received consensus notification: {:?}",
                notification
            )))
        } else {
            Ok(())
        };

        // 校验失败也必须响应上游，避免 consensus/observer 的等待句柄悬空。
        if let Err(error) = result {
            match notification {
                ConsensusNotification::NotifyCommit(commit_notification) => {
                    let _ = self
                        .consensus_notification_handler
                        .respond_to_commit_notification(commit_notification, Err(error.clone()));
                },
                ConsensusNotification::SyncToTarget(sync_notification) => {
                    let _ = self
                        .consensus_notification_handler
                        .respond_to_sync_target_notification(sync_notification, Err(error.clone()));
                },
                ConsensusNotification::SyncForDuration(sync_notification) => {
                    let _ = self
                        .consensus_notification_handler
                        .respond_to_sync_duration_notification(
                            sync_notification,
                            Err(error.clone()),
                            None,
                        );
                },
            }
            warn!(LogSchema::new(LogEntry::ConsensusNotification)
                .error(&error)
                .message("Error encountered when handling the consensus notification!"));
            return;
        }

        // 校验通过后按通知类型处理。
        let result = match notification {
            ConsensusNotification::NotifyCommit(commit_notification) => {
                self.handle_consensus_commit_notification(commit_notification)
                    .await
            },
            ConsensusNotification::SyncToTarget(sync_notification) => {
                self.handle_consensus_sync_target_notification(sync_notification)
                    .await
            },
            ConsensusNotification::SyncForDuration(sync_notification) => {
                self.handle_consensus_sync_duration_notification(sync_notification)
                    .await
            },
        };

        // 处理阶段的错误已经在对应 handler 中尽量响应上游，这里只做节流前的日志记录。
        if let Err(error) = result {
            warn!(LogSchema::new(LogEntry::ConsensusNotification)
                .error(&error)
                .message("Error encountered when handling the consensus notification!"));
        }
    }

    /// 处理 consensus 或 observer 的 commit notification。
    ///
    /// commit notification 表示上游已经提交交易，state sync 不再执行这些交易，只负责把事件、
    /// mempool 和 storage service 通知链路补齐，并向上游返回 ack。通知失败不会回滚已经提交的
    /// 存储状态。
    async fn handle_consensus_commit_notification(
        &mut self,
        commit_notification: ConsensusCommitNotification,
    ) -> Result<(), Error> {
        info!(
            LogSchema::new(LogEntry::ConsensusNotification).message(&format!(
                "Received a consensus commit notification! Total transactions: {:?}, events: {:?}",
                commit_notification.get_transactions().len(),
                commit_notification.get_subscribable_events().len()
            ))
        );
        self.update_consensus_commit_metrics(&commit_notification);

        // 将提交后的交易和可订阅事件广播到 mempool、event subscription 和 storage service。
        let committed_transactions = CommittedTransactions {
            events: commit_notification.get_subscribable_events().clone(),
            transactions: commit_notification.get_transactions().clone(),
        };
        utils::handle_committed_transactions(
            committed_transactions,
            self.storage.clone(),
            self.mempool_notification_handler.clone(),
            self.event_subscription_service.clone(),
            self.storage_service_notification_handler.clone(),
        )
        .await;

        // 必须响应 consensus commit notification；否则上游可能阻塞等待 ack。
        self.consensus_notification_handler
            .respond_to_commit_notification(commit_notification, Ok(()))?;

        // consensus 可能先发 sync request、随后异步提交目标版本；commit 后需要重新检查请求是否满足。
        self.check_sync_request_progress().await
    }

    /// 根据 consensus commit notification 更新 driver 和 synchronizer 指标。
    ///
    /// 这些指标只用于观测，不参与同步正确性；实际版本边界仍以存储中的 ledger info 和
    /// pre-commit progress 为准。
    fn update_consensus_commit_metrics(
        &self,
        consensus_commit_notification: &ConsensusCommitNotification,
    ) {
        // 记录 driver 收到 consensus commit notification 的次数。
        metrics::increment_counter(
            &metrics::DRIVER_COUNTERS,
            metrics::DRIVER_CONSENSUS_COMMIT_NOTIFICATION,
        );

        // consensus 已经执行这些交易，这里把数量计入 synchronizer 观测指标。
        let num_synced_transactions = consensus_commit_notification.get_transactions().len();
        metrics::increment_gauge(
            &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
            metrics::StorageSynchronizerOperations::ExecutedTransactions.get_label(),
            num_synced_transactions as u64,
        );

        // 依据存储当前版本更新 synced version 指标。
        utils::update_new_synced_metrics(self.storage.clone(), num_synced_transactions);

        // 如果事件中包含 new epoch，则同步 epoch 指标。
        let reconfiguration_occurred = consensus_commit_notification
            .get_subscribable_events()
            .iter()
            .any(ContractEvent::is_new_epoch_event);
        utils::update_new_epoch_metrics(self.storage.clone(), reconfiguration_occurred);
    }

    /// 处理 consensus 或 observer 的“同步一段时间”请求。
    ///
    /// 该请求会阻塞上游，直到 duration 到达且 storage synchronizer 已经 drain；driver 保存请求
    /// 后由周期性 progress tick 和 commit notification 共同推进。
    async fn handle_consensus_sync_duration_notification(
        &mut self,
        sync_duration_notification: ConsensusSyncDurationNotification,
    ) -> Result<(), Error> {
        // 记录请求到达时的 pre-committed version，便于排查 handover 前后的进度。
        let latest_synced_version = utils::fetch_pre_committed_version(self.storage.clone())?;
        info!(
            LogSchema::new(LogEntry::ConsensusNotification).message(&format!(
                "Received a consensus sync duration notification! Duration: {:?}. Latest synced version: {:?}",
                sync_duration_notification.get_duration(), latest_synced_version,
            ))
        );
        metrics::increment_counter(
            &metrics::DRIVER_COUNTERS,
            metrics::DRIVER_CONSENSUS_SYNC_DURATION_NOTIFICATION,
        );

        // 保存 active duration request；完成时会通过原 notification 中的 responder 回复 consensus。
        self.consensus_notification_handler
            .initialize_sync_duration_request(sync_duration_notification)
            .await
    }

    /// 处理 consensus 或 observer 的“同步到目标 ledger info”请求。
    ///
    /// target request 要求 state sync 推进到指定 ledger info 边界。请求初始化会校验 target 相对
    /// 当前 pre-commit 和 committed 版本的位置，避免覆盖 consensus 已经接管的存储时间线。
    async fn handle_consensus_sync_target_notification(
        &mut self,
        sync_target_notification: ConsensusSyncTargetNotification,
    ) -> Result<(), Error> {
        // 同时读取 pre-committed version 和 latest committed ledger info，用于判断目标是否有效。
        let latest_pre_committed_version =
            utils::fetch_pre_committed_version(self.storage.clone())?;
        let latest_synced_ledger_info =
            utils::fetch_latest_synced_ledger_info(self.storage.clone())?;
        let latest_committed_version = latest_synced_ledger_info.ledger_info().version();

        // 记录目标和本地边界，方便定位 state sync 与 consensus 交接卡住的问题。
        info!(
            LogSchema::new(LogEntry::ConsensusNotification).message(&format!(
                "Received a consensus sync target notification! Target: {:?}. \
                Latest pre-committed version: {}. Latest committed version: {}.",
                sync_target_notification.get_target(),
                latest_pre_committed_version,
                latest_committed_version,
            ))
        );
        metrics::increment_counter(
            &metrics::DRIVER_COUNTERS,
            metrics::DRIVER_CONSENSUS_SYNC_TARGET_NOTIFICATION,
        );

        // 保存 active target request；完成或错误时会用该 notification 的 responder 回复上游。
        self.consensus_notification_handler
            .initialize_sync_target_request(
                sync_target_notification,
                latest_pre_committed_version,
                latest_synced_ledger_info,
            )
            .await
    }

    /// 处理 driver client 发来的通知。
    ///
    /// 当前 client 通知用于 `block_until_initialized()` 等待 bootstrap 完成。订阅动作只登记
    /// oneshot sender，不会主动推进同步。
    async fn handle_client_notification(&mut self, notification: DriverNotification) {
        debug!(LogSchema::new(LogEntry::ClientNotification)
            .message("Received a notify bootstrap notification from the client!"));
        metrics::increment_counter(
            &metrics::DRIVER_COUNTERS,
            metrics::DRIVER_CLIENT_NOTIFICATION,
        );

        // TODO(joshlind): 如果 client 长期只支持一种通知类型，可简化该分发结构。
        // 提取等待 bootstrap 完成的通知 channel。
        let DriverNotification::NotifyOnceBootstrapped(notifier_channel) = notification;

        // 订阅 bootstrap 完成信号；如果已经完成，bootstrapper 会立即响应。
        if let Err(error) = self
            .bootstrapper
            .subscribe_to_bootstrap_notifications(notifier_channel)
            .await
        {
            warn!(LogSchema::new(LogEntry::ClientNotification)
                .error(&error)
                .message("Failed to subscribe to bootstrap notifications!"));
        }
    }

    /// 处理 storage synchronizer 发来的 state snapshot commit notification。
    ///
    /// 该路径用于 bootstrap 下载状态快照完成后通知 mempool、事件订阅和 storage service。状态值
    /// 已经由 synchronizer 写入并 finalize，driver 这里只做提交后通知。
    async fn handle_snapshot_commit_notification(
        &mut self,
        commit_notification: CommitNotification,
    ) {
        let CommitNotification::CommittedStateSnapshot(committed_snapshot) = commit_notification;
        info!(
            LogSchema::new(LogEntry::SynchronizerNotification).message(&format!(
                "Received a state snapshot commit notification from the storage synchronizer. \
                        Snapshot version: {:?}. Last committed index: {:?}.",
                committed_snapshot.version, committed_snapshot.last_committed_state_index,
            ))
        );

        // state snapshot 对应的目标交易也需要走提交后通知链路。
        utils::handle_committed_transactions(
            committed_snapshot.committed_transaction,
            self.storage.clone(),
            self.mempool_notification_handler.clone(),
            self.event_subscription_service.clone(),
            self.storage_service_notification_handler.clone(),
        )
        .await;
    }

    /// 处理 storage synchronizer 错误通知。
    ///
    /// 错误表示某个 data notification 的执行、apply、ledger update 或 commit 失败。driver 会把
    /// 对应 stream 标记为 invalid，让 data streaming service 关闭该请求并按策略重选 peer 或回退。
    async fn handle_error_notification(&mut self, error_notification: ErrorNotification) {
        warn!(LogSchema::new(LogEntry::SynchronizerNotification)
            .error_notification(error_notification.clone())
            .message("Received an error notification from the storage synchronizer!"));

        // 终止当前活跃 stream；bootstrap 和 continuous syncer 维护各自的 active stream 状态。
        let notification_id = error_notification.notification_id;
        let notification_feedback = NotificationFeedback::InvalidPayloadData;
        if self.bootstrapper.is_bootstrapped() {
            if let Err(error) = self
                .continuous_syncer
                .handle_storage_synchronizer_error(NotificationAndFeedback::new(
                    notification_id,
                    notification_feedback,
                ))
                .await
            {
                error!(LogSchema::new(LogEntry::SynchronizerNotification)
                    .message(&format!(
                        "Failed to terminate the active stream for the continuous syncer! Error: {:?}",
                        error
                    )));
            }
        } else if let Err(error) = self
            .bootstrapper
            .handle_storage_synchronizer_error(NotificationAndFeedback::new(
                notification_id,
                notification_feedback,
            ))
            .await
        {
            error!(
                LogSchema::new(LogEntry::SynchronizerNotification).message(&format!(
                    "Failed to terminate the active stream for the bootstrapper! Error: {:?}",
                    error
                ))
            );
        };
    }

    /// 检查 active consensus sync request 是否已经满足。
    ///
    /// 满足条件后必须先等待 storage synchronizer 的 pending pipeline 清空，再响应 consensus。
    /// 对 duration request，还要确保 synced version 与 latest ledger info version 对齐，避免把
    /// pre-committed 但未 ledger-finalized 的状态交还给 consensus。
    async fn check_sync_request_progress(&mut self) -> Result<(), Error> {
        // 检查 active request 是否存在且已满足目标版本或持续时间。
        let consensus_sync_request = self.consensus_notification_handler.get_sync_request();
        match consensus_sync_request.lock().as_ref() {
            Some(consensus_sync_request) => {
                let latest_synced_ledger_info =
                    utils::fetch_latest_synced_ledger_info(self.storage.clone())?;
                if !consensus_sync_request
                    .sync_request_satisfied(&latest_synced_ledger_info, self.time_service.clone())
                {
                    return Ok(()); // sync request 尚未满足。
                }
            },
            None => {
                return Ok(()); // 没有 active sync request。
            },
        }

        // 请求已满足，但 storage synchronizer 可能仍有执行、ledger update 或 commit 中的 chunk。
        // 等待 pipeline drain 后再通知 consensus，避免上游接管时底层存储仍在推进。
        while self.storage_synchronizer.pending_storage_data() {
            sample!(
                SampleRate::Duration(Duration::from_secs(PENDING_DATA_LOG_FREQ_SECS)),
                info!("Waiting for the storage synchronizer to handle pending data!")
            );

            // 主循环主动让出，避免持续轮询饿死 synchronizer 的异步任务。
            yield_now().await;
        }

        // duration request 没有固定 ledger target；只有 pre-committed version 与最新 ledger info
        // version 对齐时，才能停止 state sync 并交还给 consensus。
        if let Some(sync_request) = consensus_sync_request.lock().as_ref() {
            if sync_request.is_sync_duration_request() {
                // 读取本地 pre-committed version 与 latest ledger info version。
                let latest_synced_version =
                    utils::fetch_pre_committed_version(self.storage.clone())?;
                let latest_synced_ledger_info =
                    utils::fetch_latest_synced_ledger_info(self.storage.clone())?;
                let latest_ledger_info_version = latest_synced_ledger_info.ledger_info().version();

                // 若二者未对齐，继续同步，直到有 ledger info 确认对应状态。
                if latest_synced_version != latest_ledger_info_version {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(DRIVER_INFO_LOG_FREQ_SECS)),
                        info!(
                            "Waiting for state sync to sync to a ledger info! \
                            Latest synced version: {:?}, latest ledger info version: {:?}",
                            latest_synced_version, latest_ledger_info_version
                        )
                    );

                    return Ok(()); // state sync 需要继续运行。
                }
            }
        }

        // 响应并清除已满足的 sync request。
        let latest_synced_ledger_info =
            utils::fetch_latest_synced_ledger_info(self.storage.clone())?;
        self.consensus_notification_handler
            .handle_satisfied_sync_request(latest_synced_ledger_info)
            .await?;

        // 如果没有新的 active request，重置 continuous syncer 并 finish chunk executor，把执行控制权
        // 交还给 consensus/observer；后续若再次收到 sync request，会重新建立 stream 状态。
        if !self.active_sync_request() {
            self.continuous_syncer.reset_active_stream(None).await?;
            self.storage_synchronizer.finish_chunk_executor(); // consensus 或 observer 现在接管执行。
        }

        Ok(())
    }

    /// 如果当前存在来自 consensus 或 observer 的 active sync request，返回 true。
    fn active_sync_request(&self) -> bool {
        self.consensus_notification_handler.active_sync_request()
    }

    /// 如果该节点启用了 consensus 或 consensus observer 通知处理，返回 true。
    fn is_consensus_or_observer_enabled(&self) -> bool {
        self.driver_configuration.role == RoleType::Validator
            || self
                .driver_configuration
                .consensus_observer_config
                .observer_enabled
    }

    /// 如果 bootstrap 已完成且没有 active state sync request，说明 consensus 或 observer 正在接管执行。
    fn check_if_consensus_or_observer_executing(&self) -> bool {
        self.is_consensus_or_observer_enabled()
            && self.bootstrapper.is_bootstrapped()
            && !self.active_sync_request()
    }

    /// 检查是否可以自动完成 bootstrap。
    ///
    /// 该逻辑只适用于启用 consensus/observer、使用 genesis waypoint 且配置允许 auto-bootstrap 的
    /// 节点。典型场景是单节点部署，没有 peer 可供 state sync 下载，但本地 genesis 状态已经足够。
    async fn check_auto_bootstrapping(&mut self) {
        if !self.bootstrapper.is_bootstrapped()
            && self.is_consensus_or_observer_enabled()
            && self.driver_configuration.config.enable_auto_bootstrapping
            && self.driver_configuration.waypoint.version() == 0
        {
            if let Some(start_time) = self.start_time {
                if let Some(connection_deadline) = start_time.checked_add(Duration::from_secs(
                    self.driver_configuration
                        .config
                        .max_connection_deadline_secs,
                )) {
                    if self.time_service.now() >= connection_deadline {
                        info!(LogSchema::new(LogEntry::AutoBootstrapping).message(
                            "Passed the connection deadline! Auto-bootstrapping the validator!"
                        ));
                        if let Err(error) = self.bootstrapper.bootstrapping_complete().await {
                            warn!(LogSchema::new(LogEntry::AutoBootstrapping)
                                .error(&error)
                                .message("Failed to mark bootstrapping as complete!"));
                        }
                    }
                } else {
                    warn!(LogSchema::new(LogEntry::AutoBootstrapping)
                        .message("The connection deadline overflowed! Unable to auto-bootstrap!"));
                }
            }
        }
    }

    /// 周期性推动 state sync 进度。
    ///
    /// 该函数先更新指标并检查是否有可用 peer，再根据当前阶段选择 bootstrapper 或 continuous
    /// syncer。若 consensus/observer 已经接管且没有 active sync request，state sync 不主动拉取新
    /// 数据，避免与 consensus 的执行路径争用存储时间线。
    async fn drive_progress(&mut self) {
        // 更新当前执行组件指标。
        self.update_executing_component_metrics();

        // 读取 peer 全局数据摘要；没有活跃 peer 时只能尝试 auto-bootstrap。
        let global_data_summary = self.aptos_data_client.get_global_data_summary();
        if global_data_summary.is_empty() {
            trace!(LogSchema::new(LogEntry::Driver).message(
                "The global data summary is empty! It's likely that we have no active peers."
            ));
            return self.check_auto_bootstrapping().await;
        }

        // 每个 tick 都检查 active sync request，避免只依赖 commit notification 推进完成。
        if let Err(error) = self.check_sync_request_progress().await {
            warn!(LogSchema::new(LogEntry::Driver)
                .error(&error)
                .message("Error found when checking the sync request progress!"));
        }

        // consensus/observer 已接管时，state sync 暂停主动同步。
        if self.check_if_consensus_or_observer_executing() {
            return;
        }

        // 根据 bootstrap 状态选择连续同步或初始 bootstrap。
        if self.bootstrapper.is_bootstrapped() {
            // 把 active consensus sync request 共享给 continuous syncer，用于限制目标版本。
            let consensus_sync_request = self.consensus_notification_handler.get_sync_request();

            // 推动连续同步；失败会节流日志并记录指标，下一次 tick 会重新尝试。
            if let Err(error) = self
                .continuous_syncer
                .drive_progress(consensus_sync_request)
                .await
            {
                sample!(
                    SampleRate::Duration(Duration::from_secs(DRIVER_ERROR_LOG_FREQ_SECS)),
                    warn!(LogSchema::new(LogEntry::Driver)
                        .error(&error)
                        .message("Error found when driving progress of the continuous syncer!"));
                );
                metrics::increment_counter(&metrics::CONTINUOUS_SYNCER_ERRORS, error.get_label());
            }
        } else if let Err(error) = self.bootstrapper.drive_progress(&global_data_summary).await {
            sample!(
                    SampleRate::Duration(Duration::from_secs(DRIVER_ERROR_LOG_FREQ_SECS)),
                    warn!(LogSchema::new(LogEntry::Driver)
                        .error(&error)
                        .message("Error found when checking the bootstrapper progress!"));
            );
            metrics::increment_counter(&metrics::BOOTSTRAPPER_ERRORS, error.get_label());
        };
    }

    /// 更新 driver 当前执行组件的指标。
    ///
    /// 指标用于观测控制权在 bootstrapper、continuous syncer、consensus 和 observer 之间的切换；
    /// 不参与实际调度判断。
    fn update_executing_component_metrics(&self) {
        // 根据 bootstrap 和 active sync request 状态判断当前主导组件。
        let executing_component = if self.check_if_consensus_or_observer_executing() {
            if self.driver_configuration.role.is_validator() {
                ExecutingComponent::Consensus
            } else {
                ExecutingComponent::ConsensusObserver
            }
        } else if self.bootstrapper.is_bootstrapped() {
            ExecutingComponent::ContinuousSyncer
        } else {
            ExecutingComponent::Bootstrapper
        };

        // 记录当前组件被观察到的次数。
        metrics::increment_counter(
            &metrics::EXECUTING_COMPONENT,
            executing_component.get_label(),
        );

        // validator consensus 正在接管执行时置位 gauge，其他组件运行时清零。
        if executing_component == ExecutingComponent::Consensus {
            metrics::CONSENSUS_EXECUTING_GAUGE.set(1);
        } else {
            metrics::CONSENSUS_EXECUTING_GAUGE.set(0);
        }
    }
}
