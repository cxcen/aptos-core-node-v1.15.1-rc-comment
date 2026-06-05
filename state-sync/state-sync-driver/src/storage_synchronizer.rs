// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    logging::{LogEntry, LogSchema},
    metadata_storage::MetadataStorageInterface,
    metrics,
    notification_handlers::{
        CommitNotification, CommittedTransactions, ErrorNotification, MempoolNotificationHandler,
        StorageServiceNotificationHandler,
    },
    utils,
};
use aptos_config::config::StateSyncDriverConfig;
use aptos_data_streaming_service::data_notification::NotificationId;
use aptos_event_notifications::EventSubscriptionService;
use aptos_executor_types::{ChunkCommitNotification, ChunkExecutorTrait};
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_mempool_notifications::MempoolNotificationSender;
use aptos_metrics_core::HistogramTimer;
use aptos_storage_interface::{DbReader, DbReaderWriter, StateSnapshotReceiver};
use aptos_storage_service_notifications::StorageServiceNotificationSender;
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures,
    state_store::{
        state_key::StateKey,
        state_value::{StateValue, StateValueChunkWithProof},
    },
    transaction::{
        Transaction, TransactionListWithProofV2, TransactionOutput,
        TransactionOutputListWithProofV2, Version,
    },
};
use async_trait::async_trait;
use futures::{channel::mpsc, SinkExt, StreamExt};
use std::{
    future::Future,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Instant,
};
use tokio::{runtime::Handle, task::JoinHandle};

/// 负责把 state sync 获取的数据验证后写入本地存储。
///
/// 该接口把 driver/bootstrapper/continuous syncer 与底层 `ChunkExecutor` 解耦。调用方只提交已经
/// 验证过 ledger info 的交易、输出或状态值；实现内部再拆成执行、ledger update、commit 和
/// post-process pipeline。重置和 finish 方法用于 state sync 与 consensus 在同一 executor 上交接。
#[async_trait]
pub trait StorageSynchronizerInterface {
    /// 应用一批 transaction outputs。
    ///
    /// 前置条件：调用方已经验证 `target_ledger_info` 和可选 epoch ending ledger info。函数只负责
    /// 把输出送入 synchronizer pipeline，不在当前 async 任务中直接阻塞提交。
    async fn apply_transaction_outputs(
        &mut self,
        notification_metadata: NotificationMetadata,
        output_list_with_proof: TransactionOutputListWithProofV2,
        target_ledger_info: LedgerInfoWithSignatures,
        end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error>;

    /// 执行一批 transactions。
    ///
    /// 前置条件：调用方已经验证 ledger info 和交易 proof。执行本身会在 blocking 任务中运行，
    /// 避免占用 async runtime worker。
    async fn execute_transactions(
        &mut self,
        notification_metadata: NotificationMetadata,
        transaction_list_with_proof: TransactionListWithProofV2,
        target_ledger_info: LedgerInfoWithSignatures,
        end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error>;

    /// 初始化 state snapshot receiver。
    ///
    /// `target_ledger_info` 和 `target_output_with_proof` 定义 snapshot 目标版本与 state root；
    /// `epoch_change_proofs` 用于 finalize snapshot 时写入必要的 epoch 边界。调用方必须已经验证
    /// 这些证明。返回的 join handle 代表后台 receiver 任务；关闭 channel 会让任务自然退出。
    fn initialize_state_synchronizer(
        &mut self,
        epoch_change_proofs: Vec<LedgerInfoWithSignatures>,
        target_ledger_info: LedgerInfoWithSignatures,
        target_output_with_proof: TransactionOutputListWithProofV2,
    ) -> Result<JoinHandle<()>, Error>;

    /// 如果仍有数据块等待执行、apply、ledger update、commit 或 post-process，返回 true。
    ///
    /// driver 在响应 consensus sync request 前会轮询该值，确保 state sync pipeline 已经 drain。
    fn pending_storage_data(&self) -> bool;

    /// 保存给定 state value chunk。
    ///
    /// 前置条件：必须已经调用 `initialize_state_synchronizer()`，否则没有 snapshot receiver channel
    /// 可接收 state chunks。函数只把 chunk 送入 receiver pipeline。
    async fn save_state_values(
        &mut self,
        notification_id: NotificationId,
        state_value_chunk_with_proof: StateValueChunkWithProof,
    ) -> Result<(), Error>;

    /// 重置 chunk executor。
    ///
    /// state sync 与 consensus 共享 executor 缓存状态；在新 stream 或控制权切换前 reset 可以丢弃
    /// 旧的推测 chunk，避免下一轮同步观察到无效内存状态。
    fn reset_chunk_executor(&self) -> Result<(), Error>;

    /// 结束本轮 state sync 对 chunk executor 的使用，并释放内存资源。
    ///
    /// driver 在 bootstrap 完成或把控制权交还给 consensus/observer 时调用该函数，防止 executor
    /// 持有不再需要的 chunk 缓存。
    fn finish_chunk_executor(&self);
}

/// data notification 的附带元数据。
///
/// `creation_time` 用于计算从网络通知创建到执行/提交各阶段的延迟；`notification_id` 用于在
/// 失败时反馈给 data streaming service 并终止对应 stream。
#[derive(Copy, Clone, Debug)]
pub struct NotificationMetadata {
    pub creation_time: Instant,
    pub notification_id: NotificationId,
}

impl NotificationMetadata {
    pub fn new(creation_time: Instant, notification_id: NotificationId) -> Self {
        Self {
            creation_time,
            notification_id,
        }
    }

    #[cfg(test)]
    /// 测试用：创建带指定 notification id 的元数据。
    pub fn new_for_test(notification_id: NotificationId) -> Self {
        Self::new(Instant::now(), notification_id)
    }
}

/// state sync 使用的 `StorageSynchronizerInterface` 实现。
///
/// 该结构持有一组 channel，把交易/output chunk 依次送过 executor、ledger updater、committer 和
/// commit post-processor。state snapshot 另有独立 receiver。`pending_data_chunks` 是跨阶段共享的
/// pipeline 计数，用于 driver 判断是否可以响应 consensus。
pub struct StorageSynchronizer<ChunkExecutor, MetadataStorage> {
    // 交易和输出 chunk 的执行器，底层同时服务 state sync 和 consensus。
    chunk_executor: Arc<ChunkExecutor>,

    // 向 driver 通知 state snapshot 已提交的 channel。
    commit_notification_sender: mpsc::UnboundedSender<CommitNotification>,

    // state sync driver 配置。
    driver_config: StateSyncDriverConfig,

    // 向 driver 上报 storage synchronizer 错误的 channel。
    error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,

    // 发送交易/output chunk 给 executor 阶段的 channel。
    executor_notifier: mpsc::Sender<StorageDataChunk>,

    // 写入 snapshot 同步进度的 metadata storage。
    metadata_storage: MetadataStorage,

    // 正在 pipeline 中等待执行、apply、ledger update、commit 或 post-process 的 chunk 数。
    //
    // 该计数只用于 driver drain 判断和指标，使用 `Relaxed` 原子序即可；它不发布 chunk 数据内容，
    // 数据可见性由 channel 发送/接收和底层任务顺序保证。
    pending_data_chunks: Arc<AtomicU64>,

    // 可选 runtime；未指定时使用当前 Tokio runtime。
    runtime: Option<Handle>,

    // 发送 state value chunk 给 snapshot receiver 的 channel；只有 fast sync snapshot 阶段存在。
    state_snapshot_notifier: Option<mpsc::Sender<StorageDataChunk>>,

    // 本地存储读写句柄，state snapshot finalize 和指标初始化需要使用。
    storage: DbReaderWriter,
}

// TODO(joshlind): 由于派生 `Clone` 对泛型约束的限制，当前不能直接 derive。背景见：
// https://github.com/rust-lang/rust/issues/26925。
impl<
        ChunkExecutor: ChunkExecutorTrait + 'static,
        MetadataStorage: MetadataStorageInterface + Clone,
    > Clone for StorageSynchronizer<ChunkExecutor, MetadataStorage>
{
    fn clone(&self) -> Self {
        Self {
            chunk_executor: self.chunk_executor.clone(),
            commit_notification_sender: self.commit_notification_sender.clone(),
            driver_config: self.driver_config,
            error_notification_sender: self.error_notification_sender.clone(),
            executor_notifier: self.executor_notifier.clone(),
            pending_data_chunks: self.pending_data_chunks.clone(),
            metadata_storage: self.metadata_storage.clone(),
            runtime: self.runtime.clone(),
            state_snapshot_notifier: self.state_snapshot_notifier.clone(),
            storage: self.storage.clone(),
        }
    }
}

impl<
        ChunkExecutor: ChunkExecutorTrait + 'static,
        MetadataStorage: MetadataStorageInterface + Clone,
    > StorageSynchronizer<ChunkExecutor, MetadataStorage>
{
    /// 创建 storage synchronizer，并返回各后台阶段的 join handle。
    ///
    /// pipeline 顺序为：executor/apply -> ledger updater -> committer -> commit post-processor。
    /// 每个阶段之间使用有界 channel，达到容量上限时会触发背压指标并等待下游消费。
    pub fn new<
        MempoolNotifier: MempoolNotificationSender,
        StorageServiceNotifier: StorageServiceNotificationSender,
    >(
        driver_config: StateSyncDriverConfig,
        chunk_executor: Arc<ChunkExecutor>,
        commit_notification_sender: mpsc::UnboundedSender<CommitNotification>,
        error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
        event_subscription_service: Arc<Mutex<EventSubscriptionService>>,
        mempool_notification_handler: MempoolNotificationHandler<MempoolNotifier>,
        storage_service_notification_handler: StorageServiceNotificationHandler<
            StorageServiceNotifier,
        >,
        metadata_storage: MetadataStorage,
        storage: DbReaderWriter,
        runtime: Option<Handle>,
    ) -> (Self, StorageSynchronizerHandles) {
        // 创建发送给 executor 阶段的有界 channel。
        let max_pending_data_chunks = driver_config.max_pending_data_chunks as usize;
        let (executor_notifier, executor_listener) = mpsc::channel(max_pending_data_chunks);

        // 创建 executor 完成后通知 ledger updater 的 channel。
        let (ledger_updater_notifier, ledger_updater_listener) =
            mpsc::channel(max_pending_data_chunks);

        // 创建 ledger update 完成后通知 committer 的 channel。
        let (committer_notifier, committer_listener) = mpsc::channel(max_pending_data_chunks);

        // 创建 commit 完成后通知 post-processor 的 channel。
        let (commit_post_processor_notifier, commit_post_processor_listener) =
            mpsc::channel(max_pending_data_chunks);

        // 创建跨阶段共享的 pending chunk 计数器。
        let pending_data_chunks = Arc::new(AtomicU64::new(0));
        let executor_handle = spawn_executor(
            chunk_executor.clone(),
            error_notification_sender.clone(),
            executor_listener,
            ledger_updater_notifier,
            pending_data_chunks.clone(),
            runtime.clone(),
        );

        // 启动 ledger updater，负责在执行/apply 后推进 ledger。
        let ledger_updater_handle = spawn_ledger_updater(
            chunk_executor.clone(),
            error_notification_sender.clone(),
            ledger_updater_listener,
            committer_notifier,
            pending_data_chunks.clone(),
            runtime.clone(),
        );

        // 启动 committer，负责提交已经 update ledger 但仍 pending 的 chunk。
        let committer_handle = spawn_committer(
            chunk_executor.clone(),
            error_notification_sender.clone(),
            committer_listener,
            commit_post_processor_notifier,
            pending_data_chunks.clone(),
            runtime.clone(),
            storage.reader.clone(),
        );

        // 启动 commit post-processor，负责 mempool、event subscription 和 storage service 通知。
        let commit_post_processor_handle = spawn_commit_post_processor(
            commit_post_processor_listener,
            event_subscription_service,
            mempool_notification_handler,
            storage_service_notification_handler,
            pending_data_chunks.clone(),
            runtime.clone(),
            storage.reader.clone(),
        );

        // 初始化同步进度指标，确保 driver 启动时 gauge 有本地存储基线。
        utils::initialize_sync_gauges(storage.reader.clone())
            .expect("Failed to initialize the metric gauges!");

        // 组装 synchronizer 本体；后台任务已经持有各自 listener。
        let storage_synchronizer = Self {
            chunk_executor,
            commit_notification_sender,
            driver_config,
            error_notification_sender,
            executor_notifier,
            pending_data_chunks,
            metadata_storage,
            runtime,
            state_snapshot_notifier: None,
            storage,
        };

        // 返回后台任务 handle，测试可以用它们观测任务生命周期。
        let storage_synchronizer_handles = StorageSynchronizerHandles {
            executor: executor_handle,
            ledger_updater: ledger_updater_handle,
            committer: committer_handle,
            commit_post_processor: commit_post_processor_handle,
        };

        (storage_synchronizer, storage_synchronizer_handles)
    }

    /// 把新的交易或输出 chunk 发送给 executor 阶段。
    ///
    /// 发送成功后才增加 pending 计数；发送失败表示 pipeline 已关闭，driver 会把它当作 unexpected
    /// error 处理并终止当前 stream。
    async fn notify_executor(&mut self, storage_data_chunk: StorageDataChunk) -> Result<(), Error> {
        if let Err(error) = send_and_monitor_backpressure(
            &mut self.executor_notifier,
            metrics::STORAGE_SYNCHRONIZER_EXECUTOR,
            storage_data_chunk,
        )
        .await
        {
            Err(Error::UnexpectedError(format!(
                "Failed to send storage data chunk to executor: {:?}",
                error
            )))
        } else {
            increment_pending_data_chunks(self.pending_data_chunks.clone());
            Ok(())
        }
    }
}

#[async_trait]
impl<
        ChunkExecutor: ChunkExecutorTrait + 'static,
        MetadataStorage: MetadataStorageInterface + Clone + Send + Sync + 'static,
    > StorageSynchronizerInterface for StorageSynchronizer<ChunkExecutor, MetadataStorage>
{
    async fn apply_transaction_outputs(
        &mut self,
        notification_metadata: NotificationMetadata,
        output_list_with_proof: TransactionOutputListWithProofV2,
        target_ledger_info: LedgerInfoWithSignatures,
        end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error> {
        // 记录从 notification 创建到进入 apply 阶段的延迟。
        metrics::observe_duration(
            &metrics::DATA_NOTIFICATION_LATENCIES,
            metrics::NOTIFICATION_CREATE_TO_APPLY,
            notification_metadata.creation_time,
        );

        // 把 transaction output chunk 送入 executor/apply 阶段。
        let storage_data_chunk = StorageDataChunk::TransactionOutputs(
            notification_metadata,
            output_list_with_proof,
            target_ledger_info,
            end_of_epoch_ledger_info,
        );
        self.notify_executor(storage_data_chunk).await
    }

    async fn execute_transactions(
        &mut self,
        notification_metadata: NotificationMetadata,
        transaction_list_with_proof: TransactionListWithProofV2,
        target_ledger_info: LedgerInfoWithSignatures,
        end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error> {
        // 记录从 notification 创建到进入 execute 阶段的延迟。
        metrics::observe_duration(
            &metrics::DATA_NOTIFICATION_LATENCIES,
            metrics::NOTIFICATION_CREATE_TO_EXECUTE,
            notification_metadata.creation_time,
        );

        // 把 transaction chunk 送入 executor 阶段。
        let storage_data_chunk = StorageDataChunk::Transactions(
            notification_metadata,
            transaction_list_with_proof,
            target_ledger_info,
            end_of_epoch_ledger_info,
        );
        self.notify_executor(storage_data_chunk).await
    }

    fn initialize_state_synchronizer(
        &mut self,
        epoch_change_proofs: Vec<LedgerInfoWithSignatures>,
        target_ledger_info: LedgerInfoWithSignatures,
        target_output_with_proof: TransactionOutputListWithProofV2,
    ) -> Result<JoinHandle<()>, Error> {
        // 创建发送 state value chunks 给 snapshot receiver 的有界 channel。
        let max_pending_data_chunks = self.driver_config.max_pending_data_chunks as usize;
        let (state_snapshot_notifier, state_snapshot_listener) =
            mpsc::channel(max_pending_data_chunks);

        // 启动 snapshot receiver；它会按 chunk 保存状态值，并在最后一个 chunk 后 finalize snapshot。
        let receiver_handle = spawn_state_snapshot_receiver(
            self.chunk_executor.clone(),
            state_snapshot_listener,
            self.commit_notification_sender.clone(),
            self.error_notification_sender.clone(),
            self.pending_data_chunks.clone(),
            self.metadata_storage.clone(),
            self.storage.clone(),
            epoch_change_proofs,
            target_ledger_info,
            target_output_with_proof,
            self.runtime.clone(),
        );
        self.state_snapshot_notifier = Some(state_snapshot_notifier);

        Ok(receiver_handle)
    }

    fn pending_storage_data(&self) -> bool {
        load_pending_data_chunks(self.pending_data_chunks.clone()) > 0
    }

    async fn save_state_values(
        &mut self,
        notification_id: NotificationId,
        state_value_chunk_with_proof: StateValueChunkWithProof,
    ) -> Result<(), Error> {
        // 获取 snapshot receiver channel，并封装 state value chunk。
        let state_snapshot_notifier = self.state_snapshot_notifier.as_mut().ok_or_else(|| {
            Error::UnexpectedError("The state snapshot receiver has not been initialized!".into())
        })?;
        let storage_data_chunk =
            StorageDataChunk::States(notification_id, state_value_chunk_with_proof);

        // 发送给 snapshot receiver；发送成功后才增加 pending 计数。
        if let Err(error) = send_and_monitor_backpressure(
            state_snapshot_notifier,
            metrics::STORAGE_SYNCHRONIZER_STATE_SNAPSHOT_RECEIVER,
            storage_data_chunk,
        )
        .await
        {
            Err(Error::UnexpectedError(format!(
                "Failed to send storage data chunk to state snapshot listener: {:?}",
                error
            )))
        } else {
            increment_pending_data_chunks(self.pending_data_chunks.clone());
            Ok(())
        }
    }

    fn reset_chunk_executor(&self) -> Result<(), Error> {
        self.chunk_executor.reset().map_err(|error| {
            Error::UnexpectedError(format!(
                "Failed to reset the chunk executor! Error: {:?}",
                error
            ))
        })
    }

    fn finish_chunk_executor(&self) {
        self.chunk_executor.finish()
    }
}

/// storage synchronizer 后台任务的 handle 集合。
///
/// 生产路径不主动 join 这些任务，任务生命周期由 runtime 和 channel 关闭控制；测试可以保留 handle
/// 来检查任务是否仍在运行。
#[allow(dead_code)]
pub struct StorageSynchronizerHandles {
    pub executor: JoinHandle<()>,
    pub ledger_updater: JoinHandle<()>,
    pub committer: JoinHandle<()>,
    pub commit_post_processor: JoinHandle<()>,
}

/// 需要写入存储的数据块。
///
/// `States` 走 snapshot receiver；`Transactions` 和 `TransactionOutputs` 走 executor -> ledger
/// updater -> committer pipeline。变体中携带的 `NotificationMetadata` 用于失败反馈和延迟指标。
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug)]
enum StorageDataChunk {
    States(NotificationId, StateValueChunkWithProof),
    Transactions(
        NotificationMetadata,
        TransactionListWithProofV2,
        LedgerInfoWithSignatures,
        Option<LedgerInfoWithSignatures>,
    ),
    TransactionOutputs(
        NotificationMetadata,
        TransactionOutputListWithProofV2,
        LedgerInfoWithSignatures,
        Option<LedgerInfoWithSignatures>,
    ),
}

/// 启动专用 executor 阶段，执行 transactions 或应用 outputs。
///
/// 该阶段只接收 `Transactions` 与 `TransactionOutputs`。成功后发送 notification metadata 给
/// ledger updater；失败会通知 driver 并递减 pending 计数。
fn spawn_executor<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
    error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
    mut executor_listener: mpsc::Receiver<StorageDataChunk>,
    mut ledger_updater_notifier: mpsc::Sender<NotificationMetadata>,
    pending_data_chunks: Arc<AtomicU64>,
    runtime: Option<Handle>,
) -> JoinHandle<()> {
    // 创建 executor 阶段 future。
    let executor = async move {
        while let Some(storage_data_chunk) = executor_listener.next().await {
            // 开始 execute/apply 阶段计时。
            let _timer = start_execute_apply_timer(&storage_data_chunk);

            // 根据 chunk 类型执行交易或应用 outputs。
            let (notification_metadata, result, executed_chunk) = match storage_data_chunk {
                StorageDataChunk::Transactions(
                    notification_metadata,
                    transactions_with_proof,
                    target_ledger_info,
                    end_of_epoch_ledger_info,
                ) => {
                    // 执行 transaction chunk。
                    let result = execute_transaction_chunk(
                        chunk_executor.clone(),
                        transactions_with_proof,
                        target_ledger_info,
                        end_of_epoch_ledger_info,
                    )
                    .await;
                    (notification_metadata, result, true)
                },
                StorageDataChunk::TransactionOutputs(
                    notification_metadata,
                    outputs_with_proof,
                    target_ledger_info,
                    end_of_epoch_ledger_info,
                ) => {
                    // 应用 output chunk。
                    let result = apply_output_chunk(
                        chunk_executor.clone(),
                        outputs_with_proof,
                        target_ledger_info,
                        end_of_epoch_ledger_info,
                    )
                    .await;
                    (notification_metadata, result, false)
                },
                storage_data_chunk => {
                    unreachable!(
                        "Invalid data chunk sent to executor! This shouldn't happen: {:?}",
                        storage_data_chunk
                    );
                },
            };

            // 执行/apply 成功后通知 ledger updater，否则向 driver 上报错误。
            match result {
                Ok(()) => {
                    // 记录从 notification 创建到进入 ledger update 阶段的延迟。
                    metrics::observe_duration(
                        &metrics::DATA_NOTIFICATION_LATENCIES,
                        metrics::NOTIFICATION_CREATE_TO_UPDATE_LEDGER,
                        notification_metadata.creation_time,
                    );

                    // 通知 ledger updater 继续推进 ledger。
                    if let Err(error) = send_and_monitor_backpressure(
                        &mut ledger_updater_notifier,
                        metrics::STORAGE_SYNCHRONIZER_LEDGER_UPDATER,
                        notification_metadata,
                    )
                    .await
                    {
                        // 无法通知 ledger updater，说明 pipeline 已断开，向 driver 上报错误。
                        let error =
                            format!("Failed to notify the ledger updater! Error: {:?}", error);
                        handle_storage_synchronizer_error(
                            notification_metadata,
                            error,
                            &error_notification_sender,
                            &pending_data_chunks,
                        )
                        .await;
                    }
                },
                Err(error) => {
                    // 执行或 apply 失败，向 driver 上报错误并终止当前 data stream。
                    let error = if executed_chunk {
                        format!("Failed to execute the data chunk! Error: {:?}", error)
                    } else {
                        format!("Failed to apply the data chunk! Error: {:?}", error)
                    };
                    handle_storage_synchronizer_error(
                        notification_metadata,
                        error,
                        &error_notification_sender,
                        &pending_data_chunks,
                    )
                    .await;
                },
            }
        }
    };

    // 在指定 runtime 或当前 runtime 上启动 executor 阶段。
    spawn(runtime, executor)
}

/// 为 executor 阶段启动对应的 execute/apply 计时器。
fn start_execute_apply_timer(storage_data_chunk: &StorageDataChunk) -> HistogramTimer {
    // 根据 chunk 类型选择指标 label。
    let label = match storage_data_chunk {
        StorageDataChunk::Transactions(_, _, _, _) => metrics::STORAGE_SYNCHRONIZER_EXECUTE_CHUNK,
        StorageDataChunk::TransactionOutputs(_, _, _, _) => {
            metrics::STORAGE_SYNCHRONIZER_APPLY_CHUNK
        },
        storage_data_chunk => unreachable!(
            "Invalid storage data chunk sent to executor! This shouldn't happen: {:?}",
            storage_data_chunk
        ),
    };

    // 返回计时器，drop 时记录耗时。
    metrics::start_timer(&metrics::STORAGE_SYNCHRONIZER_LATENCIES, label)
}

/// 启动 ledger updater 阶段。
///
/// 该阶段在 chunk 执行/apply 后调用 `update_ledger()`，把执行输出推进到账本更新状态，然后通知
/// committer。同步的重计算和存储 IO 会放到 blocking 任务中执行。
fn spawn_ledger_updater<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
    error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
    mut ledger_updater_listener: mpsc::Receiver<NotificationMetadata>,
    mut committer_notifier: mpsc::Sender<NotificationMetadata>,
    pending_data_chunks: Arc<AtomicU64>,
    runtime: Option<Handle>,
) -> JoinHandle<()> {
    // 创建 ledger updater 阶段 future。
    let ledger_updater = async move {
        while let Some(notification_metadata) = ledger_updater_listener.next().await {
            // 开始 ledger update 阶段计时。
            let _timer = metrics::start_timer(
                &metrics::STORAGE_SYNCHRONIZER_LATENCIES,
                metrics::STORAGE_SYNCHRONIZER_UPDATE_LEDGER,
            );

            // 调用 chunk executor 更新 ledger。
            let result = update_ledger(chunk_executor.clone()).await;

            // 成功后通知 committer；失败则通知 driver。
            match result {
                Ok(()) => {
                    // 记录 ledger update 成功。
                    debug!(
                        LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                            "Updated the ledger for notification ID {:?}!",
                            notification_metadata.notification_id,
                        ))
                    );

                    // 记录从 notification 创建到进入 commit 阶段的延迟。
                    metrics::observe_duration(
                        &metrics::DATA_NOTIFICATION_LATENCIES,
                        metrics::NOTIFICATION_CREATE_TO_COMMIT,
                        notification_metadata.creation_time,
                    );

                    // 通知 committer 提交该 chunk。
                    if let Err(error) = send_and_monitor_backpressure(
                        &mut committer_notifier,
                        metrics::STORAGE_SYNCHRONIZER_COMMITTER,
                        notification_metadata,
                    )
                    .await
                    {
                        // 无法通知 committer，说明 pipeline 已断开，向 driver 上报错误。
                        let error = format!("Failed to notify the committer! Error: {:?}", error);
                        handle_storage_synchronizer_error(
                            notification_metadata,
                            error,
                            &error_notification_sender,
                            &pending_data_chunks,
                        )
                        .await;
                    }
                },
                Err(error) => {
                    // ledger update 失败，向 driver 上报错误。
                    let error = format!("Failed to update the ledger! Error: {:?}", error);
                    handle_storage_synchronizer_error(
                        notification_metadata,
                        error,
                        &error_notification_sender,
                        &pending_data_chunks,
                    )
                    .await;
                },
            };
        }
    };

    // 启动 ledger updater 阶段。
    spawn(runtime, ledger_updater)
}

/// 启动 committer 阶段，提交已经 ledger-updated 但仍 pending 的 chunk。
///
/// commit 成功后会产生 `ChunkCommitNotification`，交给 post-processor 处理 mempool/event/storage
/// service 通知；失败则通知 driver 终止当前 stream。
fn spawn_committer<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
    error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
    mut committer_listener: mpsc::Receiver<NotificationMetadata>,
    mut commit_post_processor_notifier: mpsc::Sender<ChunkCommitNotification>,
    pending_data_chunks: Arc<AtomicU64>,
    runtime: Option<Handle>,
    storage: Arc<dyn DbReader>,
) -> JoinHandle<()> {
    // 创建 committer 阶段 future。
    let committer = async move {
        while let Some(notification_metadata) = committer_listener.next().await {
            // 开始 commit 阶段计时。
            let _timer = metrics::start_timer(
                &metrics::STORAGE_SYNCHRONIZER_LATENCIES,
                metrics::STORAGE_SYNCHRONIZER_COMMIT_CHUNK,
            );

            // 提交已执行或已应用的 chunk。
            let result = commit_chunk(chunk_executor.clone()).await;

            // 成功后通知 post-processor；失败则通知 driver。
            match result {
                Ok(notification) => {
                    // 记录提交成功及本 chunk 交易/事件数量。
                    info!(
                        LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                            "Committed a new transaction chunk! \
                                    Transaction total: {:?}, event total: {:?}",
                            notification.committed_transactions.len(),
                            notification.subscribable_events.len()
                        ))
                    );

                    // 根据提交结果更新 synced version 指标。
                    utils::update_new_synced_metrics(
                        storage.clone(),
                        notification.committed_transactions.len(),
                    );

                    // 根据 reconfiguration 结果更新 epoch 指标。
                    let reconfiguration_occurred = notification.reconfiguration_occurred;
                    utils::update_new_epoch_metrics(storage.clone(), reconfiguration_occurred);

                    // 记录从 notification 创建到进入 post-process 阶段的延迟。
                    metrics::observe_duration(
                        &metrics::DATA_NOTIFICATION_LATENCIES,
                        metrics::NOTIFICATION_CREATE_TO_COMMIT_POST_PROCESS,
                        notification_metadata.creation_time,
                    );

                    // 通知 post-processor 分发提交后通知。
                    if let Err(error) = send_and_monitor_backpressure(
                        &mut commit_post_processor_notifier,
                        metrics::STORAGE_SYNCHRONIZER_COMMIT_POST_PROCESSOR,
                        notification,
                    )
                    .await
                    {
                        // 无法通知 post-processor，说明 pipeline 已断开，向 driver 上报错误。
                        let error = format!(
                            "Failed to notify the commit post-processor! Error: {:?}",
                            error
                        );
                        handle_storage_synchronizer_error(
                            notification_metadata,
                            error,
                            &error_notification_sender,
                            &pending_data_chunks,
                        )
                        .await;
                    }
                },
                Err(error) => {
                    // commit 失败，向 driver 上报错误。
                    let error = format!("Failed to commit executed chunk! Error: {:?}", error);
                    handle_storage_synchronizer_error(
                        notification_metadata,
                        error,
                        &error_notification_sender,
                        &pending_data_chunks,
                    )
                    .await;
                },
            };
        }
    };

    // 启动 committer 阶段。
    spawn(runtime, committer)
}

/// 启动 commit post-processor 阶段，处理提交后的外部通知。
///
/// 该阶段负责通知 mempool、event subscription service 和 storage service。无论通知是否成功，
/// 已提交的存储状态都不会被回滚；处理完成后递减 pending chunk 计数。
fn spawn_commit_post_processor<
    MempoolNotifier: MempoolNotificationSender,
    StorageServiceNotifier: StorageServiceNotificationSender,
>(
    mut commit_post_processor_listener: mpsc::Receiver<ChunkCommitNotification>,
    event_subscription_service: Arc<Mutex<EventSubscriptionService>>,
    mempool_notification_handler: MempoolNotificationHandler<MempoolNotifier>,
    storage_service_notification_handler: StorageServiceNotificationHandler<StorageServiceNotifier>,
    pending_data_chunks: Arc<AtomicU64>,
    runtime: Option<Handle>,
    storage: Arc<dyn DbReader>,
) -> JoinHandle<()> {
    // 创建 post-processor 阶段 future。
    let commit_post_processor = async move {
        while let Some(notification) = commit_post_processor_listener.next().await {
            // 开始 post-process 阶段计时。
            let _timer = metrics::start_timer(
                &metrics::STORAGE_SYNCHRONIZER_LATENCIES,
                metrics::STORAGE_SYNCHRONIZER_COMMIT_POST_PROCESS,
            );

            // 将提交结果转换为通用通知负载，并分发给下游服务。
            let committed_transactions = CommittedTransactions {
                events: notification.subscribable_events,
                transactions: notification.committed_transactions,
            };
            utils::handle_committed_transactions(
                committed_transactions,
                storage.clone(),
                mempool_notification_handler.clone(),
                event_subscription_service.clone(),
                storage_service_notification_handler.clone(),
            )
            .await;
            decrement_pending_data_chunks(pending_data_chunks.clone());
        }
    };

    // 启动 post-processor 阶段。
    spawn(runtime, commit_post_processor)
}

/// 启动 state snapshot receiver，接收并提交 state value chunks。
///
/// receiver 只服务 fast sync snapshot 路径。它按顺序把 state values 写入 `StateSnapshotReceiver`，
/// 在最后一个 chunk 后 finalize snapshot、重置 chunk executor，并向 driver 发送 commit notification。
fn spawn_state_snapshot_receiver<
    ChunkExecutor: ChunkExecutorTrait + 'static,
    MetadataStorage: MetadataStorageInterface + Clone + Send + Sync + 'static,
>(
    chunk_executor: Arc<ChunkExecutor>,
    mut state_snapshot_listener: mpsc::Receiver<StorageDataChunk>,
    mut commit_notification_sender: mpsc::UnboundedSender<CommitNotification>,
    error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
    pending_data_chunks: Arc<AtomicU64>,
    metadata_storage: MetadataStorage,
    storage: DbReaderWriter,
    epoch_change_proofs: Vec<LedgerInfoWithSignatures>,
    target_ledger_info: LedgerInfoWithSignatures,
    target_output_with_proof: TransactionOutputListWithProofV2,
    runtime: Option<Handle>,
) -> JoinHandle<()> {
    // 创建 state snapshot receiver 阶段 future。
    let receiver = async move {
        // 从目标 ledger info 和 output proof 中提取目标版本和期望 state root。
        let version = target_ledger_info.ledger_info().version();
        let expected_root_hash = target_output_with_proof
            .get_output_list_with_proof()
            .proof
            .transaction_infos
            .first()
            .expect("Target transaction info should exist!")
            .ensure_state_checkpoint_hash()
            .expect("Must be at state checkpoint.");

        // 初始化底层 snapshot receiver，后续 state values 会写入该 receiver。
        let mut state_snapshot_receiver = storage
            .writer
            .get_state_snapshot_receiver(version, expected_root_hash)
            .expect("Failed to initialize the state snapshot receiver!");

        // 持续处理 state value chunks，直到最后一个 chunk 完成或 channel 关闭。
        while let Some(storage_data_chunk) = state_snapshot_listener.next().await {
            // 开始 state value chunk 处理计时。
            let _timer = metrics::start_timer(
                &metrics::STORAGE_SYNCHRONIZER_LATENCIES,
                metrics::STORAGE_SYNCHRONIZER_STATE_VALUE_CHUNK,
            );

            // 只接受 `States` chunk，其他类型表示调用方把数据发错 pipeline。
            match storage_data_chunk {
                StorageDataChunk::States(notification_id, states_with_proof) => {
                    // 记录本 chunk 状态并写入 snapshot receiver。
                    let all_states_synced = states_with_proof.is_last_chunk();
                    let last_committed_state_index = states_with_proof.last_index;
                    let num_state_values = states_with_proof.raw_values.len();

                    let result = state_snapshot_receiver.add_chunk(
                        states_with_proof.raw_values,
                        states_with_proof.proof.clone(),
                    );

                    // 根据写入结果更新进度或上报错误。
                    match result {
                        Ok(()) => {
                            // 更新日志和状态值同步指标。
                            info!(
                                LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                                    "Committed a new state value chunk! Chunk size: {:?}, last persisted index: {:?}",
                                    num_state_values,
                                    last_committed_state_index
                                ))
                            );

                            // 记录已同步 state index 和本 chunk 大小。
                            let operation_label =
                                metrics::StorageSynchronizerOperations::SyncedStates.get_label();
                            metrics::set_gauge(
                                &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
                                operation_label,
                                last_committed_state_index,
                            );
                            metrics::observe_value(
                                &metrics::STORAGE_SYNCHRONIZER_CHUNK_SIZES,
                                operation_label,
                                num_state_values as u64,
                            );

                            if !all_states_synced {
                                // 非最后 chunk 时持久化最后提交 index，支持重启后从重叠边界继续。
                                if let Err(error) = metadata_storage
                                    .clone()
                                    .update_last_persisted_state_value_index(
                                        &target_ledger_info,
                                        last_committed_state_index,
                                        all_states_synced,
                                    )
                                {
                                    let error = format!("Failed to update the last persisted state index at version: {:?}! Error: {:?}", version, error);
                                    send_storage_synchronizer_error(
                                        error_notification_sender.clone(),
                                        notification_id,
                                        error,
                                    )
                                    .await;
                                }
                                decrement_pending_data_chunks(pending_data_chunks.clone());
                                continue; // 等待下一个 state value chunk。
                            }

                            // 最后一个 chunk 完成后 finalize snapshot，并向 driver 发送提交通知。
                            if let Err(error) = finalize_storage_and_send_commit(
                                chunk_executor,
                                &mut commit_notification_sender,
                                metadata_storage,
                                state_snapshot_receiver,
                                storage,
                                &epoch_change_proofs,
                                target_output_with_proof,
                                version,
                                &target_ledger_info,
                                last_committed_state_index,
                            )
                            .await
                            {
                                send_storage_synchronizer_error(
                                    error_notification_sender.clone(),
                                    notification_id,
                                    error,
                                )
                                .await;
                            }
                            decrement_pending_data_chunks(pending_data_chunks.clone());
                            return; // snapshot 已完成，receiver 任务可以退出。
                        },
                        Err(error) => {
                            let error =
                                format!("Failed to commit state value chunk! Error: {:?}", error);
                            send_storage_synchronizer_error(
                                error_notification_sender.clone(),
                                notification_id,
                                error,
                            )
                            .await;
                        },
                    }
                },
                storage_data_chunk => {
                    unimplemented!(
                        "Invalid storage data chunk sent to state snapshot receiver! This shouldn't happen: {:?}",
                        storage_data_chunk
                    );
                },
            }
            decrement_pending_data_chunks(pending_data_chunks.clone());
        }
    };

    // 启动 snapshot receiver 阶段。
    spawn(runtime, receiver)
}

/// 在专用 blocking 任务中应用 output chunk。
///
/// `enqueue_chunk_by_transaction_outputs()` 是同步且可能执行较重的存储/验证工作，因此通过
/// `spawn_blocking` 避免阻塞 async runtime worker。
async fn apply_output_chunk<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
    outputs_with_proof: TransactionOutputListWithProofV2,
    target_ledger_info: LedgerInfoWithSignatures,
    end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
) -> anyhow::Result<()> {
    // 在 blocking 任务中应用 output chunk。
    let num_outputs = outputs_with_proof.get_num_outputs();
    let result = tokio::task::spawn_blocking(move || {
        chunk_executor.enqueue_chunk_by_transaction_outputs(
            outputs_with_proof,
            &target_ledger_info,
            end_of_epoch_ledger_info.as_ref(),
        )
    })
    .await
    .expect("Spawn_blocking(apply_output_chunk) failed!");

    // 应用成功后更新日志和 chunk 指标。
    if result.is_ok() {
        // 记录 apply 事件。
        info!(
            LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                "Applied a new transaction output chunk! Transaction total: {:?}.",
                num_outputs
            ))
        );

        // 更新 output chunk 指标。
        let operation_label =
            metrics::StorageSynchronizerOperations::AppliedTransactionOutputs.get_label();
        update_synchronizer_chunk_metrics(num_outputs, operation_label);
    }

    result
}

/// 在专用 blocking 任务中执行 transaction chunk。
///
/// `enqueue_chunk_by_execution()` 会调用 VM/executor 同步执行交易，不能占用 async runtime worker。
async fn execute_transaction_chunk<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
    transactions_with_proof: TransactionListWithProofV2,
    target_ledger_info: LedgerInfoWithSignatures,
    end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
) -> anyhow::Result<()> {
    // 在 blocking 任务中执行 transaction chunk。
    let num_transactions = transactions_with_proof
        .get_transaction_list_with_proof()
        .transactions
        .len();
    let result = tokio::task::spawn_blocking(move || {
        chunk_executor.enqueue_chunk_by_execution(
            transactions_with_proof,
            &target_ledger_info,
            end_of_epoch_ledger_info.as_ref(),
        )
    })
    .await
    .expect("Spawn_blocking(execute_transaction_chunk) failed!");

    // 执行成功后更新日志和 chunk 指标。
    if result.is_ok() {
        // 记录执行事件。
        info!(
            LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                "Executed a new transaction chunk! Transaction total: {:?}.",
                num_transactions
            ))
        );

        // 更新 transaction chunk 指标。
        let operation_label =
            metrics::StorageSynchronizerOperations::ExecutedTransactions.get_label();
        update_synchronizer_chunk_metrics(num_transactions, operation_label);
    }

    result
}

/// 更新 storage synchronizer 的 chunk 数量和大小指标。
fn update_synchronizer_chunk_metrics(num_items: usize, operation_label: &str) {
    metrics::increment_gauge(
        &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
        operation_label,
        num_items as u64,
    );
    metrics::observe_value(
        &metrics::STORAGE_SYNCHRONIZER_CHUNK_SIZES,
        operation_label,
        num_items as u64,
    );
}

/// 在 blocking 任务中执行 ledger update。
///
/// ledger update 会进入 executor/storage 同步路径，可能阻塞较久，因此不在 async worker 上直接运行。
async fn update_ledger<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
) -> anyhow::Result<()> {
    tokio::task::spawn_blocking(move || chunk_executor.update_ledger())
        .await
        .expect("Spawn_blocking(update_ledger) failed!")
}

/// 在 blocking 任务中提交一个 data chunk。
///
/// commit 会推进本地存储可见边界并生成 `ChunkCommitNotification`，因此必须与 async 调度隔离。
async fn commit_chunk<ChunkExecutor: ChunkExecutorTrait + 'static>(
    chunk_executor: Arc<ChunkExecutor>,
) -> anyhow::Result<ChunkCommitNotification> {
    tokio::task::spawn_blocking(move || chunk_executor.commit_chunk())
        .await
        .expect("Spawn_blocking(commit_chunk) failed!")
}

/// 在所有 state values 写入后 finalize snapshot，并向 driver 发送提交通知。
///
/// 该函数完成三个动作：finish snapshot receiver、调用 storage writer finalize state snapshot、
/// 更新 metadata progress，并重置 chunk executor。任何一步失败都会返回字符串错误，由 receiver
/// 上报给 driver。
async fn finalize_storage_and_send_commit<
    'receiver_lifetime, // 受 https://github.com/rust-lang/rust/issues/63033 限制，需要显式生命周期。
    ChunkExecutor: ChunkExecutorTrait + 'static,
    MetadataStorage: MetadataStorageInterface + Clone + Send + Sync + 'static,
>(
    chunk_executor: Arc<ChunkExecutor>,
    commit_notification_sender: &mut mpsc::UnboundedSender<CommitNotification>,
    metadata_storage: MetadataStorage,
    state_snapshot_receiver: Box<
        dyn StateSnapshotReceiver<StateKey, StateValue> + 'receiver_lifetime,
    >,
    storage: DbReaderWriter,
    epoch_change_proofs: &[LedgerInfoWithSignatures],
    target_output_with_proof: TransactionOutputListWithProofV2,
    version: Version,
    target_ledger_info: &LedgerInfoWithSignatures,
    last_committed_state_index: u64,
) -> Result<(), String> {
    // 先完成 snapshot receiver，再让 storage writer finalize snapshot。
    state_snapshot_receiver.finish_box().map_err(|error| {
        format!(
            "Failed to finish the state value synchronization! Error: {:?}",
            error
        )
    })?;
    storage
        .writer
        .finalize_state_snapshot(
            version,
            target_output_with_proof.clone(),
            epoch_change_proofs,
        )
        .map_err(|error| format!("Failed to finalize the state snapshot! Error: {:?}", error))?;

    info!("All states have synced, version: {}", version);

    // 持久化最后一个 state value index，并标记 snapshot 已完成。
    metadata_storage.update_last_persisted_state_value_index(
            target_ledger_info,
            last_committed_state_index,
            true,
        ).map_err(|error| {
        format!("All states have synced, but failed to update the metadata storage at version {:?}! Error: {:?}", version, error)
    })?;

    // snapshot 完成后重置 chunk executor，清除 fast sync 阶段的内存状态。
    chunk_executor.reset().map_err(|error| {
        format!(
            "Failed to reset the chunk executor after state snapshot synchronization! Error: {:?}",
            error
        )
    })?;

    // 构造并发送 commit notification，让 driver 分发后续通知。
    let commit_notification = create_commit_notification(
        target_output_with_proof,
        last_committed_state_index,
        version,
    );
    commit_notification_sender
        .send(commit_notification)
        .await
        .map_err(|error| {
            format!(
                "Failed to send the final state commit notification! Error: {:?}",
                error
            )
        })?;

    // 重新初始化同步版本 gauge，让指标反映 finalize 后的本地存储状态。
    utils::initialize_sync_gauges(storage.reader).map_err(|error| {
        format!(
            "Failed to initialize the state sync version gauges! Error: {:?}",
            error
        )
    })?;

    Ok(())
}

/// 为新提交的 state snapshot 构造 driver commit notification。
///
/// 目标 output proof 中包含对应交易和输出；这里提取交易及事件，供 driver 通知 mempool 和事件订阅。
fn create_commit_notification(
    target_output_with_proof: TransactionOutputListWithProofV2,
    last_committed_state_index: u64,
    version: u64,
) -> CommitNotification {
    let (transactions, outputs): (Vec<Transaction>, Vec<TransactionOutput>) =
        target_output_with_proof
            .consume_output_list_with_proof()
            .transactions_and_outputs
            .into_iter()
            .unzip();
    let events = outputs
        .into_iter()
        .flat_map(|output| output.events().to_vec())
        .collect::<Vec<_>>();
    CommitNotification::new_committed_state_snapshot(
        events,
        transactions,
        last_committed_state_index,
        version,
    )
}

/// 在指定 runtime 上 spawn future；没有显式 runtime 时使用当前 runtime。
fn spawn(
    runtime: Option<Handle>,
    future: impl Future<Output = ()> + Send + 'static,
) -> JoinHandle<()> {
    if let Some(runtime) = runtime {
        runtime.spawn(future)
    } else {
        tokio::spawn(future)
    }
}

/// 读取当前 pending chunk 计数。
///
/// 使用 `Relaxed`，因为该计数只用于 drain 轮询和指标，不用来发布 chunk 数据或同步存储写入。
fn load_pending_data_chunks(pending_data_chunks: Arc<AtomicU64>) -> u64 {
    pending_data_chunks.load(Ordering::Relaxed)
}

/// 增加 pending chunk 计数并同步更新指标。
///
/// `Relaxed` 足够，因为正确性由 channel 和各阶段处理结果保证；计数只表示近似 pipeline backlog。
fn increment_pending_data_chunks(pending_data_chunks: Arc<AtomicU64>) {
    let delta = 1;
    pending_data_chunks.fetch_add(delta, Ordering::Relaxed);
    metrics::increment_gauge(
        &metrics::STORAGE_SYNCHRONIZER_GAUGES,
        metrics::STORAGE_SYNCHRONIZER_PENDING_DATA,
        delta,
    );
}

/// 减少 pending chunk 计数并同步更新指标。
///
/// `Relaxed` 足够，因为该操作不与数据可见性建立 happens-before，只供 driver 观察 pipeline 是否
/// 大致清空。
fn decrement_pending_data_chunks(atomic_u64: Arc<AtomicU64>) {
    let delta = 1;
    atomic_u64.fetch_sub(delta, Ordering::Relaxed);
    metrics::decrement_gauge(
        &metrics::STORAGE_SYNCHRONIZER_GAUGES,
        metrics::STORAGE_SYNCHRONIZER_PENDING_DATA,
        delta,
    );
}

/// 处理 storage synchronizer 阶段错误。
///
/// 错误会被发送给 driver，用于终止当前 data stream；随后递减 pending chunk 计数，避免 driver
/// 永远等待已失败 chunk drain。
async fn handle_storage_synchronizer_error(
    notification_metadata: NotificationMetadata,
    error: String,
    error_notification_sender: &mpsc::UnboundedSender<ErrorNotification>,
    pending_data_chunks: &Arc<AtomicU64>,
) {
    // 先把错误通知 driver。
    send_storage_synchronizer_error(
        error_notification_sender.clone(),
        notification_metadata.notification_id,
        error,
    )
    .await;

    // 再递减 pending chunk 计数。
    decrement_pending_data_chunks(pending_data_chunks.clone());
}

/// 沿指定 channel 发送消息，并监控 channel 背压。
///
/// 先尝试 `try_send`，如果 channel 已满则置位背压指标并 await 正常 `send`。如果 channel 已关闭，
/// 返回错误，调用方应终止当前 stream 或上报 driver。
async fn send_and_monitor_backpressure<T: Clone>(
    channel: &mut mpsc::Sender<T>,
    channel_label: &str,
    message: T,
) -> Result<(), Error> {
    // `try_send` 会消费消息；这里要求 `T: Clone`，使满队列时仍能用原消息进入 await send。
    // 这样背压只延迟 pipeline，不会丢弃必须提交的 storage chunk。
    match channel.try_send(message.clone()) {
        Ok(_) => Ok(()), // 消息已立即发送成功。
        Err(error) => {
            // `try_send` 失败，区分背压和 channel 关闭。
            if error.is_full() {
                // channel 已满，记录背压并设置指标。
                info!(
                    LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                        "The {:?} channel is full! Backpressure will kick in!",
                        channel_label
                    ))
                );
                metrics::set_gauge(
                    &metrics::STORAGE_SYNCHRONIZER_PIPELINE_CHANNEL_BACKPRESSURE,
                    channel_label,
                    1, // 背压开始。
                );

                // 背压时仍必须发送该 chunk，因此 await 有界 channel 的正常 `send`。
                let result = channel.send(message).await.map_err(|error| {
                    Error::UnexpectedError(format!(
                        "Failed to send storage data chunk to: {:?}. Error: {:?}",
                        channel_label, error
                    ))
                });

                // 发送完成后清除背压指标。
                metrics::set_gauge(
                    &metrics::STORAGE_SYNCHRONIZER_PIPELINE_CHANNEL_BACKPRESSURE,
                    channel_label,
                    0, // 背压结束。
                );

                result
            } else {
                // 非满错误通常表示 channel 已关闭，返回给调用方处理。
                Err(Error::UnexpectedError(format!(
                    "Failed to try_send storage data chunk to {:?}. Error: {:?}",
                    channel_label, error
                )))
            }
        },
    }
}

/// 向 driver 发送 storage synchronizer 错误通知。
///
/// 如果错误通知 channel 已关闭，只能记录日志；原始 chunk 已经失败，无法在此处恢复。
async fn send_storage_synchronizer_error(
    mut error_notification_sender: mpsc::UnboundedSender<ErrorNotification>,
    notification_id: NotificationId,
    error_message: String,
) {
    // 记录 storage synchronizer 错误。
    let error_message = format!("Storage synchronizer error: {:?}", error_message);
    error!(LogSchema::new(LogEntry::StorageSynchronizer).message(&error_message));

    // 更新错误指标。
    let error = Error::UnexpectedError(error_message);
    metrics::increment_counter(&metrics::STORAGE_SYNCHRONIZER_ERRORS, error.get_label());

    // 发送错误通知给 driver，由 driver 终止对应 data stream。
    let error_notification = ErrorNotification {
        error: error.clone(),
        notification_id,
    };
    if let Err(error) = error_notification_sender.send(error_notification).await {
        error!(
            LogSchema::new(LogEntry::StorageSynchronizer).message(&format!(
                "Failed to send error notification! Error: {:?}",
                error
            ))
        );
    }
}
