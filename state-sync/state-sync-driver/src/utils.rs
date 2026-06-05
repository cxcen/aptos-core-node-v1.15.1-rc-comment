// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    driver::DriverConfiguration,
    error::Error,
    logging::{LogEntry, LogSchema},
    metrics,
    notification_handlers::{
        CommitNotification, CommittedTransactions, MempoolNotificationHandler,
        StorageServiceNotificationHandler,
    },
    storage_synchronizer::{NotificationMetadata, StorageSynchronizerInterface},
};
use aptos_data_streaming_service::{
    data_notification::DataNotification,
    data_stream::{DataStreamId, DataStreamListener},
    streaming_client::{DataStreamingClient, NotificationAndFeedback},
};
use aptos_event_notifications::EventSubscriptionService;
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_mempool_notifications::MempoolNotificationSender;
use aptos_storage_interface::DbReader;
use aptos_storage_service_notifications::StorageServiceNotificationSender;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{
    epoch_change::Verifier,
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    transaction::{TransactionListWithProofV2, TransactionOutputListWithProofV2, Version},
};
use futures::StreamExt;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::timeout;

pub const PENDING_DATA_LOG_FREQ_SECS: u64 = 3;

// TODO(joshlind): 为 speculative stream state 补充单元测试。

/// 跟踪 transaction/output 数据流的推测状态。
///
/// 该结构假设流上数据最终会通过验证，用于在不阻塞 executor 或 storage 的情况下提前校验
/// payload 连续性、proof ledger info 和 epoch state。真正的执行和提交仍由
/// `StorageSynchronizerInterface` 完成。
pub struct SpeculativeStreamState {
    epoch_state: EpochState,
    proof_ledger_info: Option<LedgerInfoWithSignatures>,
    synced_version: Version,
}

impl SpeculativeStreamState {
    pub fn new(
        epoch_state: EpochState,
        proof_ledger_info: Option<LedgerInfoWithSignatures>,
        synced_version: Version,
    ) -> Self {
        Self {
            epoch_state,
            proof_ledger_info,
            synced_version,
        }
    }

    /// 返回数据流下一条期望版本。
    pub fn expected_next_version(&self) -> Result<Version, Error> {
        self.synced_version.checked_add(1).ok_or_else(|| {
            Error::IntegerOverflow("The expected next version has overflown!".into())
        })
    }

    /// 返回当前数据流 proof 应该锚定的 ledger info。
    pub fn get_proof_ledger_info(&self) -> Result<LedgerInfoWithSignatures, Error> {
        self.proof_ledger_info
            .clone()
            .ok_or_else(|| Error::UnexpectedError("The proof ledger info is missing!".into()))
    }

    /// 更新数据流当前已同步版本。
    pub fn update_synced_version(&mut self, synced_version: Version) {
        self.synced_version = synced_version;
    }

    /// 如果数据流到达携带新 epoch state 的 ledger info 版本，则更新本地 epoch state。
    pub fn maybe_update_epoch_state(
        &mut self,
        ledger_info_with_signatures: LedgerInfoWithSignatures,
    ) {
        if let Some(epoch_state) = ledger_info_with_signatures.ledger_info().next_epoch_state() {
            if ledger_info_with_signatures.ledger_info().version() == self.synced_version {
                self.epoch_state = epoch_state.clone();
            }
        }
    }

    /// 使用当前 epoch state 校验 ledger info 签名。
    pub fn verify_ledger_info_with_signatures(
        &mut self,
        ledger_info_with_signatures: &LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        self.epoch_state
            .verify(ledger_info_with_signatures)
            .map_err(|error| {
                Error::VerificationError(format!("Ledger info failed verification: {:?}", error))
            })
    }
}

/// 管理切换到 output syncing 的 fallback 状态。
#[derive(Clone)]
pub struct OutputFallbackHandler {
    // state sync driver 配置。
    driver_configuration: DriverConfiguration,

    // 最近一次进入 output fallback 的时间。
    fallback_start_time: Arc<Mutex<Option<Instant>>>,

    // 时间服务，便于测试和生产路径共享时间来源。
    time_service: TimeService,
}

impl OutputFallbackHandler {
    pub fn new(driver_configuration: DriverConfiguration, time_service: TimeService) -> Self {
        let fallback_start_time = Arc::new(Mutex::new(None));
        Self {
            driver_configuration,
            fallback_start_time,
            time_service,
        }
    }

    /// 进入 output syncing fallback；已处于 fallback 时不重置开始时间。
    pub fn fallback_to_outputs(&mut self) {
        let missing_fallback_start_time = self.fallback_start_time.lock().is_none();
        if missing_fallback_start_time {
            self.set_fallback_start_time(self.time_service.now());
            info!(LogSchema::new(LogEntry::Driver).message(&format!(
                "Falling back to output syncing for at least {:?} seconds!",
                self.get_fallback_duration().as_secs()
            )));
        }
    }

    /// 返回当前是否仍在 output fallback 窗口内。
    pub fn in_fallback_mode(&mut self) -> bool {
        let fallback_start_time = self.fallback_start_time.lock().take();
        if let Some(fallback_start_time) = fallback_start_time {
            if let Some(fallback_deadline) =
                fallback_start_time.checked_add(self.get_fallback_duration())
            {
                // 超过配置窗口后退出 fallback。
                if self.time_service.now() >= fallback_deadline {
                    info!(LogSchema::new(LogEntry::AutoBootstrapping)
                        .message("Passed the output fallback deadline! Disabling fallback mode!"));
                    false
                } else {
                    // fallback 窗口尚未结束，把开始时间放回状态中。
                    self.set_fallback_start_time(fallback_start_time);
                    true
                }
            } else {
                warn!(LogSchema::new(LogEntry::Driver)
                    .message("The fallback deadline overflowed! Disabling fallback mode!"));
                false
            }
        } else {
            false
        }
    }

    /// 返回配置定义的 fallback 持续时间。
    fn get_fallback_duration(&self) -> Duration {
        Duration::from_secs(
            self.driver_configuration
                .config
                .fallback_to_output_syncing_secs,
        )
    }

    /// 设置 fallback 开始时间。
    fn set_fallback_start_time(&mut self, fallback_start_time: Instant) {
        if let Some(old_start_time) = self.fallback_start_time.lock().replace(fallback_start_time) {
            warn!(LogSchema::new(LogEntry::Driver).message(&format!(
                "Overwrote the old fallback start time ({:?}) with the new one ({:?})!",
                old_start_time, fallback_start_time
            )));
        }
    }
}

/// 从数据流 listener 拉取下一条 data notification。
///
/// 如果等待超过 `max_stream_wait_time_ms`，函数会记录连续超时次数；连续超时达到上限时返回
/// critical timeout，让 driver 触发更强的恢复路径。
pub async fn get_data_notification(
    max_stream_wait_time_ms: u64,
    max_num_stream_timeouts: u64,
    active_data_stream: Option<&mut DataStreamListener>,
) -> Result<DataNotification, Error> {
    let active_data_stream = active_data_stream
        .ok_or_else(|| Error::UnexpectedError("The active data stream does not exist!".into()))?;

    let timeout_ms = Duration::from_millis(max_stream_wait_time_ms);
    if let Ok(data_notification) = timeout(timeout_ms, active_data_stream.select_next_some()).await
    {
        // 记录 notification 从创建到被 driver 接收的延迟。
        metrics::observe_duration(
            &metrics::DATA_NOTIFICATION_LATENCIES,
            metrics::NOTIFICATION_CREATE_TO_RECEIVE,
            data_notification.creation_time,
        );

        // 成功收到数据后清零连续超时计数。
        active_data_stream.num_consecutive_timeouts = 0;
        Ok(data_notification)
    } else {
        // 超时会累计到当前 stream listener。
        active_data_stream.num_consecutive_timeouts += 1;

        // 连续超时过多时升级为 critical 错误。
        if active_data_stream.num_consecutive_timeouts >= max_num_stream_timeouts {
            Err(Error::CriticalDataStreamTimeout(format!(
                "{:?}",
                max_num_stream_timeouts
            )))
        } else {
            Err(Error::DataStreamNotificationTimeout(format!(
                "{:?}",
                timeout_ms
            )))
        }
    }
}

/// 使用可选 feedback 终止指定数据流。
pub async fn terminate_stream_with_feedback<StreamingClient: DataStreamingClient + Clone>(
    streaming_client: &mut StreamingClient,
    data_stream_id: DataStreamId,
    notification_and_feedback: Option<NotificationAndFeedback>,
) -> Result<(), Error> {
    info!(LogSchema::new(LogEntry::Driver).message(&format!(
        "Terminating the data stream with ID: {:?}, notification and feedback: {:?}",
        data_stream_id, notification_and_feedback
    )));

    streaming_client
        .terminate_stream_with_feedback(data_stream_id, notification_and_feedback)
        .await
        .map_err(|error| error.into())
}

/// 从 storage 读取最新 epoch state。
pub fn fetch_latest_epoch_state(storage: Arc<dyn DbReader>) -> Result<EpochState, Error> {
    storage.get_latest_epoch_state().map_err(|error| {
        Error::StorageError(format!(
            "Failed to get the latest epoch state from storage: {:?}",
            error
        ))
    })
}

/// 从 storage 读取最新已同步 ledger info。
pub fn fetch_latest_synced_ledger_info(
    storage: Arc<dyn DbReader>,
) -> Result<LedgerInfoWithSignatures, Error> {
    storage.get_latest_ledger_info().map_err(|error| {
        Error::StorageError(format!(
            "Failed to get the latest ledger info from storage: {:?}",
            error
        ))
    })
}

/// 从 storage 读取最新 pre-committed 版本。
pub fn fetch_pre_committed_version(storage: Arc<dyn DbReader>) -> Result<Version, Error> {
    storage.ensure_pre_committed_version().map_err(|e| {
        Error::StorageError(format!("Failed to get latest version from storage: {e:?}"))
    })
}

/// 初始化所有与同步进度相关的 gauge。
///
/// 重启或 state snapshot restore 后，内存中的指标需要从 storage 重新构建。
pub fn initialize_sync_gauges(storage: Arc<dyn DbReader>) -> Result<(), Error> {
    // 从 storage 重建版本类指标。
    let highest_synced_version = fetch_pre_committed_version(storage.clone())?;
    let metrics = [
        metrics::StorageSynchronizerOperations::AppliedTransactionOutputs,
        metrics::StorageSynchronizerOperations::ExecutedTransactions,
        metrics::StorageSynchronizerOperations::Synced,
        metrics::StorageSynchronizerOperations::SyncedIncremental,
    ];
    for metric in metrics {
        metrics::set_gauge(
            &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
            metric.get_label(),
            highest_synced_version,
        );
    }

    // 从 storage 重建 epoch 类指标。
    let highest_synced_epoch = fetch_latest_epoch_state(storage)?.epoch;
    let metrics = [
        metrics::StorageSynchronizerOperations::SyncedEpoch,
        metrics::StorageSynchronizerOperations::SyncedEpochIncremental,
    ];
    for metric in metrics {
        metrics::set_gauge(
            &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
            metric.get_label(),
            highest_synced_epoch,
        );
    }

    Ok(())
}

/// 处理已提交交易通知的后置动作。
///
/// storage 已推进后，该函数读取最新版本和 ledger info，并把 commit 边界通知给 mempool、
/// event subscription service 和 storage service。通知失败会记录错误，但不会回滚已经提交的
/// storage 状态。
pub async fn handle_committed_transactions<
    M: MempoolNotificationSender,
    S: StorageServiceNotificationSender,
>(
    committed_transactions: CommittedTransactions,
    storage: Arc<dyn DbReader>,
    mempool_notification_handler: MempoolNotificationHandler<M>,
    event_subscription_service: Arc<Mutex<EventSubscriptionService>>,
    storage_service_notification_handler: StorageServiceNotificationHandler<S>,
) {
    // 从 storage 读取最新同步边界，作为下游通知的版本依据。
    let (latest_synced_version, latest_synced_ledger_info) =
        match fetch_pre_committed_version(storage.clone()) {
            Ok(latest_synced_version) => match fetch_latest_synced_ledger_info(storage.clone()) {
                Ok(latest_synced_ledger_info) => (latest_synced_version, latest_synced_ledger_info),
                Err(error) => {
                    error!(LogSchema::new(LogEntry::SynchronizerNotification)
                        .error(&error)
                        .message("Failed to fetch latest synced ledger info!"));
                    return;
                },
            },
            Err(error) => {
                error!(LogSchema::new(LogEntry::SynchronizerNotification)
                    .error(&error)
                    .message("Failed to fetch latest synced version!"));
                return;
            },
        };

    // 分发 commit notification 到 mempool、event subscription 和 storage service。
    if let Err(error) = CommitNotification::handle_transaction_notification(
        committed_transactions.events,
        committed_transactions.transactions,
        latest_synced_version,
        latest_synced_ledger_info,
        mempool_notification_handler,
        event_subscription_service,
        storage_service_notification_handler,
    )
    .await
    {
        error!(LogSchema::new(LogEntry::SynchronizerNotification)
            .error(&error)
            .message("Failed to handle a transaction commit notification!"));
    }
}

/// 根据是否发生 epoch change 更新 epoch 相关指标。
pub fn update_new_epoch_metrics(storage: Arc<dyn DbReader>, reconfiguration_occurred: bool) {
    // 直接从 storage 读取真实最新 epoch。
    let highest_synced_epoch = match fetch_latest_epoch_state(storage.clone()) {
        Ok(epoch_state) => epoch_state.epoch,
        Err(error) => {
            error!(LogSchema::new(LogEntry::Driver).message(&format!(
                "Failed to fetch the latest epoch state from storage! Error: {:?}",
                error
            )));
            return;
        },
    };
    metrics::set_gauge(
        &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
        metrics::StorageSynchronizerOperations::SyncedEpoch.get_label(),
        highest_synced_epoch,
    );

    // 增量指标只在本批确实发生 reconfiguration 时推进。
    if reconfiguration_occurred {
        metrics::increment_gauge(
            &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
            metrics::StorageSynchronizerOperations::SyncedEpochIncremental.get_label(),
            1,
        );
    }
}

/// 根据本批新同步交易数更新版本相关指标。
pub fn update_new_synced_metrics(storage: Arc<dyn DbReader>, num_synced_transactions: usize) {
    // 真实同步版本从 storage 读取。
    let highest_synced_version = match fetch_pre_committed_version(storage.clone()) {
        Ok(highest_synced_version) => highest_synced_version,
        Err(error) => {
            error!(LogSchema::new(LogEntry::Driver).message(&format!(
                "Failed to fetch the pre committed version from storage! Error: {:?}",
                error
            )));
            return;
        },
    };
    metrics::set_gauge(
        &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
        metrics::StorageSynchronizerOperations::Synced.get_label(),
        highest_synced_version,
    );

    // 增量版本指标按本批交易数量累加。
    metrics::increment_gauge(
        &metrics::STORAGE_SYNCHRONIZER_OPERATIONS,
        metrics::StorageSynchronizerOperations::SyncedIncremental.get_label(),
        num_synced_transactions as u64,
    );
}

/// 执行给定 transaction 列表，并返回列表中的交易数量。
pub async fn execute_transactions<StorageSyncer: StorageSynchronizerInterface>(
    storage_synchronizer: &mut StorageSyncer,
    notification_metadata: NotificationMetadata,
    proof_ledger_info: LedgerInfoWithSignatures,
    end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    transaction_list_with_proof: TransactionListWithProofV2,
) -> Result<usize, Error> {
    let num_transactions = transaction_list_with_proof.get_num_transactions();
    storage_synchronizer
        .execute_transactions(
            notification_metadata,
            transaction_list_with_proof,
            proof_ledger_info,
            end_of_epoch_ledger_info,
        )
        .await?;
    Ok(num_transactions)
}

/// 应用给定 transaction output 列表，并返回 output 数量。
pub async fn apply_transaction_outputs<StorageSyncer: StorageSynchronizerInterface>(
    storage_synchronizer: &mut StorageSyncer,
    notification_metadata: NotificationMetadata,
    proof_ledger_info: LedgerInfoWithSignatures,
    end_of_epoch_ledger_info: Option<LedgerInfoWithSignatures>,
    transaction_outputs_with_proof: TransactionOutputListWithProofV2,
) -> Result<usize, Error> {
    let num_transaction_outputs = transaction_outputs_with_proof.get_num_outputs();
    storage_synchronizer
        .apply_transaction_outputs(
            notification_metadata,
            transaction_outputs_with_proof,
            proof_ledger_info,
            end_of_epoch_ledger_info,
        )
        .await?;
    Ok(num_transaction_outputs)
}
