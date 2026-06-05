// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    error::Error,
    logging::{LogEntry, LogSchema},
};
use aptos_consensus_notifications::{
    ConsensusCommitNotification, ConsensusNotification, ConsensusNotificationListener,
    ConsensusSyncDurationNotification, ConsensusSyncTargetNotification,
};
use aptos_data_streaming_service::data_notification::NotificationId;
use aptos_event_notifications::{EventNotificationSender, EventSubscriptionService};
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_mempool_notifications::MempoolNotificationSender;
use aptos_storage_service_notifications::StorageServiceNotificationSender;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{
    contract_event::ContractEvent,
    ledger_info::LedgerInfoWithSignatures,
    transaction::{Transaction, Version},
};
use futures::{channel::mpsc, stream::FusedStream, Stream};
use serde::Serialize;
use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Instant,
};

/// storage 已经提交新数据后的 driver 内部通知。
#[derive(Clone, Debug)]
pub enum CommitNotification {
    CommittedStateSnapshot(CommittedStateSnapshot),
}

/// state snapshot 完成提交后的通知内容。
///
/// 该结构只用于 state value bootstrap 路径：状态值已写入并 finalize，随后需要把对应交易、事件和
/// 最后提交的 state index 通知给 driver。
#[derive(Clone, Debug)]
pub struct CommittedStateSnapshot {
    pub committed_transaction: CommittedTransactions,
    pub last_committed_state_index: u64,
    pub version: Version,
}

/// 新提交交易和可订阅事件的通知负载。
///
/// 该负载会被发送给 mempool、event subscription service 和 storage service。通知失败不会改变
/// 已经提交的存储状态，但会向 driver 返回错误用于日志和指标。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CommittedTransactions {
    pub events: Vec<ContractEvent>,
    pub transactions: Vec<Transaction>,
}

impl CommitNotification {
    pub fn new_committed_state_snapshot(
        events: Vec<ContractEvent>,
        transactions: Vec<Transaction>,
        last_committed_state_index: u64,
        version: Version,
    ) -> Self {
        let committed_transaction = CommittedTransactions {
            events,
            transactions,
        };
        let committed_states = CommittedStateSnapshot {
            committed_transaction,
            last_committed_state_index,
            version,
        };
        CommitNotification::CommittedStateSnapshot(committed_states)
    }

    /// 处理提交后通知，依次通知 storage service、mempool 和事件订阅服务。
    ///
    /// storage service 先获知最新版本，以便唤醒 optimistic fetch；mempool 随后删除已提交交易；
    /// event subscription 最后分发事件。这里不回滚 commit，任何通知错误只返回给调用方处理。
    pub async fn handle_transaction_notification<
        M: MempoolNotificationSender,
        S: StorageServiceNotificationSender,
    >(
        events: Vec<ContractEvent>,
        transactions: Vec<Transaction>,
        latest_synced_version: Version,
        latest_synced_ledger_info: LedgerInfoWithSignatures,
        mut mempool_notification_handler: MempoolNotificationHandler<M>,
        event_subscription_service: Arc<Mutex<EventSubscriptionService>>,
        mut storage_service_notification_handler: StorageServiceNotificationHandler<S>,
    ) -> Result<(), Error> {
        // 记录本次通知对应的最高同步版本和链上时间戳。
        let blockchain_timestamp_usecs = latest_synced_ledger_info.ledger_info().timestamp_usecs();
        debug!(
            LogSchema::new(LogEntry::NotificationHandler).message(&format!(
                "Notifying the storage service, mempool and the event subscription service of version: {:?} and timestamp: {:?}.",
                latest_synced_version, blockchain_timestamp_usecs
            ))
        );

        // 通知 storage service 新版本可读，供服务端唤醒等待中的 optimistic fetch。
        storage_service_notification_handler
            .notify_storage_service_of_committed_transactions(latest_synced_version)
            .await?;

        // 通知 mempool 删除已提交交易并更新账户序列号相关状态。
        mempool_notification_handler
            .notify_mempool_of_committed_transactions(transactions, blockchain_timestamp_usecs)
            .await?;

        // 通知事件订阅服务分发本版本事件。
        event_subscription_service
            .lock()
            .notify_events(latest_synced_version, events)?;

        Ok(())
    }
}

/// commit notification listener 的薄封装。
///
/// 实现 `Stream` 后，driver 主循环可以直接在 `select!` 中等待 storage synchronizer 发来的提交通知。
pub struct CommitNotificationListener {
    // commit notification 的接收端；sender 由 storage synchronizer pipeline 持有。
    commit_notification_listener: mpsc::UnboundedReceiver<CommitNotification>,
}

impl CommitNotificationListener {
    pub fn new() -> (mpsc::UnboundedSender<CommitNotification>, Self) {
        // 创建无界 channel；提交通知不能因为 driver 短暂繁忙而阻塞同步器的 post-process 任务。
        let (commit_notification_sender, commit_notification_listener) = mpsc::unbounded();

        // 返回 sender 给 storage synchronizer，listener 由 driver 持有。
        let commit_notification_listener = Self {
            commit_notification_listener,
        };
        (commit_notification_sender, commit_notification_listener)
    }
}

impl Stream for CommitNotificationListener {
    type Item = CommitNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().commit_notification_listener).poll_next(cx)
    }
}

impl FusedStream for CommitNotificationListener {
    fn is_terminated(&self) -> bool {
        self.commit_notification_listener.is_terminated()
    }
}

/// consensus 要求 state sync 完成的同步请求。
///
/// `SyncDuration` 保存请求开始时间和持续时间；`SyncTarget` 保存必须同步到的目标 ledger info。
/// 该 enum 被放在 `Arc<Mutex<_>>` 中共享给 continuous syncer，用于限制 stream target。
pub enum ConsensusSyncRequest {
    SyncDuration(Instant, ConsensusSyncDurationNotification), // 同步持续时间请求及其开始时间。
    SyncTarget(ConsensusSyncTargetNotification),              // 同步到目标 ledger info 的请求。
}

impl ConsensusSyncRequest {
    /// 创建新的 target 同步请求。
    pub fn new_with_target(sync_target_notification: ConsensusSyncTargetNotification) -> Self {
        ConsensusSyncRequest::SyncTarget(sync_target_notification)
    }

    /// 创建新的 duration 同步请求，并记录开始时间。
    pub fn new_with_duration(
        start_time: Instant,
        sync_duration_notification: ConsensusSyncDurationNotification,
    ) -> Self {
        ConsensusSyncRequest::SyncDuration(start_time, sync_duration_notification)
    }

    /// 如果请求包含固定 target ledger info，则返回该 target。
    pub fn get_sync_target(&self) -> Option<LedgerInfoWithSignatures> {
        match self {
            ConsensusSyncRequest::SyncTarget(sync_target_notification) => {
                Some(sync_target_notification.get_target().clone())
            },
            _ => None,
        }
    }

    /// 如果该请求是 duration request，返回 true。
    pub fn is_sync_duration_request(&self) -> bool {
        matches!(self, ConsensusSyncRequest::SyncDuration(_, _))
    }

    /// 判断请求是否已经满足。
    ///
    /// duration request 只看本地时间是否达到持续时间；target request 比较最新 synced ledger info
    /// 版本是否达到目标版本。调用方还必须额外等待 storage synchronizer drain。
    pub fn sync_request_satisfied(
        &self,
        latest_synced_ledger_info: &LedgerInfoWithSignatures,
        time_service: TimeService,
    ) -> bool {
        match self {
            ConsensusSyncRequest::SyncDuration(start_time, sync_duration_notification) => {
                // 读取请求持续时间和当前时间。
                let sync_duration = sync_duration_notification.get_duration();
                let current_time = time_service.now();

                // 判断持续时间是否已经达到。
                current_time.duration_since(*start_time) >= sync_duration
            },
            ConsensusSyncRequest::SyncTarget(sync_target_notification) => {
                // 比较目标版本和当前最新 synced ledger info 版本。
                let sync_target = sync_target_notification.get_target();
                let sync_target_version = sync_target.ledger_info().version();
                let latest_synced_version = latest_synced_ledger_info.ledger_info().version();

                // 达到或超过目标即认为请求满足；超过目标会在响应阶段转成错误。
                latest_synced_version >= sync_target_version
            },
        }
    }
}

/// consensus 或 consensus observer 通知处理器。
///
/// 该 handler 保存 active sync request 和原始 consensus listener。任何来自 consensus 的请求都带有
/// 响应通道；driver 必须在成功、失败或拒绝时调用对应 `respond_*`，否则上游会一直等待。
pub struct ConsensusNotificationHandler {
    // consensus/observer 通知接收端。
    consensus_listener: ConsensusNotificationListener,

    // 当前阻塞 consensus 的同步请求；`None` 表示 consensus/observer 已经可以接管执行。
    consensus_sync_request: Arc<Mutex<Option<ConsensusSyncRequest>>>,

    // 时间服务，用于 duration request 起点和满足判断。
    time_service: TimeService,
}

impl ConsensusNotificationHandler {
    pub fn new(
        consensus_listener: ConsensusNotificationListener,
        time_service: TimeService,
    ) -> Self {
        Self {
            consensus_listener,
            consensus_sync_request: Arc::new(Mutex::new(None)),
            time_service,
        }
    }

    /// 如果存在正在阻塞 consensus 的 active sync request，返回 true。
    pub fn active_sync_request(&self) -> bool {
        self.consensus_sync_request.lock().is_some()
    }

    /// 返回 active sync request 的共享句柄。
    ///
    /// continuous syncer 读取该句柄来限制 stream target；写入和清除只由 driver 主循环执行。
    pub fn get_sync_request(&self) -> Arc<Mutex<Option<ConsensusSyncRequest>>> {
        self.consensus_sync_request.clone()
    }

    /// 初始化来自 consensus 的 duration 同步请求。
    ///
    /// 只保存请求和开始时间，不立即回复 consensus；driver 会在持续时间满足且存储 pipeline drain 后
    /// 再调用响应函数。
    pub async fn initialize_sync_duration_request(
        &mut self,
        sync_duration_notification: ConsensusSyncDurationNotification,
    ) -> Result<(), Error> {
        // 使用 time service 记录请求开始时间，测试可控。
        let start_time = self.time_service.now();

        // 保存请求，后续由 driver progress loop 检查满足条件并响应。
        let consensus_sync_request =
            ConsensusSyncRequest::new_with_duration(start_time, sync_duration_notification);
        self.consensus_sync_request = Arc::new(Mutex::new(Some(consensus_sync_request)));

        Ok(())
    }

    /// 初始化来自 consensus 的 target 同步请求。
    ///
    /// 目标必须不小于本地 committed 和 pre-committed 边界；否则说明请求落后或执行交接异常，需要
    /// 立即响应错误。目标已经 committed 时立即成功响应。
    pub async fn initialize_sync_target_request(
        &mut self,
        sync_target_notification: ConsensusSyncTargetNotification,
        latest_pre_committed_version: Version,
        latest_synced_ledger_info: LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        // 读取目标版本和当前 committed 版本。
        let sync_target_version = sync_target_notification
            .get_target()
            .ledger_info()
            .version();
        let latest_committed_version = latest_synced_ledger_info.ledger_info().version();

        // 目标早于 committed 或 pre-committed 边界，说明 consensus 请求已经过期或交接状态异常。
        if sync_target_version < latest_committed_version
            || sync_target_version < latest_pre_committed_version
        {
            let error = Err(Error::OldSyncRequest(
                sync_target_version,
                latest_pre_committed_version,
                latest_committed_version,
            ));
            self.respond_to_sync_target_notification(sync_target_notification, error.clone())?;
            return error;
        }

        // 本地 committed ledger info 已达到目标，直接成功响应。
        if sync_target_version == latest_committed_version {
            info!(
                LogSchema::new(LogEntry::NotificationHandler).message(&format!(
                    "We're already at the requested sync target version: {} \
                (pre-committed version: {}, committed version: {})!",
                    sync_target_version, latest_pre_committed_version, latest_committed_version
                ))
            );
            let result = Ok(());
            self.respond_to_sync_target_notification(sync_target_notification, result.clone())?;
            return result;
        }

        // pre-committed 已到目标但 committed 尚未到，说明存在未完成 ledger commit，不能让 state
        // sync 接管该目标。
        if sync_target_version == latest_pre_committed_version {
            let error = Err(Error::InvalidSyncRequest(
                sync_target_version,
                latest_pre_committed_version,
            ));
            self.respond_to_sync_target_notification(sync_target_notification, error.clone())?;
            return error;
        }

        // 保存请求，等待 continuous syncer 推进到目标并由 driver 响应。
        let consensus_sync_request =
            ConsensusSyncRequest::new_with_target(sync_target_notification);
        self.consensus_sync_request = Arc::new(Mutex::new(Some(consensus_sync_request)));

        Ok(())
    }

    /// 通知 consensus active sync request 已满足，并清除该请求。
    ///
    /// 调用方必须已经确认请求满足且 storage synchronizer 已经 drain。本函数消费保存的 notification，
    /// 并通过其中的 responder 回复 consensus。
    pub async fn handle_satisfied_sync_request(
        &mut self,
        latest_synced_ledger_info: LedgerInfoWithSignatures,
    ) -> Result<(), Error> {
        // 先取走请求，避免响应过程中重入或后续检查重复响应。
        let mut sync_request_lock = self.consensus_sync_request.lock();
        let consensus_sync_request = sync_request_lock.take();

        // 按请求类型回复 consensus。
        match consensus_sync_request {
            Some(ConsensusSyncRequest::SyncDuration(_, sync_duration_notification)) => {
                self.respond_to_sync_duration_notification(
                    sync_duration_notification,
                    Ok(()),
                    Some(latest_synced_ledger_info),
                )?;
            },
            Some(ConsensusSyncRequest::SyncTarget(sync_target_notification)) => {
                // target request 需要确认没有同步越过目标版本。
                let sync_target = sync_target_notification.get_target();
                let sync_target_version = sync_target.ledger_info().version();
                let latest_synced_version = latest_synced_ledger_info.ledger_info().version();

                // 如果超过目标，说明 stream/proof 上界控制失败，必须以错误响应 consensus。
                if latest_synced_version > sync_target_version {
                    let error = Err(Error::SyncedBeyondTarget(
                        latest_synced_version,
                        sync_target_version,
                    ));
                    self.respond_to_sync_target_notification(
                        sync_target_notification,
                        error.clone(),
                    )?;
                    return error;
                }

                // 精确达到目标，成功响应。
                self.respond_to_sync_target_notification(sync_target_notification, Ok(()))?;
            },
            None => { /* Nothing needs to be done */ },
        }

        Ok(())
    }

    /// 使用指定结果回复 consensus duration notification。
    ///
    /// `latest_synced_ledger_info` 只在 duration request 成功完成时返回给 consensus，用作交接时的
    /// 证明边界。发送失败表示上游响应通道已关闭。
    pub fn respond_to_sync_duration_notification(
        &self,
        sync_duration_notification: ConsensusSyncDurationNotification,
        result: Result<(), Error>,
        latest_synced_ledger_info: Option<LedgerInfoWithSignatures>,
    ) -> Result<(), Error> {
        // 把 driver 内部错误转换为 consensus notification 能理解的错误类型。
        let result = result.map_err(|error| {
            aptos_consensus_notifications::Error::UnexpectedErrorEncountered(format!("{:?}", error))
        });

        // 通过原 notification responder 回复上游。
        info!(
            LogSchema::new(LogEntry::NotificationHandler).message(&format!(
                "Responding to consensus sync duration notification with message: {:?}",
                result
            ))
        );
        self.consensus_listener
            .respond_to_sync_duration_notification(
                sync_duration_notification,
                result,
                latest_synced_ledger_info,
            )
            .map_err(|error| {
                Error::CallbackSendFailed(format!(
                    "Consensus sync duration response error: {:?}",
                    error
                ))
            })
    }

    /// 使用指定结果回复 consensus target sync notification。
    pub fn respond_to_sync_target_notification(
        &self,
        sync_target_notification: ConsensusSyncTargetNotification,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        // 把 driver 内部错误转换为 consensus notification 能理解的错误类型。
        let result = result.map_err(|error| {
            aptos_consensus_notifications::Error::UnexpectedErrorEncountered(format!("{:?}", error))
        });

        // 通过原 notification responder 回复上游。
        info!(
            LogSchema::new(LogEntry::NotificationHandler).message(&format!(
                "Responding to consensus sync target notification with message: {:?}",
                result
            ))
        );
        self.consensus_listener
            .respond_to_sync_target_notification(sync_target_notification, result)
            .map_err(|error| {
                Error::CallbackSendFailed(format!(
                    "Consensus sync target response error: {:?}",
                    error
                ))
            })
    }

    /// 回复 consensus commit notification。
    ///
    /// commit notification 无论处理成功或失败都必须响应；否则 consensus 的提交路径可能等待 state
    /// sync ack。错误只影响上游感知，不回滚已提交存储。
    pub fn respond_to_commit_notification(
        &self,
        commit_notification: ConsensusCommitNotification,
        result: Result<(), Error>,
    ) -> Result<(), Error> {
        // 把 driver 内部错误转换为 consensus notification 能理解的错误类型。
        let result = result.map_err(|error| {
            aptos_consensus_notifications::Error::UnexpectedErrorEncountered(format!("{:?}", error))
        });

        // 通过原 notification responder 回复上游。
        debug!(
            LogSchema::new(LogEntry::NotificationHandler).message(&format!(
                "Responding to consensus commit notification with message: {:?}",
                result
            ))
        );
        self.consensus_listener
            .respond_to_commit_notification(commit_notification, result)
            .map_err(|error| {
                Error::CallbackSendFailed(format!("Consensus commit response error: {:?}", error))
            })
    }
}

impl Stream for ConsensusNotificationHandler {
    type Item = ConsensusNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().consensus_listener).poll_next(cx)
    }
}

impl FusedStream for ConsensusNotificationHandler {
    fn is_terminated(&self) -> bool {
        self.consensus_listener.is_terminated()
    }
}

/// storage synchronizer 处理某个 data notification 失败后的错误通知。
///
/// `notification_id` 用于让 driver 向 streaming service 反馈对应 payload 无效，从而终止 stream。
#[derive(Clone, Debug, Serialize)]
pub struct ErrorNotification {
    pub error: Error,
    pub notification_id: NotificationId,
}

/// error notification listener 的薄封装。
pub struct ErrorNotificationListener {
    // error notification 接收端；sender 由 storage synchronizer 各阶段持有。
    error_notification_listener: mpsc::UnboundedReceiver<ErrorNotification>,
}

impl ErrorNotificationListener {
    pub fn new() -> (mpsc::UnboundedSender<ErrorNotification>, Self) {
        // 创建无界 channel，避免错误上报因 driver 短暂繁忙而阻塞 synchronizer 阶段任务。
        let (error_notification_sender, error_notification_listener) = mpsc::unbounded();

        // 返回 sender 给 synchronizer，listener 交给 driver 主循环。
        let error_notification_listener = Self {
            error_notification_listener,
        };
        (error_notification_sender, error_notification_listener)
    }
}

impl Stream for ErrorNotificationListener {
    type Item = ErrorNotification;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().error_notification_listener).poll_next(cx)
    }
}

impl FusedStream for ErrorNotificationListener {
    fn is_terminated(&self) -> bool {
        self.error_notification_listener.is_terminated()
    }
}

/// 向 mempool 发送 commit 通知的 handler。
///
/// handler 只持有 mempool notification sender；通知失败不会改变已经提交的账本状态，但会让 driver
/// 记录错误并返回给调用链。
#[derive(Clone)]
pub struct MempoolNotificationHandler<M> {
    mempool_notification_sender: M,
}

impl<M: MempoolNotificationSender> MempoolNotificationHandler<M> {
    pub fn new(mempool_notification_sender: M) -> Self {
        Self {
            mempool_notification_sender,
        }
    }

    /// 通知 mempool 指定交易已经提交。
    ///
    /// mempool 会据此移除已提交交易并更新相关账户状态。该调用是异步的，失败通常表示 mempool
    /// 服务已关闭或 channel 断开。
    pub async fn notify_mempool_of_committed_transactions(
        &mut self,
        committed_transactions: Vec<Transaction>,
        block_timestamp_usecs: u64,
    ) -> Result<(), Error> {
        let result = self
            .mempool_notification_sender
            .notify_new_commit(committed_transactions, block_timestamp_usecs)
            .await;

        if let Err(error) = result {
            let error = Error::NotifyMempoolError(format!("{:?}", error));
            error!(LogSchema::new(LogEntry::NotificationHandler)
                .error(&error)
                .message("Failed to notify mempool of committed transactions!"));
            Err(error)
        } else {
            Ok(())
        }
    }
}

/// 向 storage service 发送新提交版本通知的 handler。
///
/// storage service 用该通知更新 optimistic fetch 等等待中的请求；通知失败不会回滚 commit。
#[derive(Clone)]
pub struct StorageServiceNotificationHandler<M> {
    storage_service_notification_sender: M,
}

impl<M: StorageServiceNotificationSender> StorageServiceNotificationHandler<M> {
    pub fn new(storage_service_notification_sender: M) -> Self {
        Self {
            storage_service_notification_sender,
        }
    }

    /// 通知 storage service 本地已经提交到 `highest_synced_version`。
    pub async fn notify_storage_service_of_committed_transactions(
        &mut self,
        highest_synced_version: u64,
    ) -> Result<(), Error> {
        // 通过 storage service notification sender 发送最新可读版本。
        let result = self
            .storage_service_notification_sender
            .notify_new_commit(highest_synced_version)
            .await;

        // 通知失败只记录并返回错误；数据已经写入存储，不能在这里回滚。
        if let Err(error) = result {
            let error = Error::NotifyStorageServiceError(format!("{:?}", error));
            error!(LogSchema::new(LogEntry::NotificationHandler)
                .error(&error)
                .message("Failed to notify the storage service of committed transactions!"));
            Err(error)
        } else {
            Ok(())
        }
    }
}
