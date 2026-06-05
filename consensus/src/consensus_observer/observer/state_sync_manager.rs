// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::{
        common::{
            logging::{LogEntry, LogSchema},
            metrics,
        },
        network::observer_message::CommitDecision,
    },
    pipeline::execution_client::TExecutionClient,
};
use aptos_config::config::ConsensusObserverConfig;
use aptos_logger::{error, info};
use aptos_reliable_broadcast::DropGuard;
use aptos_types::ledger_info::LedgerInfoWithSignatures;
use futures::future::{AbortHandle, Abortable};
use std::{sync::Arc, time::Duration};
use tokio::sync::mpsc::UnboundedSender;

/// state sync 完成后发回 consensus observer 的通知。
///
/// fallback sync 表示 observer 暂停信任 publisher 推送并按时间窗口追赶；commit sync
/// 表示 observer 已收到可验证 commit decision，需要同步到该 ledger info。
pub enum StateSyncNotification {
    FallbackSyncCompleted(LedgerInfoWithSignatures),
    CommitSyncCompleted(LedgerInfoWithSignatures),
}

impl StateSyncNotification {
    /// 构造 fallback sync 完成通知。
    pub fn fallback_sync_completed(ledger_info: LedgerInfoWithSignatures) -> Self {
        Self::FallbackSyncCompleted(ledger_info)
    }

    /// 构造同步到 commit 完成通知。
    pub fn commit_sync_completed(ledger_info: LedgerInfoWithSignatures) -> Self {
        Self::CommitSyncCompleted(ledger_info)
    }
}

/// consensus observer 与 state sync 的交互管理器。
///
/// 该结构只负责启动/取消 state sync 任务和保存 active handle。具体同步由
/// execution client 完成，完成后通过 channel 通知 observer 主循环。
pub struct StateSyncManager {
    // observer 配置，包含 fallback sync 时长。
    consensus_observer_config: ConsensusObserverConfig,

    // 连接 buffer manager/state sync 的执行客户端。
    execution_client: Arc<dyn TExecutionClient>,

    // state sync 完成后通知 observer 主循环的发送端。
    state_sync_notification_sender: UnboundedSender<StateSyncNotification>,

    // active fallback sync handle。存在时表示 observer 已进入 fallback 模式。
    fallback_sync_handle: Option<DropGuard>,

    // active sync-to-commit handle。bool 表示该 commit 是否会跨 epoch。
    sync_to_commit_handle: Option<(DropGuard, bool)>,
}

impl StateSyncManager {
    pub fn new(
        consensus_observer_config: ConsensusObserverConfig,
        execution_client: Arc<dyn TExecutionClient>,
        state_sync_notification_sender: UnboundedSender<StateSyncNotification>,
    ) -> Self {
        Self {
            consensus_observer_config,
            execution_client,
            state_sync_notification_sender,
            fallback_sync_handle: None,
            sync_to_commit_handle: None,
        }
    }

    /// 清除 active sync-to-commit handle。
    pub fn clear_active_commit_sync(&mut self) {
        // 没有 active commit sync 时清除 handle 说明状态机调用顺序异常。
        if !self.is_syncing_to_commit() {
            error!(LogSchema::new(LogEntry::ConsensusObserver)
                .message("Failed to clear sync to commit decision! No active sync handle found!"));
        }

        self.sync_to_commit_handle = None;
    }

    /// 清除 active fallback sync handle。
    pub fn clear_active_fallback_sync(&mut self) {
        // 没有 active fallback sync 时清除 handle 说明状态机调用顺序异常。
        if !self.in_fallback_mode() {
            error!(LogSchema::new(LogEntry::ConsensusObserver)
                .message("Failed to clear fallback sync! No active sync handle found!"));
        }

        self.fallback_sync_handle = None;
    }

    /// state sync 当前处于 fallback 模式时返回 true。
    pub fn in_fallback_mode(&self) -> bool {
        self.fallback_sync_handle.is_some()
    }

    /// 当前 sync-to-commit 会跨 epoch 时返回 true。
    pub fn is_syncing_through_epoch(&self) -> bool {
        matches!(self.sync_to_commit_handle, Some((_, true)))
    }

    /// 当前正在同步到 commit decision 时返回 true。
    pub fn is_syncing_to_commit(&self) -> bool {
        self.sync_to_commit_handle.is_some()
    }

    /// 启动 fallback state sync。
    pub fn sync_for_fallback(&mut self) {
        // 记录 fallback sync 开始。
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Started syncing in fallback mode! Syncing duration: {:?} ms!",
                self.consensus_observer_config.observer_fallback_duration_ms
            ))
        );

        // 更新 fallback 触发次数。
        metrics::increment_counter_without_labels(&metrics::OBSERVER_STATE_SYNC_FALLBACK_COUNTER);

        // 克隆异步任务需要的组件。
        let consensus_observer_config = self.consensus_observer_config;
        let execution_client = self.execution_client.clone();
        let sync_notification_sender = self.state_sync_notification_sender.clone();

        // 启动可取消的 fallback sync 任务。
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        tokio::spawn(Abortable::new(
            async move {
                // 标记 fallback sync 正在执行。
                metrics::set_gauge_with_label(
                    &metrics::OBSERVER_STATE_SYNC_EXECUTING,
                    metrics::STATE_SYNCING_FOR_FALLBACK,
                    1, // 正在执行 fallback sync。
                );

                // 计算 fallback sync 时长。
                let fallback_duration =
                    Duration::from_millis(consensus_observer_config.observer_fallback_duration_ms);

                // 让 state sync 按指定时长追赶。
                let latest_synced_ledger_info = match execution_client
                    .clone()
                    .sync_for_duration(fallback_duration)
                    .await
                {
                    Ok(latest_synced_ledger_info) => latest_synced_ledger_info,
                    Err(error) => {
                        error!(LogSchema::new(LogEntry::ConsensusObserver)
                            .message(&format!("Failed to sync for fallback! Error: {:?}", error)));
                        return;
                    },
                };

                // 通知 observer fallback sync 已完成。
                let state_sync_notification =
                    StateSyncNotification::fallback_sync_completed(latest_synced_ledger_info);
                if let Err(error) = sync_notification_sender.send(state_sync_notification) {
                    error!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Failed to send state sync notification for fallback! Error: {:?}",
                            error
                        ))
                    );
                }

                // 清除 fallback sync 执行标记。
                metrics::set_gauge_with_label(
                    &metrics::OBSERVER_STATE_SYNC_EXECUTING,
                    metrics::STATE_SYNCING_FOR_FALLBACK,
                    0, // fallback sync 已结束。
                );
            },
            abort_registration,
        ));

        // 保存 DropGuard；丢弃 handle 会 abort 任务。
        self.fallback_sync_handle = Some(DropGuard::new(abort_handle));
    }

    /// 启动同步到指定 commit decision 的 state sync。
    pub fn sync_to_commit(&mut self, commit_decision: CommitDecision, epoch_changed: bool) {
        // 记录 sync-to-commit 开始。
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Started syncing to commit: {}!",
                commit_decision.proof_block_info()
            ))
        );

        // 取 commit decision 的 epoch/round 供日志使用。
        let commit_epoch = commit_decision.epoch();
        let commit_round = commit_decision.round();

        // 克隆异步任务需要的组件。
        let execution_client = self.execution_client.clone();
        let sync_notification_sender = self.state_sync_notification_sender.clone();

        // 启动可取消的 sync-to-commit 任务。
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        tokio::spawn(Abortable::new(
            async move {
                // 标记正在同步到 commit decision。
                metrics::set_gauge_with_label(
                    &metrics::OBSERVER_STATE_SYNC_EXECUTING,
                    metrics::STATE_SYNCING_TO_COMMIT,
                    1, // 正在同步到 commit decision。
                );

                // 调用 execution client 同步到 commit proof 指定目标。
                if let Err(error) = execution_client
                    .clone()
                    .sync_to_target(commit_decision.commit_proof().clone())
                    .await
                {
                    error!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Failed to sync to commit decision: {:?}! Error: {:?}",
                            commit_decision, error
                        ))
                    );
                    return;
                }

                // 通知 observer 已同步到 commit decision。
                let state_sync_notification = StateSyncNotification::commit_sync_completed(
                    commit_decision.commit_proof().clone(),
                );
                if let Err(error) = sync_notification_sender.send(state_sync_notification) {
                    error!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Failed to send state sync notification for commit decision epoch: {:?}, round: {:?}! Error: {:?}",
                            commit_epoch, commit_round, error
                        ))
                    );
                }

                // 清除 sync-to-commit 执行标记。
                metrics::set_gauge_with_label(
                    &metrics::OBSERVER_STATE_SYNC_EXECUTING,
                    metrics::STATE_SYNCING_TO_COMMIT,
                    0, // sync-to-commit 已结束。
                );
            },
            abort_registration,
        ));

        // 保存 DropGuard；丢弃 handle 会 abort 任务。
        self.sync_to_commit_handle = Some((DropGuard::new(abort_handle), epoch_changed));
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::pipeline::execution_client::DummyExecutionClient;
    use aptos_types::{aggregate_signature::AggregateSignature, ledger_info::LedgerInfo};

    #[tokio::test]
    async fn test_clear_active_sync() {
        // Create a new state sync manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let (state_sync_notification_sender, _) = tokio::sync::mpsc::unbounded_channel();
        let mut state_sync_manager = StateSyncManager::new(
            consensus_observer_config,
            Arc::new(DummyExecutionClient),
            state_sync_notification_sender,
        );

        // Verify that there are no active sync handles
        assert!(!state_sync_manager.in_fallback_mode());
        assert!(!state_sync_manager.is_syncing_to_commit());

        // Sync to a commit and verify that the active sync handle is set
        let commit_decision = CommitDecision::new(LedgerInfoWithSignatures::new(
            LedgerInfo::dummy(),
            AggregateSignature::empty(),
        ));
        state_sync_manager.sync_to_commit(commit_decision, false);
        assert!(state_sync_manager.is_syncing_to_commit());

        // Clear the active sync handle and verify that it's reset
        state_sync_manager.clear_active_commit_sync();
        assert!(!state_sync_manager.is_syncing_to_commit());

        // Sync for the fallback and verify that the active sync handle is set
        state_sync_manager.sync_for_fallback();
        assert!(state_sync_manager.in_fallback_mode());

        // Clear the active sync handle and verify that it's reset
        state_sync_manager.clear_active_fallback_sync();
        assert!(!state_sync_manager.in_fallback_mode());
    }

    #[tokio::test]
    async fn test_is_syncing_through_epoch() {
        // Create a new state sync manager
        let consensus_observer_config = ConsensusObserverConfig::default();
        let (state_sync_notification_sender, _) = tokio::sync::mpsc::unbounded_channel();
        let mut state_sync_manager = StateSyncManager::new(
            consensus_observer_config,
            Arc::new(DummyExecutionClient),
            state_sync_notification_sender,
        );

        // Verify that we're not syncing through an epoch
        assert!(!state_sync_manager.is_syncing_through_epoch());

        // Sync to a commit that doesn't transition us to a new epoch
        let commit_decision = CommitDecision::new(LedgerInfoWithSignatures::new(
            LedgerInfo::dummy(),
            AggregateSignature::empty(),
        ));
        state_sync_manager.sync_to_commit(commit_decision, false);

        // Verify that we're not syncing through an epoch
        assert!(!state_sync_manager.is_syncing_through_epoch());

        // Clear the active sync handle and verify that it's reset
        state_sync_manager.clear_active_commit_sync();
        assert!(!state_sync_manager.is_syncing_through_epoch());

        // Sync to a commit that transitions us to a new epoch
        let commit_decision = CommitDecision::new(LedgerInfoWithSignatures::new(
            LedgerInfo::dummy(),
            AggregateSignature::empty(),
        ));
        state_sync_manager.sync_to_commit(commit_decision, true);

        // Verify that we're syncing through an epoch
        assert!(state_sync_manager.is_syncing_through_epoch());

        // Clear the active sync handle and verify that it's reset
        state_sync_manager.clear_active_commit_sync();
        assert!(!state_sync_manager.is_syncing_through_epoch());

        // Sync for the fallback and verify that we're not syncing through an epoch
        state_sync_manager.sync_for_fallback();
        assert!(!state_sync_manager.is_syncing_through_epoch());
    }
}
