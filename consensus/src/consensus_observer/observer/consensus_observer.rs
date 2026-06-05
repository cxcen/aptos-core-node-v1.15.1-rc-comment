// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::{
        common::{
            logging::{LogEntry, LogSchema},
            metrics,
        },
        network::{
            network_handler::ConsensusObserverNetworkMessage,
            observer_client::ConsensusObserverClient,
            observer_message::{
                BlockPayload, CommitDecision, ConsensusObserverDirectSend,
                ConsensusObserverMessage, OrderedBlock, OrderedBlockWithWindow,
            },
        },
        observer::{
            block_data::{self, ObserverBlockData},
            epoch_state::ObserverEpochState,
            execution_pool::ObservedOrderedBlock,
            fallback_manager::ObserverFallbackManager,
            pending_blocks::PendingBlockWithMetadata,
            state_sync_manager::{StateSyncManager, StateSyncNotification},
            subscription_manager::SubscriptionManager,
        },
        publisher::consensus_publisher::ConsensusPublisher,
    },
    dag::DagCommitSigner,
    network::{IncomingCommitRequest, IncomingRandGenRequest, IncomingSecretShareRequest},
    network_interface::CommitMessage,
    pipeline::{execution_client::TExecutionClient, pipeline_builder::PipelineBuilder},
};
use aptos_channels::{aptos_channel, aptos_channel::Receiver, message_queues::QueueStyle};
use aptos_config::{
    config::{ConsensusObserverConfig, NodeConfig},
    network_id::PeerNetworkId,
};
use aptos_consensus_types::{
    pipeline, pipelined_block::PipelinedBlock, vote_data::VoteData,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use aptos_crypto::{bls12381, Genesis};
use aptos_event_notifications::{DbBackedOnChainConfig, ReconfigNotificationListener};
use aptos_infallible::Mutex;
use aptos_logger::{debug, error, info, warn};
use aptos_network::{
    application::interface::NetworkClient, protocols::wire::handshake::v1::ProtocolId,
};
use aptos_storage_interface::DbReader;
use aptos_time_service::TimeService;
use aptos_types::{
    block_info::Round, epoch_state::EpochState, ledger_info::LedgerInfoWithSignatures,
    validator_signer::ValidatorSigner,
};
use futures::StreamExt;
use futures_channel::oneshot;
use move_core_types::account_address::AccountAddress;
use std::{
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::{sync::mpsc::UnboundedSender, time::interval};
use tokio_stream::wrappers::IntervalStream;

// 是否用 info 级别记录收到的消息，主要用于调试。
const LOG_MESSAGES_AT_INFO_LEVEL: bool = false;

/// consensus observer 接收共识更新并推进执行 pipeline。
///
/// observer 路径不参与 validator 投票。它只从 active subscriptions 接收 publisher 推送，
/// 对 ordered proof、commit proof、payload digest 和 payload proof 签名逐层验证后，
/// 才把 block 交给执行；进度异常时切换到 state sync fallback。
pub struct ConsensusObserver {
    // 连接 buffer manager 的 execution client。
    execution_client: Arc<dyn TExecutionClient>,

    // observer 的 block/payload/root 缓存。
    observer_block_data: Arc<Mutex<ObserverBlockData>>,

    // 当前 observer epoch state 和 on-chain config。
    observer_epoch_state: ObserverEpochState,

    // observer fallback 判定器。
    observer_fallback_manager: ObserverFallbackManager,

    // state sync 任务管理器。
    state_sync_manager: StateSyncManager,

    // consensus observer 订阅管理器。
    subscription_manager: SubscriptionManager,

    // pipeline builder；epoch 启动后创建。
    pipeline_builder: Option<PipelineBuilder>,
}

impl ConsensusObserver {
    pub fn new(
        node_config: NodeConfig,
        consensus_observer_client: Arc<
            ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
        >,
        db_reader: Arc<dyn DbReader>,
        execution_client: Arc<dyn TExecutionClient>,
        state_sync_notification_sender: UnboundedSender<StateSyncNotification>,
        reconfig_events: Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
        consensus_publisher: Option<Arc<ConsensusPublisher>>,
        time_service: TimeService,
    ) -> Self {
        // 获取 consensus observer 配置。
        let consensus_observer_config = node_config.consensus_observer;

        // 创建 observer fallback manager。
        let observer_fallback_manager = ObserverFallbackManager::new(
            consensus_observer_config,
            db_reader.clone(),
            time_service.clone(),
        );

        // 创建 state sync manager。
        let state_sync_manager = StateSyncManager::new(
            consensus_observer_config,
            execution_client.clone(),
            state_sync_notification_sender,
        );

        // 创建 subscription manager。
        let subscription_manager = SubscriptionManager::new(
            consensus_observer_client,
            consensus_observer_config,
            consensus_publisher.clone(),
            db_reader.clone(),
            time_service.clone(),
        );

        // 创建 observer epoch state。
        let reconfig_events =
            reconfig_events.expect("Reconfig events should exist for the consensus observer!");
        let observer_epoch_state =
            ObserverEpochState::new(node_config, reconfig_events, consensus_publisher);

        // 创建 observer block data。
        let observer_block_data = Arc::new(Mutex::new(ObserverBlockData::new(
            consensus_observer_config,
            db_reader,
        )));

        // 组装 consensus observer。
        Self {
            execution_client,
            observer_block_data,
            observer_epoch_state,
            observer_fallback_manager,
            state_sync_manager,
            subscription_manager,
            pipeline_builder: None,
        }
    }

    /// 当给定 blocks 的 payload 都已存在时返回 true。
    fn all_payloads_exist(&self, blocks: &[Arc<PipelinedBlock>]) -> bool {
        // Quorum Store 未启用时 payload 已经内联在 block 中。
        if !self.observer_epoch_state.is_quorum_store_enabled() {
            return true;
        }

        // Quorum Store 启用时需要检查 payload store。
        self.observer_block_data.lock().all_payloads_exist(blocks)
    }

    /// 检查 consensus observer 的整体进度。
    async fn check_progress(&mut self) {
        debug!(LogSchema::new(LogEntry::ConsensusObserver)
            .message("Checking consensus observer progress!"));

        // 已进入 fallback sync 时等待 state sync 完成。
        if self.state_sync_manager.in_fallback_mode() {
            info!(LogSchema::new(LogEntry::ConsensusObserver)
                .message("Waiting for state sync to complete fallback syncing!",));
            return;
        }

        // 正在同步到 commit decision 时等待 state sync 完成。
        if self.state_sync_manager.is_syncing_to_commit() {
            info!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Waiting for state sync to reach commit decision: {:?}!",
                    self.observer_block_data.lock().root().commit_info()
                ))
            );
            return;
        }

        // 检查是否需要进入 state sync fallback。
        if let Err(error) = self.observer_fallback_manager.check_syncing_progress() {
            // 记录进度错误并进入 fallback。
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to make syncing progress! Entering fallback mode! Error: {:?}",
                    error
                ))
            );
            self.enter_fallback_mode().await;
            return;
        }

        // 正常情况下检查 active subscriptions 健康状态。
        if let Err(error) = self
            .subscription_manager
            .check_and_manage_subscriptions()
            .await
        {
            // 订阅集重置时清空 pending block 状态。
            warn!(LogSchema::new(LogEntry::ConsensusObserver)
                .message(&format!("Subscription checks failed! Error: {:?}", error)));
            self.clear_pending_block_state().await;
        }
    }

    /// 清空 pending block 状态。
    ///
    /// 订阅切换或 fallback 后需要丢弃来自旧订阅窗口的缓存，重新从 root 开始接收数据。
    async fn clear_pending_block_state(&self) {
        // 清空 observer block data 并取回当前 root。
        let root = self.observer_block_data.lock().clear_block_data();

        // 将执行 pipeline 重置到 root。
        if let Err(error) = self.execution_client.reset(&root).await {
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to reset the execution pipeline for the root! Error: {:?}",
                    error
                ))
            );
        }

        // 清理 pipeline builder 的模块缓存，释放旧 CachedStateView。
        if let Some(ref builder) = self.pipeline_builder {
            builder.clear_module_cache();
        }

        // 更新 block state 清理计数。
        metrics::increment_counter_without_labels(&metrics::OBSERVER_CLEARED_BLOCK_STATE);
    }

    /// 进入 consensus observer fallback 模式并启动 state sync。
    async fn enter_fallback_mode(&mut self) {
        // 终止所有 active subscriptions，避免继续处理旧 publisher 消息。
        self.subscription_manager.terminate_all_subscriptions();

        // 清空所有 pending block 状态。
        self.clear_pending_block_state().await;

        // 启动 fallback state sync。
        self.state_sync_manager.sync_for_fallback();
    }

    /// 将 ordered block 发送给执行 pipeline 完成最终处理。
    async fn finalize_ordered_block(&mut self, ordered_block: OrderedBlock) {
        let proof_block_info = ordered_block.proof_block_info();
        debug!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Forwarding ordered blocks to the execution pipeline: {}",
                proof_block_info
            ))
        );
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_FORWARDED_BLOCK_ROUND,
            metrics::ORDERED_BLOCK_LABEL,
            proof_block_info.round(),
        );

        let block = ordered_block.first_block();
        let get_parent_pipeline_futs = self
            .observer_block_data
            .lock()
            .get_parent_pipeline_futs(&block, self.pipeline_builder());

        let mut parent_fut = if let Some(futs) = get_parent_pipeline_futs {
            Some(futs)
        } else {
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Parent block's pipeline futures for ordered block is missing! Ignoring: {:?}",
                    ordered_block.proof_block_info()
                ))
            );
            return;
        };

        for block in ordered_block.blocks() {
            let commit_callback =
                block_data::create_commit_callback(self.observer_block_data.clone());
            self.pipeline_builder().build_for_observer(
                block,
                parent_fut.take().expect("future should be set"),
                commit_callback,
            );
            parent_fut = Some(block.pipeline_futs().expect("pipeline futures just built"));
        }

        // 将 ordered block 发送到 execution client。
        if let Err(error) = self
            .execution_client
            .finalize_order(
                ordered_block.blocks().clone(),
                WrappedLedgerInfo::new(VoteData::dummy(), ordered_block.ordered_proof().clone()),
            )
            .await
        {
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to finalize ordered block! Error: {:?}",
                    error
                ))
            );
        }
    }

    /// 将 commit decision 转发给执行 pipeline。
    fn forward_commit_decision(&self, commit_decision: CommitDecision) {
        // 构造 dummy RPC message，复用 execution client 的 commit 消息接口。
        let (response_sender, _response_receiver) = oneshot::channel();
        let commit_request = IncomingCommitRequest {
            req: CommitMessage::Decision(pipeline::commit_decision::CommitDecision::new(
                commit_decision.commit_proof().clone(),
            )),
            protocol: ProtocolId::ConsensusDirectSendCompressed,
            response_sender,
        };

        // 将 commit 消息发送给 execution client。
        if let Err(error) = self
            .execution_client
            .send_commit_msg(AccountAddress::ONE, commit_request)
        {
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to send commit decision to the execution pipeline! Error: {:?}",
                    error
                ))
            )
        };
    }

    /// 返回当前 epoch state；未设置时 panic。
    fn get_epoch_state(&self) -> Arc<EpochState> {
        self.observer_epoch_state.epoch_state()
    }

    /// 返回 execution pool window size。
    fn get_execution_pool_window_size(&self) -> Option<u64> {
        self.observer_epoch_state.execution_pool_window_size()
    }

    /// 处理指定 epoch/round 新 payload 使其 ready 的 pending blocks。
    async fn order_ready_pending_block(&mut self, block_epoch: u64, block_round: Round) {
        // 从 pending store 中移除已经 ready 的 block。
        let pending_block_with_metadata = self
            .observer_block_data
            .lock()
            .remove_ready_pending_block(block_epoch, block_round);

        // 如果存在 ready block，则继续按 ordered block 处理。
        if let Some(pending_block_with_metadata) = pending_block_with_metadata {
            self.process_ordered_block(pending_block_with_metadata)
                .await;
        }
    }

    /// 处理 block payload 消息。
    async fn process_block_payload_message(
        &mut self,
        peer_network_id: PeerNetworkId,
        message_received_time: Instant,
        block_payload: BlockPayload,
    ) {
        // 获取 payload 对应 block 的 epoch/round。
        let block_epoch = block_payload.epoch();
        let block_round = block_payload.round();

        // 判断 payload 是否落后于已 ordered block，或是否已经存在。
        let last_ordered_block = self.observer_block_data.lock().get_last_ordered_block();
        let payload_out_of_date =
            (block_epoch, block_round) <= (last_ordered_block.epoch(), last_ordered_block.round());
        let payload_exists = self
            .observer_block_data
            .lock()
            .existing_payload_entry(&block_payload);

        // 过期或重复 payload 直接忽略。
        if payload_out_of_date || payload_exists {
            // 更新 dropped payload 指标。
            update_metrics_for_dropped_block_payload_message(peer_network_id, &block_payload);
            return;
        }

        // 更新收到 payload 的指标。
        update_metrics_for_block_payload_message(peer_network_id, &block_payload);

        // 校验 payload digest。
        if let Err(error) = block_payload.verify_payload_digests() {
            // 记录错误并更新 invalid message 指标。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to verify block payload digests! Ignoring block: {:?}, from peer: {:?}. Error: {:?}",
                    block_payload.block(), peer_network_id,
                    error
                ))
            );
            increment_invalid_message_counter(&peer_network_id, metrics::BLOCK_PAYLOAD_LABEL);
            return;
        }

        // 当前 epoch payload 需要立即验签；未来 epoch payload 先缓存等待 epoch 切换。
        let epoch_state = self.get_epoch_state();
        let verified_payload = if block_epoch == epoch_state.epoch {
            // 校验 payload proof signatures。
            if let Err(error) = block_payload.verify_payload_signatures(&epoch_state) {
                // 记录错误并更新 invalid message 指标。
                error!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to verify block payload signatures! Ignoring block: {:?}, from peer: {:?}. Error: {:?}",
                        block_payload.block(), peer_network_id, error
                    ))
                );
                increment_invalid_message_counter(&peer_network_id, metrics::BLOCK_PAYLOAD_LABEL);
                return;
            }

            true // We have successfully verified the signatures
        } else {
            false // We can't verify the signatures yet
        };

        // 更新 payload 处理耗时指标。
        update_message_processing_latency_metrics(
            message_received_time,
            &peer_network_id,
            metrics::BLOCK_PAYLOAD_LABEL,
        );

        // 写入 payload store。
        self.observer_block_data
            .lock()
            .insert_block_payload(block_payload, verified_payload);

        // payload 验证通过后，检查是否有 pending block 因此变为 ready。
        if verified_payload {
            self.order_ready_pending_block(block_epoch, block_round)
                .await;
        }
    }

    /// 处理 commit decision 消息。
    fn process_commit_decision_message(
        &mut self,
        peer_network_id: PeerNetworkId,
        message_received_time: Instant,
        commit_decision: CommitDecision,
    ) {
        // 获取 commit decision 的 epoch/round。
        let commit_epoch = commit_decision.epoch();
        let commit_round = commit_decision.round();

        // commit decision 落后于已知最高 commit 时直接忽略。
        let get_highest_committed_epoch_round = self
            .observer_block_data
            .lock()
            .get_highest_committed_epoch_round();
        if (commit_epoch, commit_round) <= get_highest_committed_epoch_round {
            // 更新 dropped commit decision 指标。
            update_metrics_for_dropped_commit_decision_message(peer_network_id, &commit_decision);
            return;
        }

        // 更新收到 commit decision 的指标。
        update_metrics_for_commit_decision_message(peer_network_id, &commit_decision);

        // 当前 epoch commit decision 需要验签并尝试处理。
        let epoch_state = self.get_epoch_state();
        if commit_epoch == epoch_state.epoch {
            // 校验 commit proof。
            if let Err(error) = commit_decision.verify_commit_proof(&epoch_state) {
                // 记录错误并更新 invalid message 指标。
                error!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to verify commit decision! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                        commit_decision.proof_block_info(),
                        peer_network_id,
                        error
                    ))
                );
                increment_invalid_message_counter(&peer_network_id, metrics::COMMIT_DECISION_LABEL);
                return;
            }

            // 更新 commit 处理耗时指标。
            update_message_processing_latency_metrics(
                message_received_time,
                &peer_network_id,
                metrics::COMMIT_DECISION_LABEL,
            );

            // 尝试把 commit decision 关联到 pending/ordered block。
            if self.process_commit_decision_for_pending_block(&commit_decision) {
                return; // The commit decision was successfully processed
            }
        }

        // TODO: 明确未来 epoch 的无效 commit decision 应该如何处理。
        // 当前这类场景依赖 state sync 收敛。

        // 未能本地处理 commit decision 时，如果它来自未来 epoch/round，需要 state sync。
        let last_block = self.observer_block_data.lock().get_last_ordered_block();
        let epoch_changed = commit_epoch > last_block.epoch();
        if epoch_changed || commit_round > last_block.round() {
            // 已在等待 state sync 跨 epoch 时，不重复发起新的 state sync。
            if self.state_sync_manager.is_syncing_through_epoch() {
                info!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Already waiting for state sync to reach new epoch: {:?}. Dropping commit decision: {:?}!",
                        self.observer_block_data.lock().root().commit_info(),
                        commit_decision.proof_block_info()
                    ))
                );
                return;
            }

            // 否则启动同步到该 commit decision，并先把 block data root 推进到该 commit。
            self.observer_block_data
                .lock()
                .update_blocks_for_state_sync_commit(&commit_decision);

            // 启动 sync-to-commit。
            self.state_sync_manager
                .sync_to_commit(commit_decision, epoch_changed);
        }
    }

    /// 处理 pending block 对应的 commit decision。
    ///
    /// 返回 true 表示 commit decision 已成功关联或转发。调用方必须已经完成 commit
    /// proof 验签。
    fn process_commit_decision_for_pending_block(&self, commit_decision: &CommitDecision) -> bool {
        // 按 commit block hash 查找 pending block。
        let pending_block = self
            .observer_block_data
            .lock()
            .get_ordered_block(commit_decision.epoch(), commit_decision.round());

        // 处理找到的 pending block。
        if let Some(pending_block) = pending_block {
            // payload 齐全时，把 commit decision 关联到 ordered block。
            if self.all_payloads_exist(pending_block.blocks()) {
                debug!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Adding decision to pending block: {}",
                        commit_decision.proof_block_info()
                    ))
                );
                self.observer_block_data
                    .lock()
                    .update_ordered_block_commit_decision(commit_decision);

                // 未在 sync-to-commit 时，将 commit decision 转发给执行 pipeline。
                if !self.state_sync_manager.is_syncing_to_commit() {
                    let proof_block_info = commit_decision.proof_block_info();
                    debug!(
                        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                            "Forwarding commit decision to the execution pipeline: {}",
                            proof_block_info
                        ))
                    );
                    metrics::set_gauge_with_label(
                        &metrics::OBSERVER_FORWARDED_BLOCK_ROUND,
                        metrics::COMMIT_DECISION_LABEL,
                        proof_block_info.round(),
                    );
                    self.forward_commit_decision(commit_decision.clone());
                }

                return true; // The commit decision was successfully processed
            }
        }

        false // The commit decision was not processed
    }

    /// 处理 consensus observer 收到的网络消息。
    async fn process_network_message(&mut self, network_message: ConsensusObserverNetworkMessage) {
        // 拆出来源 peer 和消息，并记录接收时间。
        let message_received_time = Instant::now();
        let (peer_network_id, message) = network_message.into_parts();

        // 校验消息来源必须是 active subscription。
        if let Err(error) = self
            .subscription_manager
            .verify_message_for_subscription(peer_network_id)
        {
            // 更新 rejected message 指标。
            increment_rejected_message_counter(&peer_network_id, &message);

            // 记录错误并停止处理该消息。
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Received message that was not from an active subscription! Error: {:?}",
                    error,
                ))
            );
            return;
        }

        // 更新 received message 指标。
        increment_received_message_counter(&peer_network_id, &message);

        // 按 direct send 类型处理消息。
        match message {
            ConsensusObserverDirectSend::OrderedBlock(ordered_block) => {
                self.process_ordered_block_message(
                    peer_network_id,
                    message_received_time,
                    ordered_block,
                )
                .await;
            },
            ConsensusObserverDirectSend::CommitDecision(commit_decision) => {
                self.process_commit_decision_message(
                    peer_network_id,
                    message_received_time,
                    commit_decision,
                );
            },
            ConsensusObserverDirectSend::BlockPayload(block_payload) => {
                self.process_block_payload_message(
                    peer_network_id,
                    message_received_time,
                    block_payload,
                )
                .await;
            },
            ConsensusObserverDirectSend::OrderedBlockWithWindow(ordered_block_with_window) => {
                self.process_ordered_block_with_window_message(
                    peer_network_id,
                    message_received_time,
                    ordered_block_with_window,
                )
                .await;
            },
            ConsensusObserverDirectSend::OrderedBlockV2(ordered_block_v2) => {
                self.process_ordered_block_message(
                    peer_network_id,
                    message_received_time,
                    ordered_block_v2.into_ordered_block(),
                )
                .await;
            },
        }

        // 更新 block 缓存指标。
        self.observer_block_data.lock().update_block_metrics();
    }

    /// 处理普通 ordered block 消息。
    async fn process_ordered_block_message(
        &mut self,
        peer_network_id: PeerNetworkId,
        message_received_time: Instant,
        ordered_block: OrderedBlock,
    ) {
        // execution pool 启用时，普通 ordered block 缺少 window，应拒绝。
        if self.get_execution_pool_window_size().is_some() {
            // 记录错误并更新 invalid message 指标。
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Received ordered block message from peer: {:?}, but execution pool is enabled! Ignoring: {:?}",
                    peer_network_id, ordered_block.proof_block_info()
                ))
            );
            increment_invalid_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_LABEL);
            return;
        }

        // 先校验 ordered block 结构。
        if let Err(error) = ordered_block.verify_ordered_blocks() {
            // 记录错误并更新 invalid message 指标。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to verify ordered blocks! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                    ordered_block.proof_block_info(),
                    peer_network_id,
                    error
                ))
            );
            increment_invalid_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_LABEL);
            return;
        };

        // 获取 ordered block 中第一个 block 的 epoch/round。
        let first_block = ordered_block.first_block();
        let first_block_epoch_round = (first_block.epoch(), first_block.round());

        // 判断 block 是否过期或已经 pending。
        let last_ordered_block = self.observer_block_data.lock().get_last_ordered_block();
        let block_out_of_date =
            first_block_epoch_round <= (last_ordered_block.epoch(), last_ordered_block.round());
        let block_pending = self
            .observer_block_data
            .lock()
            .existing_pending_block(&ordered_block);

        // 过期或重复 pending 的 ordered block 直接忽略。
        if block_out_of_date || block_pending {
            // 更新 dropped ordered block 指标。
            update_metrics_for_dropped_ordered_block_message(peer_network_id, &ordered_block);
            return;
        }

        // 更新收到 ordered block 指标。
        update_metrics_for_ordered_block_message(peer_network_id, &ordered_block);

        // 创建带来源和接收时间的 pending block。
        let observed_ordered_block = ObservedOrderedBlock::new(ordered_block);
        let pending_block_with_metadata = PendingBlockWithMetadata::new_with_arc(
            peer_network_id,
            message_received_time,
            observed_ordered_block,
        );

        // payload 齐全则立即处理，否则写入 pending store 等待 payload 到达。
        if self.all_payloads_exist(pending_block_with_metadata.ordered_block().blocks()) {
            self.process_ordered_block(pending_block_with_metadata)
                .await;
        } else {
            self.observer_block_data
                .lock()
                .insert_pending_block(pending_block_with_metadata);
        }
    }

    /// 处理已经完成基本检查且 payload 齐全的 ordered block。
    async fn process_ordered_block(
        &mut self,
        pending_block_with_metadata: Arc<PendingBlockWithMetadata>,
    ) {
        // 拆出 pending block 元数据。
        let (peer_network_id, message_received_time, observed_ordered_block) =
            pending_block_with_metadata.unpack();
        let ordered_block = observed_ordered_block.ordered_block().clone();

        // 校验 ordered proof。
        let epoch_state = self.get_epoch_state();
        if ordered_block.proof_block_info().epoch() == epoch_state.epoch {
            if let Err(error) = ordered_block.verify_ordered_proof(&epoch_state) {
                // 记录错误并更新 invalid message 指标。
                error!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Failed to verify ordered proof! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                        ordered_block.proof_block_info(),
                        peer_network_id,
                        error
                    ))
                );
                increment_invalid_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_LABEL);
                return;
            }
        } else {
            // 非当前 epoch block 不进入执行；当前实现记录错误并丢弃。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Received ordered block for a different epoch! Ignoring: {:?}",
                    ordered_block.proof_block_info()
                ))
            );
            return;
        };

        // 对照 ordered block 校验 payload 内容。
        if let Err(error) = self
            .observer_block_data
            .lock()
            .verify_payloads_against_ordered_block(&ordered_block)
        {
            // 记录错误并更新 invalid message 指标。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to verify block payloads against ordered block! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                    ordered_block.proof_block_info(),
                    peer_network_id,
                    error
                ))
            );
            increment_invalid_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_LABEL);
            return;
        }

        // 验证通过后，如果该 block 延伸本地最后一个 block，则可插入 ordered store。
        let last_ordered_block = self.observer_block_data.lock().get_last_ordered_block();
        if last_ordered_block.id() == ordered_block.first_block().parent_id() {
            // 更新 ordered block 处理耗时指标。
            update_message_processing_latency_metrics(
                message_received_time,
                &peer_network_id,
                metrics::ORDERED_BLOCK_LABEL,
            );

            // 插入 ordered block store。
            self.observer_block_data
                .lock()
                .insert_ordered_block(observed_ordered_block.clone());

            // 未在 sync-to-commit 时，将 ordered block 转发给执行 pipeline。
            if !self.state_sync_manager.is_syncing_to_commit() {
                self.finalize_ordered_block(ordered_block).await;
            }
        } else {
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Parent block for ordered block is missing! Ignoring: {:?}",
                    ordered_block.proof_block_info()
                ))
            );
        }
    }

    /// 处理携带 execution pool window 的 ordered block 消息。
    async fn process_ordered_block_with_window_message(
        &mut self,
        peer_network_id: PeerNetworkId,
        _message_received_time: Instant,
        ordered_block_with_window: OrderedBlockWithWindow,
    ) {
        // execution pool 未启用时，带 window 消息不应进入当前路径。
        let execution_pool_window_size = match self.get_execution_pool_window_size() {
            Some(window_size) => window_size,
            None => {
                // 记录错误并更新 invalid message 指标。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "Received ordered block with window message from peer: {:?}, but execution pool is disabled! Ignoring: {:?}",
                        peer_network_id,
                        ordered_block_with_window.ordered_block().proof_block_info()
                    ))
                );
                increment_invalid_message_counter(
                    &peer_network_id,
                    metrics::ORDERED_BLOCK_WITH_WINDOW_LABEL,
                );
                return;
            },
        };

        // 校验 ordered block 结构。
        let ordered_block = ordered_block_with_window.ordered_block();
        if let Err(error) = ordered_block.verify_ordered_blocks() {
            // 记录错误并更新 invalid message 指标。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to verify ordered block with window! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                    ordered_block.proof_block_info(),
                    peer_network_id,
                    error
                ))
            );
            increment_invalid_message_counter(
                &peer_network_id,
                metrics::ORDERED_BLOCK_WITH_WINDOW_LABEL,
            );
            return;
        };

        // 校验 execution pool window 内容。
        let execution_pool_window = ordered_block_with_window.execution_pool_window();
        if let Err(error) = execution_pool_window.verify_window_contents(execution_pool_window_size)
        {
            // 记录错误并更新 invalid message 指标。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Failed to verify execution pool window contents! Ignoring: {:?}, from peer: {:?}. Error: {:?}",
                    ordered_block.proof_block_info(),
                    peer_network_id,
                    error
                ))
            );
            increment_invalid_message_counter(
                &peer_network_id,
                metrics::ORDERED_BLOCK_WITH_WINDOW_LABEL,
            );
            return;
        };

        // 获取第一个 block 的 epoch/round。
        let first_block = ordered_block.first_block();
        let first_block_epoch_round = (first_block.epoch(), first_block.round());

        // 判断 block 是否过期或已经 pending。
        let last_ordered_block = self.observer_block_data.lock().get_last_ordered_block();
        let block_out_of_date =
            first_block_epoch_round <= (last_ordered_block.epoch(), last_ordered_block.round());
        let block_pending = self
            .observer_block_data
            .lock()
            .existing_pending_block(ordered_block);

        // 过期或重复 pending 的消息直接忽略。
        if block_out_of_date || block_pending {
            // 更新 dropped ordered block with window 指标。
            update_metrics_for_dropped_ordered_block_with_window_message(
                peer_network_id,
                ordered_block,
            );
            return;
        }

        // 更新收到 ordered block with window 指标。
        update_metrics_for_ordered_block_with_window_message(peer_network_id, ordered_block);

        // TODO: 实际处理 ordered block with window 消息，而不是仅记录后丢弃。
    }

    /// 处理 state sync 完成通知。
    async fn process_state_sync_notification(
        &mut self,
        state_sync_notification: StateSyncNotification,
    ) {
        // 按 fallback sync 或 commit sync 类型分发。
        match state_sync_notification {
            StateSyncNotification::FallbackSyncCompleted(latest_synced_ledger_info) => {
                self.process_fallback_sync_notification(latest_synced_ledger_info)
                    .await
            },
            StateSyncNotification::CommitSyncCompleted(latest_synced_ledger_info) => {
                self.process_commit_sync_notification(latest_synced_ledger_info)
                    .await
            },
        }
    }

    /// 处理 fallback sync 完成通知。
    async fn process_fallback_sync_notification(
        &mut self,
        latest_synced_ledger_info: LedgerInfoWithSignatures,
    ) {
        // 获取最新 synced ledger info 的 epoch/round。
        let ledger_info = latest_synced_ledger_info.ledger_info();
        let epoch = ledger_info.epoch();
        let round = ledger_info.round();

        // 记录 state sync 通知。
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Received state sync notification for fallback completion! Epoch {}, round: {}!",
                epoch, round
            ))
        );

        // 必须存在 active fallback sync。
        if !self.state_sync_manager.in_fallback_mode() {
            // 状态不匹配时记录错误并返回。
            error!(LogSchema::new(LogEntry::ConsensusObserver).message(
                "Failed to process fallback sync notification! No active fallback sync found!"
            ));
            return;
        }

        // 用最新 ledger info 重置 fallback manager 的进度观察点。
        self.observer_fallback_manager
            .reset_syncing_progress(&latest_synced_ledger_info);

        // 将 observer root 更新到最新 synced ledger info。
        self.observer_block_data
            .lock()
            .update_root(latest_synced_ledger_info);

        // 如果 sync 结果跨 epoch，结束当前 epoch 并等待新 epoch 启动。
        let current_epoch_state = self.get_epoch_state();
        if epoch > current_epoch_state.epoch {
            // 等待最新 epoch 的重配置通知。
            self.execution_client.end_epoch().await;
            self.wait_for_epoch_start().await;
        };

        // 重置 pending block 状态，丢弃 fallback 前缓存。
        self.clear_pending_block_state().await;

        // 清除 fallback sync handle。
        self.state_sync_manager.clear_active_fallback_sync();
    }

    /// 处理同步到 commit decision 完成的通知。
    async fn process_commit_sync_notification(
        &mut self,
        latest_synced_ledger_info: LedgerInfoWithSignatures,
    ) {
        // 获取 synced commit decision 的 epoch/round。
        let ledger_info = latest_synced_ledger_info.ledger_info();
        let synced_epoch = ledger_info.epoch();
        let synced_round = ledger_info.round();

        // 记录 state sync 通知。
        info!(
            LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                "Received state sync notification for commit completion! Synced epoch {}, round: {}!",
                synced_epoch, synced_round
            ))
        );

        // 必须存在 active commit sync。
        if !self.state_sync_manager.is_syncing_to_commit() {
            // 状态不匹配时记录错误并返回。
            error!(LogSchema::new(LogEntry::ConsensusObserver).message(
                "Failed to process commit sync notification! No active commit sync found!"
            ));
            return;
        }

        // 获取当前 block data root 的 epoch/round。
        let block_data_root = self.observer_block_data.lock().root();
        let block_data_epoch = block_data_root.ledger_info().epoch();
        let block_data_round = block_data_root.ledger_info().round();

        // 如果通知落后于当前 root，忽略它。可能的竞态是：我们刚开始同步到更新 commit，
        // state sync 同时发来了上一个 commit 的完成通知。
        if (synced_epoch, synced_round) < (block_data_epoch, block_data_round) {
            info!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Ignoring old commit sync notification for epoch: {}, round: {}! Current root: {:?}",
                    synced_epoch, synced_round, block_data_root
                ))
            );
            return;
        }

        // 如果通知领先当前 root，说明 state sync/observer 状态不一致。
        if (synced_epoch, synced_round) > (block_data_epoch, block_data_round) {
            // 记录错误，清理 commit sync handle 后返回。
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Received invalid commit sync notification for epoch: {}, round: {}! Current root: {:?}",
                    synced_epoch, synced_round, block_data_root
                ))
            );
            self.state_sync_manager.clear_active_commit_sync();
            return;
        }

        // 通知与 root 匹配。若 commit 跨 epoch，则等待新 epoch 并刷新配置。
        let current_epoch_state = self.get_epoch_state();
        if synced_epoch > current_epoch_state.epoch {
            // 等待最新 epoch 启动。
            self.execution_client.end_epoch().await;
            self.wait_for_epoch_start().await;

            // 新 epoch 下重新校验已缓存 payload 的 signatures。
            let new_epoch_state = self.get_epoch_state();
            let verified_payload_rounds = self
                .observer_block_data
                .lock()
                .verify_payload_signatures(&new_epoch_state);

            // 处理 state sync 期间缓存且现在 payload 已验签的 pending blocks。
            for payload_round in verified_payload_rounds {
                self.order_ready_pending_block(new_epoch_state.epoch, payload_round)
                    .await;
            }
        };

        // 清除 commit sync handle。
        self.state_sync_manager.clear_active_commit_sync();

        // 处理所有新 ordered blocks。
        let all_ordered_blocks = self.observer_block_data.lock().get_all_ordered_blocks();
        for (_, (observed_ordered_block, commit_decision)) in all_ordered_blocks {
            // 将 ordered block 转发给执行 pipeline。
            let ordered_block = observed_ordered_block.consume_ordered_block();
            self.finalize_ordered_block(ordered_block).await;

            // 若已有 commit decision，也一并转发给执行 pipeline。
            if let Some(commit_decision) = commit_decision {
                self.forward_commit_decision(commit_decision.clone());
            }
        }
    }

    /// 等待新 epoch 启动并重建 pipeline。
    async fn wait_for_epoch_start(&mut self) {
        // 等待 epoch state 和 on-chain configs 更新。
        let block_payloads = self.observer_block_data.lock().get_block_payloads();
        let (
            payload_manager,
            consensus_config,
            execution_config,
            randomness_config,
            chunky_dkg_config,
        ) = self
            .observer_epoch_state
            .wait_for_epoch_start(block_payloads)
            .await;

        // 读取新的 epoch state。
        let epoch_state = self.get_epoch_state();

        // 根据新 epoch 配置启动执行 pipeline。
        let sk = Arc::new(bls12381::PrivateKey::genesis());
        let signer = Arc::new(ValidatorSigner::new(AccountAddress::ZERO, sk.clone()));
        let dummy_signer = Arc::new(DagCommitSigner::new(signer.clone()));
        let (_, rand_msg_rx) =
            aptos_channel::new::<AccountAddress, IncomingRandGenRequest>(QueueStyle::FIFO, 1, None);
        let (_, secret_share_msg_rx) = aptos_channel::new::<
            AccountAddress,
            IncomingSecretShareRequest,
        >(QueueStyle::FIFO, 1, None);
        self.execution_client
            .start_epoch(
                sk,
                epoch_state.clone(),
                dummy_signer.clone(),
                payload_manager,
                &consensus_config,
                &execution_config,
                &randomness_config,
                &chunky_dkg_config,
                None,
                None,
                rand_msg_rx,
                secret_share_msg_rx,
                0,
            )
            .await;
        self.pipeline_builder = Some(self.execution_client.pipeline_builder(signer));
    }

    /// 启动 consensus observer 主循环。
    ///
    /// 主循环同时处理网络消息、state sync 完成通知和定期进度检查。
    pub async fn start(
        mut self,
        consensus_observer_config: ConsensusObserverConfig,
        mut consensus_observer_message_receiver: Receiver<(), ConsensusObserverNetworkMessage>,
        mut state_sync_notification_listener: tokio::sync::mpsc::UnboundedReceiver<
            StateSyncNotification,
        >,
    ) {
        // 创建进度检查 ticker。
        let mut progress_check_interval = IntervalStream::new(interval(Duration::from_millis(
            consensus_observer_config.progress_check_interval_ms,
        )))
        .fuse();

        // 等待最新 epoch 启动。
        self.wait_for_epoch_start().await;

        // 启动 observer 主循环。
        info!(LogSchema::new(LogEntry::ConsensusObserver)
            .message("Starting the consensus observer loop!"));
        loop {
            tokio::select! {
                Some(network_message) = consensus_observer_message_receiver.next() => {
                    self.process_network_message(network_message).await;
                }
                Some(state_sync_notification) = state_sync_notification_listener.recv() => {
                    self.process_state_sync_notification(state_sync_notification).await;
                },
                _ = progress_check_interval.select_next_some() => {
                    self.check_progress().await;
                }
                else => {
                    break; // Exit the consensus observer loop
                }
            }
        }

        // observer 主循环退出时记录错误。
        error!(LogSchema::new(LogEntry::ConsensusObserver)
            .message("The consensus observer loop exited unexpectedly!"));
    }

    /// 返回 pipeline builder；只有 pipeline 已启用时才能调用。
    pub fn pipeline_builder(&self) -> &PipelineBuilder {
        self.pipeline_builder
            .as_ref()
            .expect("Pipeline builder should exist")
    }
}

/// 按配置使用合适日志级别记录收到的消息。
fn log_received_message(message: String) {
    // 根据调试开关选择 info 或 debug。
    let log_schema = LogSchema::new(LogEntry::ConsensusObserver).message(&message);
    if LOG_MESSAGES_AT_INFO_LEVEL {
        info!(log_schema);
    } else {
        debug!(log_schema);
    }
}

/// 更新消息处理耗时指标。
fn update_message_processing_latency_metrics(
    message_received_time: Instant,
    peer_network_id: &PeerNetworkId,
    message_label: &str,
) {
    // 计算从接收到处理完成的耗时。
    let processing_duration_secs = message_received_time.elapsed().as_secs_f64();

    // 写入处理耗时指标。
    metrics::observe_value_with_label(
        &metrics::OBSERVER_MESSAGE_PROCESSING_LATENCIES,
        message_label,
        peer_network_id,
        processing_duration_secs,
    );
}

/// 更新收到 block payload 消息的指标。
fn update_metrics_for_block_payload_message(
    peer_network_id: PeerNetworkId,
    block_payload: &BlockPayload,
) {
    // 记录收到 block payload。
    let log_message = format!(
        "Received block payload: {}, from peer: {}!",
        block_payload.block(),
        peer_network_id
    );
    log_received_message(log_message);

    // 更新收到 block payload 的 round 指标。
    metrics::set_gauge_with_label(
        &metrics::OBSERVER_RECEIVED_MESSAGE_ROUNDS,
        metrics::BLOCK_PAYLOAD_LABEL,
        block_payload.round(),
    );
}

/// 更新收到 commit decision 消息的指标。
fn update_metrics_for_commit_decision_message(
    peer_network_id: PeerNetworkId,
    commit_decision: &CommitDecision,
) {
    // 记录收到 commit decision。
    let log_message = format!(
        "Received commit decision: {}, from peer: {}!",
        commit_decision.proof_block_info(),
        peer_network_id
    );
    log_received_message(log_message);

    // 更新收到 commit decision 的 round 指标。
    metrics::set_gauge_with_label(
        &metrics::OBSERVER_RECEIVED_MESSAGE_ROUNDS,
        metrics::COMMIT_DECISION_LABEL,
        commit_decision.round(),
    );
}

/// 更新 dropped block payload 消息指标。
fn update_metrics_for_dropped_block_payload_message(
    peer_network_id: PeerNetworkId,
    block_payload: &BlockPayload,
) {
    // 更新 dropped message counter。
    increment_dropped_message_counter(&peer_network_id, metrics::BLOCK_PAYLOAD_LABEL);

    // 记录 dropped block payload。
    debug!(
        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
            "Ignoring block payload message from peer: {:?}! Block epoch and round: ({}, {})",
            peer_network_id,
            block_payload.epoch(),
            block_payload.round()
        ))
    );
}

/// 更新 dropped commit decision 消息指标。
fn update_metrics_for_dropped_commit_decision_message(
    peer_network_id: PeerNetworkId,
    commit_decision: &CommitDecision,
) {
    // 更新 dropped message counter。
    increment_dropped_message_counter(&peer_network_id, metrics::COMMITTED_BLOCKS_LABEL);

    // 记录 dropped commit decision。
    debug!(
        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
            "Ignoring commit decision message from peer: {:?}! Commit epoch and round: ({}, {})",
            peer_network_id,
            commit_decision.epoch(),
            commit_decision.round()
        ))
    );
}

/// 更新 dropped ordered block 消息指标。
fn update_metrics_for_dropped_ordered_block_message(
    peer_network_id: PeerNetworkId,
    ordered_block: &OrderedBlock,
) {
    // 更新 dropped message counter。
    increment_dropped_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_LABEL);

    // 记录 dropped ordered block。
    debug!(
        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
            "Ignoring ordered block message from peer: {:?}! Block epoch and round: ({}, {})",
            peer_network_id,
            ordered_block.proof_block_info().epoch(),
            ordered_block.proof_block_info().round()
        ))
    );
}

/// 更新 dropped ordered block with window 消息指标。
fn update_metrics_for_dropped_ordered_block_with_window_message(
    peer_network_id: PeerNetworkId,
    ordered_block: &OrderedBlock,
) {
    // 更新 dropped message counter。
    increment_dropped_message_counter(&peer_network_id, metrics::ORDERED_BLOCK_WITH_WINDOW_LABEL);

    // 记录 dropped ordered block with window。
    debug!(
        LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
            "Ignoring ordered block with window message from peer: {:?}! Block epoch and round: ({}, {})",
            peer_network_id,
            ordered_block.proof_block_info().epoch(),
            ordered_block.proof_block_info().round()
        ))
    );
}

/// 更新收到 ordered block 消息的指标。
fn update_metrics_for_ordered_block_message(
    peer_network_id: PeerNetworkId,
    ordered_block: &OrderedBlock,
) {
    // 记录收到 ordered block。
    let log_message = format!(
        "Received ordered block: {}, from peer: {}!",
        ordered_block.proof_block_info(),
        peer_network_id
    );
    log_received_message(log_message);

    // 更新收到 ordered block 的 round 指标。
    metrics::set_gauge_with_label(
        &metrics::OBSERVER_RECEIVED_MESSAGE_ROUNDS,
        metrics::ORDERED_BLOCK_LABEL,
        ordered_block.proof_block_info().round(),
    );
}

/// 更新收到 ordered block with window 消息的指标。
fn update_metrics_for_ordered_block_with_window_message(
    peer_network_id: PeerNetworkId,
    ordered_block: &OrderedBlock,
) {
    // 记录收到 ordered block with window。
    let log_message = format!(
        "Received ordered block with window: {}, from peer: {}!",
        ordered_block.proof_block_info(),
        peer_network_id
    );
    log_received_message(log_message);

    // 更新收到 ordered block with window 的 round 指标。
    metrics::set_gauge_with_label(
        &metrics::OBSERVER_RECEIVED_MESSAGE_ROUNDS,
        metrics::ORDERED_BLOCK_WITH_WINDOW_LABEL,
        ordered_block.proof_block_info().round(),
    );
}

/// 为指定 peer/message 递增 dropped message counter。
fn increment_dropped_message_counter(peer_network_id: &PeerNetworkId, message_label: &str) {
    metrics::increment_counter(
        &metrics::OBSERVER_DROPPED_MESSAGES,
        message_label,
        peer_network_id,
    );
}

/// 为指定 peer/message 递增 invalid message counter。
fn increment_invalid_message_counter(peer_network_id: &PeerNetworkId, message_label: &str) {
    metrics::increment_counter(
        &metrics::OBSERVER_INVALID_MESSAGES,
        message_label,
        peer_network_id,
    );
}

/// 为指定 peer/message 递增 received message counter。
fn increment_received_message_counter(
    peer_network_id: &PeerNetworkId,
    message: &ConsensusObserverDirectSend,
) {
    metrics::increment_counter(
        &metrics::OBSERVER_RECEIVED_MESSAGES,
        message.get_label(),
        peer_network_id,
    );
}

/// 为指定 peer/message 递增 rejected message counter。
fn increment_rejected_message_counter(
    peer_network_id: &PeerNetworkId,
    message: &ConsensusObserverDirectSend,
) {
    metrics::increment_counter(
        &metrics::OBSERVER_REJECTED_MESSAGES,
        message.get_label(),
        peer_network_id,
    );
}
