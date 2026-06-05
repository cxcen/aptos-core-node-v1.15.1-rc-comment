// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! ordered block pipeline 的缓冲区和阶段调度器。
//!
//! `BufferManager` 维护 ordered/executed/signed/aggregated block 的有序链表，以及执行、签名、持久化阶段的
//! root 游标。它还处理 commit vote/proof、可靠广播、reset 和 epoch stop。reset 是与 state sync 的关键交接点：
//! 旧请求会被 abort 或等待完成，incoming block 队列会被清空，直到 `ongoing_tasks` 归零后才 ACK。

use crate::{
    block_storage::tracing::{observe_block, BlockStage},
    consensus_observer::{
        network::observer_message::ConsensusObserverMessage,
        publisher::consensus_publisher::ConsensusPublisher,
    },
    counters::{self, log_executor_error_occurred},
    monitor,
    network::{IncomingCommitRequest, NetworkSender},
    network_interface::ConsensusMsg,
    pipeline::{
        buffer::{Buffer, Cursor},
        buffer_item::BufferItem,
        commit_reliable_broadcast::{AckState, CommitMessage},
        execution_schedule_phase::ExecutionRequest,
        execution_wait_phase::{ExecutionResponse, ExecutionWaitRequest},
        persisting_phase::PersistingRequest,
        pipeline_phase::CountedRequest,
        signing_phase::{SigningRequest, SigningResponse},
    },
};
use aptos_bounded_executor::BoundedExecutor;
use aptos_config::config::ConsensusObserverConfig;
use aptos_consensus_types::{
    common::{Author, Round},
    pipeline::commit_vote::CommitVote,
    pipelined_block::PipelinedBlock,
};
use aptos_crypto::HashValue;
use aptos_executor_types::ExecutorResult;
use aptos_logger::prelude::*;
use aptos_network::protocols::{rpc::error::RpcError, wire::handshake::v1::ProtocolId};
use aptos_reliable_broadcast::{DropGuard, ReliableBroadcast};
use aptos_time_service::TimeService;
use aptos_types::{
    account_address::AccountAddress, epoch_state::EpochState, ledger_info::LedgerInfoWithSignatures,
};
use bytes::Bytes;
use fail::fail_point;
use futures::{
    channel::{
        mpsc::{unbounded, UnboundedReceiver, UnboundedSender},
        oneshot,
    },
    future::{AbortHandle, Abortable},
    FutureExt, SinkExt, StreamExt,
};
use once_cell::sync::OnceCell;
use std::{
    collections::{BTreeMap, HashMap},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc,
    },
};
use tokio::time::{Duration, Instant};
use tokio_retry::strategy::ExponentialBackoff;

pub const COMMIT_VOTE_BROADCAST_INTERVAL_MS: u64 = 1500;
pub const COMMIT_VOTE_REBROADCAST_INTERVAL_MS: u64 = 30000;
pub const LOOP_INTERVAL_MS: u64 = 1500;

#[derive(Debug, Default)]
pub struct ResetAck {}

pub enum ResetSignal {
    Stop,
    TargetRound(u64),
}

pub struct ResetRequest {
    pub tx: oneshot::Sender<ResetAck>,
    pub signal: ResetSignal,
}

#[derive(Clone)]
pub struct OrderedBlocks {
    pub ordered_blocks: Vec<Arc<PipelinedBlock>>,
    pub ordered_proof: LedgerInfoWithSignatures,
}

impl OrderedBlocks {
    pub fn latest_round(&self) -> Round {
        self.ordered_blocks
            .last()
            .expect("OrderedBlocks empty.")
            .round()
    }
}

pub type BufferItemRootType = Cursor;
pub type Sender<T> = UnboundedSender<T>;
pub type Receiver<T> = UnboundedReceiver<T>;

pub fn create_channel<T>() -> (Sender<T>, Receiver<T>) {
    unbounded::<T>()
}

/// 管理 ordered block 状态并驱动执行、签名和持久化阶段。
///
/// buffer 中的元素按 round 顺序推进，状态从 `Ordered` 到 `Executed`、`Signed`、`Aggregated`。
/// root 游标指向第一个尚未完成相应阶段的元素；commit proof 到达后可以跳过签名聚合直接推进 head。
pub struct BufferManager {
    author: Author,

    buffer: Buffer<BufferItem>,

    // root 指向第一个“尚未处理”的元素。
    // `None` 表示当前没有可处理元素：要么全部完成，要么前置阶段还没有产出可推进项。
    execution_root: BufferItemRootType,
    execution_schedule_phase_tx: Sender<CountedRequest<ExecutionRequest>>,
    execution_schedule_phase_rx: Receiver<ExecutionWaitRequest>,
    execution_wait_phase_tx: Sender<CountedRequest<ExecutionWaitRequest>>,
    execution_wait_phase_rx: Receiver<ExecutionResponse>,

    signing_root: BufferItemRootType,
    signing_phase_tx: Sender<CountedRequest<SigningRequest>>,
    signing_phase_rx: Receiver<SigningResponse>,

    commit_msg_tx: Arc<NetworkSender>,
    reliable_broadcast: ReliableBroadcast<CommitMessage, ExponentialBackoff>,
    commit_proof_rb_handle: Option<DropGuard>,

    // 从网络收到的 commit vote/proof 消息接收端；启动后被验证任务 take 走。
    commit_msg_rx: Option<
        aptos_channels::aptos_channel::Receiver<
            AccountAddress,
            (AccountAddress, IncomingCommitRequest),
        >,
    >,

    persisting_phase_tx: Sender<CountedRequest<PersistingRequest>>,
    persisting_phase_rx: Receiver<ExecutorResult<Round>>,

    block_rx: UnboundedReceiver<OrderedBlocks>,
    reset_rx: UnboundedReceiver<ResetRequest>,

    stop: bool,

    epoch_state: Arc<EpochState>,

    ongoing_tasks: Arc<AtomicU64>,
    // proposal generator 不再感知 reconfiguration，因此 suffix blocks 的 timestamp 可能不同于 reconfig block。
    // 但 suffix block 不执行交易，链上 state timestamp 不会继续更新；为维持 `block.timestamp == state.timestamp`
    // 不变量，需要把 suffix block 的 block info timestamp 改为 reconfig block 的 timestamp。
    // 例如执行链为 b1 <- b2 <- r <- b4 <- b5，timestamp 为 t1..t5，则把 b5 的 timestamp 替换为 r 的 t3。
    end_epoch_timestamp: OnceCell<u64>,
    previous_commit_time: Instant,
    reset_flag: Arc<AtomicBool>,
    bounded_executor: BoundedExecutor,
    order_vote_enabled: bool,
    back_pressure_enabled: bool,
    highest_committed_round: Round,
    latest_round: Round,

    // 下游 observer 发布器；observer 模式下本地不需要再广播 commit vote。
    consensus_observer_config: ConsensusObserverConfig,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,

    pending_commit_proofs: BTreeMap<Round, LedgerInfoWithSignatures>,

    max_pending_rounds_in_commit_vote_cache: u64,
    // 如果收到的 commit vote 对应 block 尚未进入 buffer，则先缓存。
    // 最多缓存未来 `max_pending_rounds_in_commit_vote_cache` 个 round，避免恶意远未来 vote 占用内存。
    pending_commit_votes: BTreeMap<Round, HashMap<AccountAddress, CommitVote>>,
    // 发送到 persisting phase 时会从 buffer 弹出元素，因为回调不可 clone；但 reset 仍需要等待这些 block 的
    // commit_ledger 完成，因此这里保留 pending block 引用。
    pending_commit_blocks: BTreeMap<Round, Arc<PipelinedBlock>>,
}

impl BufferManager {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        author: Author,
        execution_schedule_phase_tx: Sender<CountedRequest<ExecutionRequest>>,
        execution_schedule_phase_rx: Receiver<ExecutionWaitRequest>,
        execution_wait_phase_tx: Sender<CountedRequest<ExecutionWaitRequest>>,
        execution_wait_phase_rx: Receiver<ExecutionResponse>,
        signing_phase_tx: Sender<CountedRequest<SigningRequest>>,
        signing_phase_rx: Receiver<SigningResponse>,
        commit_msg_tx: Arc<NetworkSender>,
        commit_msg_rx: aptos_channels::aptos_channel::Receiver<
            AccountAddress,
            (AccountAddress, IncomingCommitRequest),
        >,
        persisting_phase_tx: Sender<CountedRequest<PersistingRequest>>,
        persisting_phase_rx: Receiver<ExecutorResult<Round>>,
        block_rx: UnboundedReceiver<OrderedBlocks>,
        reset_rx: UnboundedReceiver<ResetRequest>,
        epoch_state: Arc<EpochState>,
        ongoing_tasks: Arc<AtomicU64>,
        reset_flag: Arc<AtomicBool>,
        executor: BoundedExecutor,
        order_vote_enabled: bool,
        back_pressure_enabled: bool,
        highest_committed_round: Round,
        consensus_observer_config: ConsensusObserverConfig,
        consensus_publisher: Option<Arc<ConsensusPublisher>>,
        max_pending_rounds_in_commit_vote_cache: u64,
    ) -> Self {
        let buffer = Buffer::<BufferItem>::new();

        let rb_backoff_policy = ExponentialBackoff::from_millis(2)
            .factor(50)
            .max_delay(Duration::from_secs(5));

        Self {
            author,

            buffer,

            execution_root: None,
            execution_schedule_phase_tx,
            execution_schedule_phase_rx,
            execution_wait_phase_tx,
            execution_wait_phase_rx,

            signing_root: None,
            signing_phase_tx,
            signing_phase_rx,

            reliable_broadcast: ReliableBroadcast::new(
                "buffer_manager",
                author,
                epoch_state.verifier.get_ordered_account_addresses(),
                commit_msg_tx.clone(),
                rb_backoff_policy,
                TimeService::real(),
                Duration::from_millis(COMMIT_VOTE_BROADCAST_INTERVAL_MS),
                executor.clone(),
            ),
            commit_proof_rb_handle: None,
            commit_msg_tx,
            commit_msg_rx: Some(commit_msg_rx),

            persisting_phase_tx,
            persisting_phase_rx,

            block_rx,
            reset_rx,

            stop: false,

            epoch_state,
            ongoing_tasks,
            end_epoch_timestamp: OnceCell::new(),
            previous_commit_time: Instant::now(),
            reset_flag,
            bounded_executor: executor,
            order_vote_enabled,
            back_pressure_enabled,
            highest_committed_round,
            latest_round: highest_committed_round,
            consensus_observer_config,
            consensus_publisher,

            pending_commit_proofs: BTreeMap::new(),

            max_pending_rounds_in_commit_vote_cache,
            pending_commit_votes: BTreeMap::new(),
            pending_commit_blocks: BTreeMap::new(),
        }
    }

    fn do_reliable_broadcast(&self, message: CommitMessage) -> Option<DropGuard> {
        // consensus observer 模式不参与投票广播。
        if self.consensus_observer_config.observer_enabled {
            return None;
        }

        // 普通 validator 模式启动 reliable broadcast，并返回 drop guard 供后续取消重播任务。
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        let task = self.reliable_broadcast.broadcast(
            message,
            AckState::new(
                self.epoch_state
                    .verifier
                    .get_ordered_account_addresses_iter(),
            ),
        );
        tokio::spawn(Abortable::new(task, abort_registration));
        Some(DropGuard::new(abort_handle))
    }

    fn create_new_request<Request>(&self, req: Request) -> CountedRequest<Request> {
        CountedRequest::new(req, self.ongoing_tasks.clone())
    }

    fn spawn_retry_request<T: Send + 'static>(
        mut sender: Sender<T>,
        request: T,
        duration: Duration,
    ) {
        counters::BUFFER_MANAGER_RETRY_COUNT.inc();
        spawn_named!("retry request", async move {
            tokio::time::sleep(duration).await;
            sender
                .send(request)
                .await
                .expect("Failed to send retry request");
        });
    }

    fn try_add_pending_commit_proof(&mut self, commit_proof: LedgerInfoWithSignatures) -> bool {
        const MAX_PENDING_COMMIT_PROOFS: usize = 100;

        let round = commit_proof.commit_info().round();
        let block_id = commit_proof.commit_info().id();
        if self.highest_committed_round < round {
            info!(
                round = round,
                block_id = block_id,
                "Added pending commit proof."
            );
            self.pending_commit_proofs.insert(round, commit_proof);
            if self.pending_commit_proofs.len() == MAX_PENDING_COMMIT_PROOFS {
                let _ = self.pending_commit_proofs.pop_first();
            }
            true
        } else {
            debug!(
                round = round,
                highest_committed_round = self.highest_committed_round,
                block_id = block_id,
                "Commit proof too old, ignored."
            );
            false
        }
    }

    fn try_add_pending_commit_vote(&mut self, vote: CommitVote) -> bool {
        let block_id = vote.commit_info().id();
        let round = vote.commit_info().round();

        // 已提交到该 round 时无需缓存 commit vote；后续收到也只需要 ACK。
        if round <= self.highest_committed_round {
            true
        } else
        // 只缓存未来有限窗口内的 vote，防止远未来 round 消息造成无界缓存。
        if round > self.highest_committed_round
            && self.highest_committed_round + self.max_pending_rounds_in_commit_vote_cache > round
        {
            self.pending_commit_votes
                .entry(round)
                .or_default()
                .insert(vote.author(), vote);
            true
        } else {
            debug!(
                round = round,
                highest_committed_round = self.highest_committed_round,
                block_id = block_id,
                "Received a commit vote not in the next 100 rounds, ignored."
            );
            false
        }
    }

    fn drain_pending_commit_proof_till(
        &mut self,
        round: Round,
    ) -> Option<LedgerInfoWithSignatures> {
        // 以 `round` 为边界切分 pending commit proof。
        let mut remainder = self.pending_commit_proofs.split_off(&(round + 1));

        // 保留大于 `round` 的后半部分，较旧 proof 会从 pending 集合移除。
        std::mem::swap(&mut self.pending_commit_proofs, &mut remainder);
        let mut to_remove = remainder;

        // 返回被移除前缀中 round 最大的 commit proof，用于推进当前 buffer item。
        to_remove
            .pop_last()
            .map(|(_round, commit_proof)| commit_proof)
    }

    /// 处理新到达的 ordered blocks。
    ///
    /// 函数把 blocks 推入 buffer，同时立即向 execution schedule phase 发送请求。若之前缓存过同 round 的 commit
    /// vote，会把匹配当前 block id 的 vote 带入 `BufferItem`。
    async fn process_ordered_blocks(&mut self, ordered_blocks: OrderedBlocks) {
        let OrderedBlocks {
            ordered_blocks,
            ordered_proof,
        } = ordered_blocks;

        info!(
            "Receive {} ordered block ends with [epoch: {}, round: {}, id: {}], the queue size is {}",
            ordered_blocks.len(),
            ordered_proof.commit_info().epoch(),
            ordered_proof.commit_info().round(),
            ordered_proof.commit_info().id(),
            self.buffer.len() + 1,
        );

        // 记录 `BlockOrdered` 阶段。`BlockProposed` 和 `register_block` 已在
        // `round_manager::process_proposal` 中、执行开始前完成。
        {
            let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
            if store.is_enabled() {
                for block in &ordered_blocks {
                    store.record_block_stage(
                        &block.id(),
                        aptos_transaction_tracing::types::TransactionStage::BlockOrdered,
                    );
                }
            }
        }

        let request = self.create_new_request(ExecutionRequest {
            ordered_blocks: ordered_blocks.clone(),
        });
        self.execution_schedule_phase_tx
            .send(request)
            .await
            .expect("Failed to send execution schedule request");

        let mut unverified_votes = HashMap::new();
        if let Some(block) = ordered_blocks.last() {
            if let Some(votes) = self.pending_commit_votes.remove(&block.round()) {
                for (_, vote) in votes {
                    if vote.commit_info().id() == block.id() {
                        unverified_votes.insert(vote.author(), vote);
                    }
                }
            }
        }
        let item = BufferItem::new_ordered(ordered_blocks, ordered_proof, unverified_votes);
        self.buffer.push_back(item);
    }

    /// 将 execution root 推进到第一个尚未执行的 `Ordered` 元素。
    ///
    /// 如果没有可执行元素则设为 `None`。若 root 没有变化，说明同一 block 仍需等待/重试，返回其 block id。
    fn advance_execution_root(&mut self) -> Option<HashValue> {
        let cursor = self.execution_root;
        self.execution_root = self
            .buffer
            .find_elem_from(cursor.or_else(|| *self.buffer.head_cursor()), |item| {
                item.is_ordered()
            });
        if self.execution_root.is_some() && cursor == self.execution_root {
            // root 未前进，调用方需要安排重试，避免执行阶段响应丢失后停滞。
            self.execution_root
        } else {
            sample!(
                SampleRate::Frequency(2),
                info!(
                    "Advance execution root from {:?} to {:?}",
                    cursor, self.execution_root
                )
            );
            // root 成功前进时无需额外发送 wait 请求：execution wait phase 由 schedule phase 的响应驱动，
            // schedule phase 在 ordered blocks 到达时已经收到请求。
            None
        }
    }

    /// 将 signing root 推进到第一个尚未签名的 `Executed` 元素，并发送签名请求。
    ///
    /// 如果没有可签名元素则设为 `None`；root 未变化时通过延迟重试避免同一请求丢失导致停滞。
    async fn advance_signing_root(&mut self) {
        let cursor = self.signing_root;
        self.signing_root = self
            .buffer
            .find_elem_from(cursor.or_else(|| *self.buffer.head_cursor()), |item| {
                item.is_executed()
            });
        sample!(
            SampleRate::Frequency(2),
            info!(
                "Advance signing root from {:?} to {:?}",
                cursor, self.signing_root
            )
        );
        if self.signing_root.is_some() {
            let item = self.buffer.get(&self.signing_root);
            let executed_item = item.unwrap_executed_ref();
            let request = self.create_new_request(SigningRequest {
                ordered_ledger_info: executed_item.ordered_proof.clone(),
                commit_ledger_info: executed_item.partial_commit_proof.data().clone(),
                blocks: executed_item.executed_blocks.clone(),
            });
            if cursor == self.signing_root {
                let sender = self.signing_phase_tx.clone();
                Self::spawn_retry_request(sender, request, Duration::from_millis(100));
            } else {
                self.signing_phase_tx
                    .send(request)
                    .await
                    .expect("Failed to send signing request");
            }
        }
    }

    /// 弹出直到 `target_block_id` 为止的 buffer 前缀，并发送持久化请求。
    ///
    /// 被弹出的 blocks 会进入 `pending_commit_blocks`，用于 reset 时等待 commit ledger 完成。达到 commit proof
    /// 的目标 block 后，函数向 persisting phase 转移 blocks 和 ledger info 的所有权。
    async fn advance_head(&mut self, target_block_id: HashValue) {
        let mut blocks_to_persist: Vec<Arc<PipelinedBlock>> = vec![];

        while let Some(item) = self.buffer.pop_front() {
            blocks_to_persist.extend(item.get_blocks().clone());
            if self.signing_root == Some(item.block_id()) {
                self.signing_root = None;
            }
            if self.execution_root == Some(item.block_id()) {
                self.execution_root = None;
            }
            if item.block_id() == target_block_id {
                let aggregated_item = item.unwrap_aggregated();
                let block = aggregated_item
                    .executed_blocks
                    .last()
                    .expect("executed_blocks should be not empty")
                    .block();
                observe_block(block.timestamp_usecs(), BlockStage::COMMIT_CERTIFIED);
                // 记录 `Certified` tracing 阶段；使用 block_txns 映射，不重新遍历 payload。
                if aptos_transaction_tracing::store::TransactionTraceStore::global().is_enabled() {
                    let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
                    for eb in &aggregated_item.executed_blocks {
                        store.record_block_stage(
                            &eb.id(),
                            aptos_transaction_tracing::types::TransactionStage::Certified,
                        );
                    }
                }
                // 所有 validator 已直接向彼此广播 commit vote，因此 proposer 不需要再额外广播 commit decision。
                let commit_proof = aggregated_item.commit_proof.clone();
                if let Some(consensus_publisher) = &self.consensus_publisher {
                    let message =
                        ConsensusObserverMessage::new_commit_decision_message(commit_proof.clone());
                    consensus_publisher.publish_message(message);
                }
                for block in &blocks_to_persist {
                    self.pending_commit_blocks
                        .insert(block.round(), block.clone());
                }
                self.persisting_phase_tx
                    .send(self.create_new_request(PersistingRequest {
                        blocks: blocks_to_persist,
                        commit_ledger_info: aggregated_item.commit_proof,
                    }))
                    .await
                    .expect("Failed to send persist request");
                if commit_proof.ledger_info().ends_epoch() {
                    // epoch 结束后立即 reset，避免继续执行后续 block；在该持久化请求之后继续执行会遇到 `BlockNotFound`。
                    self.reset().await;
                }
                info!("Advance head to {:?}", self.buffer.head_cursor());
                self.previous_commit_time = Instant::now();
                return;
            }
        }
        unreachable!("Aggregated item not found in the list");
    }

    /// reset buffer manager 内所有请求，避免与 state sync 发生竞态。
    ///
    /// 内部阶段请求通过 `ongoing_tasks` 计数管理；incoming ordered blocks 队列会被 drain，在 reset ACK 返回前不应再有
    /// 新 block 进入旧 pipeline。
    async fn reset(&mut self) {
        while let Some((_, block)) = self.pending_commit_blocks.pop_first() {
            // 这些 block 已经进入持久化路径，不再依赖 buffer 中其他项，应允许其完成 `commit_ledger`。
            // 强制 abort 可能在 epoch 边界制造错误。
            block.wait_for_commit_ledger().await;
        }
        while let Some(item) = self.buffer.pop_front() {
            for b in item.get_blocks() {
                if let Some(futs) = b.abort_pipeline() {
                    futs.wait_until_finishes().await;
                }
            }
        }
        self.buffer = Buffer::new();
        self.execution_root = None;
        self.signing_root = None;
        self.previous_commit_time = Instant::now();
        self.commit_proof_rb_handle.take();
        // 清空尚未进入 buffer 的 ordered blocks 队列，并 abort 其 pipeline futures。
        while let Ok(Some(blocks)) = self.block_rx.try_next() {
            for b in blocks.ordered_blocks {
                if let Some(futs) = b.abort_pipeline() {
                    futs.wait_until_finishes().await;
                }
            }
        }
        // 等待所有阶段任务退出后再 ACK reset；`SeqCst` 与 `TaskGuard` 配合，提供保守的关闭观察顺序。
        while self.ongoing_tasks.load(Ordering::SeqCst) > 0 {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// 处理外部 reset/stop 请求。
    ///
    /// `Stop` 会在 reset 完成后结束主循环；`TargetRound` 会更新 committed round 并丢弃不再需要的 pending proof。
    async fn process_reset_request(&mut self, request: ResetRequest) {
        let ResetRequest { tx, signal } = request;
        info!("Receive reset");

        match signal {
            ResetSignal::Stop => self.stop = true,
            ResetSignal::TargetRound(round) => {
                self.highest_committed_round = round;
                self.latest_round = round;

                let _ = self.drain_pending_commit_proof_till(round);
            },
        }

        self.reset().await;
        let _ = tx.send(ResetAck::default());
        info!("Reset finishes");
    }

    async fn process_execution_schedule_response(&mut self, response: ExecutionWaitRequest) {
        // schedule phase 的输出直接转发给 execution wait phase。
        let request = self.create_new_request(response);
        self.execution_wait_phase_tx
            .send(request)
            .await
            .expect("Failed to send execution wait request.");
    }

    /// 处理执行响应，成功时把对应 buffer item 推进为 `Executed`。
    ///
    /// 响应可能在 reset 或 head 聚合后才到达；找不到对应 item 时直接丢弃，避免旧结果污染新 pipeline。
    #[allow(clippy::unwrap_used)]
    async fn process_execution_response(&mut self, response: ExecutionResponse) {
        let ExecutionResponse { block_id, inner } = response;
        // 查找对应 item；reset 或聚合推进 head 后，该 item 可能已经不存在。
        let current_cursor = self.buffer.find_elem_by_key(self.execution_root, block_id);
        if current_cursor.is_none() {
            return;
        }

        let executed_blocks = match inner {
            Ok(result) => result,
            Err(e) => {
                log_executor_error_occurred(
                    e,
                    &counters::BUFFER_MANAGER_RECEIVED_EXECUTOR_ERROR_COUNT,
                    block_id,
                );
                return;
            },
        };
        info!(
            "Receive executed response {}",
            executed_blocks.last().unwrap().block_info()
        );
        let current_item = self.buffer.get(&current_cursor);

        if current_item.block_id() != block_id {
            error!(
                block_id = block_id,
                expected_block_id = current_item.block_id(),
                "Received result for unexpected block id. Ignoring."
            );
            return;
        }

        // 处理 reconfiguration timestamp 对齐。
        // epoch end timestamp 设置为第一个触发 reconfiguration 的 block 时间戳；一旦设置，后续 suffix block 的
        // commit info 都使用该 timestamp。
        if self.end_epoch_timestamp.get().is_none() {
            let maybe_reconfig_timestamp = executed_blocks
                .iter()
                .find(|b| b.block_info().has_reconfiguration())
                .map(|b| b.timestamp_usecs());
            if let Some(timestamp) = maybe_reconfig_timestamp {
                debug!("Reconfig happens, set epoch end timestamp to {}", timestamp);
                self.end_epoch_timestamp
                    .set(timestamp)
                    .expect("epoch end timestamp should only be set once");
            }
        }

        let item = self.buffer.take(&current_cursor);
        let round = item.round();
        let mut new_item = item.advance_to_executed_or_aggregated(
            executed_blocks,
            &self.epoch_state.verifier,
            self.end_epoch_timestamp.get().cloned(),
            self.order_vote_enabled,
        );
        if let Some(commit_proof) = self.drain_pending_commit_proof_till(round) {
            if !new_item.is_aggregated()
                && commit_proof.ledger_info().commit_info().id() == block_id
            {
                new_item = new_item.try_advance_to_aggregated_with_ledger_info(commit_proof)
            }
        }

        let aggregated = new_item.is_aggregated();
        self.buffer.set(&current_cursor, new_item);
        if aggregated {
            self.advance_head(block_id).await;
        }
    }

    fn generate_commit_message(commit_vote: CommitVote) -> CommitMessage {
        fail_point!("consensus::create_invalid_commit_vote", |_| {
            CommitMessage::Vote(CommitVote::new_with_signature(
                commit_vote.author(),
                commit_vote.ledger_info().clone(),
                aptos_crypto::bls12381::Signature::dummy_signature(),
            ))
        });
        CommitMessage::Vote(commit_vote)
    }

    /// 处理签名响应，成功时把 item 推进为 `Signed` 并广播 commit vote。
    ///
    /// 签名响应可能晚于 reset/聚合到达；只有仍处于 `Executed` 的 item 才会被推进。
    async fn process_signing_response(&mut self, response: SigningResponse) {
        let SigningResponse {
            signature_result,
            commit_ledger_info,
        } = response;
        let signature = match signature_result {
            Ok(sig) => sig,
            Err(e) => {
                error!("Signing failed {:?}", e);
                return;
            },
        };
        info!(
            "Receive signing response {}",
            commit_ledger_info.commit_info()
        );
        // 查找对应 item；reset 或聚合推进后可能已经不存在。
        let current_cursor = self
            .buffer
            .find_elem_by_key(self.signing_root, commit_ledger_info.commit_info().id());
        if current_cursor.is_some() {
            let item = self.buffer.take(&current_cursor);
            // 可能已经对该 item 签过名；只有仍是 `Executed` 状态时才推进。
            if item.is_executed() {
                // 找到可推进的 buffer item，并启动 commit vote reliable broadcast。
                let mut signed_item = item.advance_to_signed(self.author, signature);
                let signed_item_mut = signed_item.unwrap_signed_mut();
                let commit_vote = signed_item_mut.commit_vote.clone();
                let commit_vote = Self::generate_commit_message(commit_vote);
                signed_item_mut.rb_handle = self
                    .do_reliable_broadcast(commit_vote)
                    .map(|handle| (Instant::now(), handle));
                self.buffer.set(&current_cursor, signed_item);
            } else {
                self.buffer.set(&current_cursor, item);
            }
        }
    }

    /// 处理 commit vote / commit decision 消息。
    ///
    /// 函数会扫描 buffer 查找匹配 block info 的 item；找到后尝试聚合签名并推进为 `Aggregated`。
    /// 找不到时会按 round 缓存有限窗口内的 vote/proof。
    fn process_commit_message(&mut self, commit_msg: IncomingCommitRequest) -> Option<HashValue> {
        let IncomingCommitRequest {
            req,
            protocol,
            response_sender,
        } = commit_msg;
        match req {
            CommitMessage::Vote(vote) => {
                // 查找 commit vote 对应的 buffer item。
                let author = vote.author();
                let commit_info = vote.commit_info().clone();
                debug!("Receive commit vote {} from {}", commit_info, author);
                let target_block_id = vote.commit_info().id();
                let current_cursor = self
                    .buffer
                    .find_elem_by_key(*self.buffer.head_cursor(), target_block_id);
                if current_cursor.is_some() {
                    let mut item = self.buffer.take(&current_cursor);
                    let new_item = match item.add_signature_if_matched(vote) {
                        Ok(()) => {
                            let response =
                                ConsensusMsg::CommitMessage(Box::new(CommitMessage::Ack(())));
                            if let Ok(bytes) = protocol.to_bytes(&response) {
                                let _ = response_sender.send(Ok(bytes.into()));
                            }
                            item.try_advance_to_aggregated(&self.epoch_state.verifier)
                        },
                        Err(e) => {
                            error!(
                                error = ?e,
                                author = author,
                                commit_info = commit_info,
                                "Failed to add commit vote",
                            );
                            reply_nack(protocol, response_sender);
                            item
                        },
                    };
                    self.buffer.set(&current_cursor, new_item);
                    if self.buffer.get(&current_cursor).is_aggregated() {
                        return Some(target_block_id);
                    } else {
                        return None;
                    }
                } else if self.try_add_pending_commit_vote(vote) {
                    reply_ack(protocol, response_sender);
                } else {
                    reply_nack(protocol, response_sender); // TODO: `send_commit_vote()` 不关心响应，该路径应改为 direct send 而不是 RPC。
                }
            },
            CommitMessage::Decision(commit_proof) => {
                let target_block_id = commit_proof.ledger_info().commit_info().id();
                info!(
                    "Receive commit decision {}",
                    commit_proof.ledger_info().commit_info()
                );
                let cursor = self
                    .buffer
                    .find_elem_by_key(*self.buffer.head_cursor(), target_block_id);
                if cursor.is_some() {
                    let item = self.buffer.take(&cursor);
                    let new_item = item.try_advance_to_aggregated_with_ledger_info(
                        commit_proof.ledger_info().clone(),
                    );
                    let aggregated = new_item.is_aggregated();
                    self.buffer.set(&cursor, new_item);

                    reply_ack(protocol, response_sender);
                    if aggregated {
                        return Some(target_block_id);
                    }
                } else if self.try_add_pending_commit_proof(commit_proof.into_inner()) {
                    reply_ack(protocol, response_sender);
                } else {
                    reply_nack(protocol, response_sender); // TODO: `send_commit_proof()` 不关心响应，该路径应改为 direct send 而不是 RPC。
                }
            },
            CommitMessage::Ack(_) => {
                // ACK 理论上应在 verify 阶段被过滤；到达这里说明上游过滤异常，记录错误。
                error!("Unexpected ack message");
            },
            CommitMessage::Nack => {
                error!("Unexpected NACK message");
            },
        }
        None
    }

    /// 必要时重新广播从 head 到 signing root 之前的 signed items。
    ///
    /// signing root 之后仍可能存在 signed item，但它们不属于当前重播窗口。commit vote 不持久化，节点崩溃后可能丢失
    /// 已 ACK 的 vote，因此会周期性重新发起 reliable broadcast。
    async fn rebroadcast_commit_votes_if_needed(&mut self) {
        if self.previous_commit_time.elapsed()
            < Duration::from_millis(COMMIT_VOTE_BROADCAST_INTERVAL_MS)
        {
            return;
        }
        let mut cursor = *self.buffer.head_cursor();
        let mut count = 0;
        while cursor.is_some() {
            {
                let mut item = self.buffer.take(&cursor);
                if !item.is_signed() {
                    self.buffer.set(&cursor, item);
                    break;
                }
                let signed_item = item.unwrap_signed_mut();
                let re_broadcast = match &signed_item.rb_handle {
                    None => true,
                    // commit vote 不持久化；节点即使已经 ACK，崩溃后也可能丢失 vote，因此 30s 后重新发起广播。
                    Some((start_time, _)) => {
                        start_time.elapsed()
                            >= Duration::from_millis(COMMIT_VOTE_REBROADCAST_INTERVAL_MS)
                    },
                };
                if re_broadcast {
                    let commit_vote = CommitMessage::Vote(signed_item.commit_vote.clone());
                    signed_item.rb_handle = self
                        .do_reliable_broadcast(commit_vote)
                        .map(|handle| (Instant::now(), handle));
                    count += 1;
                }
                self.buffer.set(&cursor, item);
            }
            cursor = self.buffer.get_next(&cursor);
        }
        if count > 0 {
            info!("Start reliable broadcast {} commit votes", count);
        }
    }

    fn update_buffer_manager_metrics(&self) {
        let mut cursor = *self.buffer.head_cursor();
        let mut pending_ordered = 0;
        let mut pending_executed = 0;
        let mut pending_signed = 0;
        let mut pending_aggregated = 0;

        while cursor.is_some() {
            match self.buffer.get(&cursor) {
                BufferItem::Ordered(_) => {
                    pending_ordered += 1;
                },
                BufferItem::Executed(_) => {
                    pending_executed += 1;
                },
                BufferItem::Signed(_) => {
                    pending_signed += 1;
                },
                BufferItem::Aggregated(_) => {
                    pending_aggregated += 1;
                },
            }
            cursor = self.buffer.get_next(&cursor);
        }

        counters::NUM_BLOCKS_IN_PIPELINE
            .with_label_values(&["ordered"])
            .set(pending_ordered as i64);
        counters::NUM_BLOCKS_IN_PIPELINE
            .with_label_values(&["executed"])
            .set(pending_executed as i64);
        counters::NUM_BLOCKS_IN_PIPELINE
            .with_label_values(&["signed"])
            .set(pending_signed as i64);
        counters::NUM_BLOCKS_IN_PIPELINE
            .with_label_values(&["aggregated"])
            .set(pending_aggregated as i64);
    }

    fn need_back_pressure(&self) -> bool {
        const MAX_BACKLOG: Round = 20;

        self.back_pressure_enabled && self.highest_committed_round + MAX_BACKLOG < self.latest_round
    }

    pub async fn start(mut self) {
        info!("Buffer manager starts.");
        let (verified_commit_msg_tx, mut verified_commit_msg_rx) = create_channel();
        let mut interval = tokio::time::interval(Duration::from_millis(LOOP_INTERVAL_MS));
        let mut commit_msg_rx = self.commit_msg_rx.take().expect("commit msg rx must exist");
        let epoch_state = self.epoch_state.clone();
        let bounded_executor = self.bounded_executor.clone();
        spawn_named!("buffer manager verification", async move {
            while let Some((sender, commit_msg)) = commit_msg_rx.next().await {
                let tx = verified_commit_msg_tx.clone();
                let epoch_state_clone = epoch_state.clone();
                bounded_executor
                    .spawn_blocking(move || {
                        match commit_msg.req.verify(sender, &epoch_state_clone.verifier) {
                            Ok(_) => {
                                let _ = tx.unbounded_send(commit_msg);
                            },
                            Err(e) => warn!("Invalid commit message: {}", e),
                        }
                    })
                    .await;
            }
        });
        while !self.stop {
            // 推进 root 会触发向 pipeline 阶段发送请求；select 的各分支负责在响应到达后继续推进后续 root。
            ::tokio::select! {
                Some(blocks) = self.block_rx.next(), if !self.need_back_pressure() => {
                    self.latest_round = blocks.latest_round();
                    monitor!("buffer_manager_process_ordered", {
                    self.process_ordered_blocks(blocks).await;
                    if self.execution_root.is_none() {
                        self.advance_execution_root();
                    }});
                },
                Some(reset_event) = self.reset_rx.next() => {
                    monitor!("buffer_manager_process_reset",
                    self.process_reset_request(reset_event).await);
                },
                Some(response) = self.execution_schedule_phase_rx.next() => {
                    monitor!("buffer_manager_process_execution_schedule_response", {
                    self.process_execution_schedule_response(response).await;
                })},
                Some(response) = self.execution_wait_phase_rx.next() => {
                    monitor!("buffer_manager_process_execution_wait_response", {
                    self.process_execution_response(response).await;
                    self.advance_execution_root();
                    if self.signing_root.is_none() {
                        self.advance_signing_root().await;
                    }});
                },
                Some(response) = self.signing_phase_rx.next() => {
                    monitor!("buffer_manager_process_signing_response", {
                    self.process_signing_response(response).await;
                    self.advance_signing_root().await
                    })
                },
                Some(Ok(round)) = self.persisting_phase_rx.next() => {
                    // 持久化完成后推进 committed round，并裁剪 backpressure 计算依赖的 pending 状态。
                    self.pending_commit_votes = self.pending_commit_votes.split_off(&(round + 1));
                    self.highest_committed_round = round;
                    self.pending_commit_blocks = self.pending_commit_blocks.split_off(&(round + 1));
                },
                Some(rpc_request) = verified_commit_msg_rx.next() => {
                    monitor!("buffer_manager_process_commit_message",
                    if let Some(aggregated_block_id) = self.process_commit_message(rpc_request) {
                        self.advance_head(aggregated_block_id).await;
                        if self.execution_root.is_none() {
                            self.advance_execution_root();
                        }
                        if self.signing_root.is_none() {
                            self.advance_signing_root().await;
                        }
                    });
                }
                _ = interval.tick().fuse() => {
                    monitor!("buffer_manager_process_interval_tick", {
                    self.update_buffer_manager_metrics();
                    self.rebroadcast_commit_votes_if_needed().await
                    });
                },
                // 不需要 else 分支，因为 `interval.tick()` 始终可用。
            }
        }
        info!("Buffer manager stops.");
    }
}

fn reply_ack(protocol: ProtocolId, response_sender: oneshot::Sender<Result<Bytes, RpcError>>) {
    reply_commit_msg(protocol, response_sender, CommitMessage::Ack(()))
}

fn reply_nack(protocol: ProtocolId, response_sender: oneshot::Sender<Result<Bytes, RpcError>>) {
    reply_commit_msg(protocol, response_sender, CommitMessage::Nack)
}

fn reply_commit_msg(
    protocol: ProtocolId,
    response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
    msg: CommitMessage,
) {
    let response = ConsensusMsg::CommitMessage(Box::new(msg));
    if let Ok(bytes) = protocol.to_bytes(&response) {
        let _ = response_sender.send(Ok(bytes.into()));
    }
}
