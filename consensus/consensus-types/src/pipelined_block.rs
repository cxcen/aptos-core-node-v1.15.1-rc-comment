// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block::Block,
    common::{Payload, Round},
    order_vote_proposal::OrderVoteProposal,
    pipeline::commit_vote::CommitVote,
    quorum_cert::QuorumCert,
    vote_proposal::VoteProposal,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use anyhow::Error;
use aptos_crypto::hash::{HashValue, ACCUMULATOR_PLACEHOLDER_HASH};
use aptos_executor_types::{
    state_compute_result::StateComputeResult, ExecutorError, ExecutorResult,
};
use aptos_infallible::Mutex;
use aptos_logger::{error, info, warn};
use aptos_types::{
    block_info::BlockInfo,
    contract_event::ContractEvent,
    decryption::BlockTxnDecryptionKey,
    ledger_info::LedgerInfoWithSignatures,
    randomness::Randomness,
    secret_sharing::{SecretShare, SecretSharedKey},
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, SignedTransaction,
        TransactionStatus,
    },
    validator_txn::ValidatorTransaction,
};
use derivative::Derivative;
use futures::future::{join5, BoxFuture, Shared};
use once_cell::sync::OnceCell;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{
    fmt::{Debug, Display, Formatter},
    sync::{Arc, Weak},
    time::{Duration, Instant},
};
use tokio::{
    sync::oneshot,
    task::{AbortHandle, JoinError},
};

#[derive(Clone, Debug)]
pub enum TaskError {
    JoinError(Arc<JoinError>),
    InternalError(Arc<Error>),
    PropagatedError(Box<TaskError>),
}

impl Display for TaskError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            TaskError::JoinError(e) => write!(f, "JoinError: {}", e),
            TaskError::InternalError(e) => write!(f, "InternalError: {}", e),
            TaskError::PropagatedError(e) => write!(f, "PropagatedError: {}", e),
        }
    }
}

impl From<Error> for TaskError {
    fn from(value: Error) -> Self {
        Self::InternalError(Arc::new(value))
    }
}
pub type TaskResult<T> = Result<T, TaskError>;
pub type TaskFuture<T> = Shared<BoxFuture<'static, TaskResult<T>>>;

pub type MaterializeResult = (Vec<SignedTransaction>, Option<u64>, Option<u64>);

#[derive(Clone, Debug)]
pub struct DecryptionResult {
    pub decrypted_txns: Vec<SignedTransaction>,
    pub regular_txns: Vec<SignedTransaction>,
    pub max_txns_from_block_to_execute: Option<u64>,
    pub block_gas_limit: Option<u64>,
    pub decryption_key: Option<Option<BlockTxnDecryptionKey>>,
}

impl DecryptionResult {
    pub fn passthrough(
        regular_txns: Vec<SignedTransaction>,
        max_txns_from_block_to_execute: Option<u64>,
        block_gas_limit: Option<u64>,
        decryption_key: Option<Option<BlockTxnDecryptionKey>>,
    ) -> Self {
        Self {
            decrypted_txns: Vec::new(),
            regular_txns,
            max_txns_from_block_to_execute,
            block_gas_limit,
            decryption_key,
        }
    }
}

pub type PrepareResult = (
    Arc<Vec<SignatureVerifiedTransaction>>,
    Option<u64>,
    Option<Option<BlockTxnDecryptionKey>>,
);
// 第一层 Option 表示 randomness 是否启用；第二层 Option 表示本区块是否跳过 randomness。
pub type RandResult = (Option<Option<Randomness>>, bool);
pub type ExecuteResult = Duration;
pub type LedgerUpdateResult = (StateComputeResult, Duration, Option<u64>);
pub type PostLedgerUpdateResult = ();
pub type CommitVoteResult = CommitVote;
pub type PreCommitResult = StateComputeResult;
pub type NotifyStateSyncResult = ();
pub type CommitLedgerResult = Option<LedgerInfoWithSignatures>;
pub type PostCommitResult = ();
pub type SecretShareResult = Option<SecretShare>;

#[derive(Clone)]
pub struct PipelineFutures {
    pub decryption_fut: TaskFuture<DecryptionResult>,
    pub prepare_fut: TaskFuture<PrepareResult>,
    pub has_rand_txns_fut: TaskFuture<bool>,
    pub rand_check_fut: TaskFuture<RandResult>,
    pub execute_fut: TaskFuture<ExecuteResult>,
    pub ledger_update_fut: TaskFuture<LedgerUpdateResult>,
    pub observer_publish_fut: TaskFuture<()>,
    pub post_ledger_update_fut: TaskFuture<PostLedgerUpdateResult>,
    pub commit_vote_fut: TaskFuture<CommitVoteResult>,
    pub pre_commit_fut: TaskFuture<PreCommitResult>,
    pub notify_state_sync_fut: TaskFuture<NotifyStateSyncResult>,
    pub commit_ledger_fut: TaskFuture<CommitLedgerResult>,
    pub post_commit_fut: TaskFuture<PostCommitResult>,
    pub secret_sharing_derive_self_fut: TaskFuture<SecretShareResult>,
}

impl PipelineFutures {
    // 等待 executor/state sync 相关阶段结束，用于 reset/drop 前回收流水线任务。
    pub async fn wait_until_finishes(self) {
        let _ = join5(
            self.execute_fut,
            self.ledger_update_fut,
            self.pre_commit_fut,
            self.commit_ledger_fut,
            self.notify_state_sync_fut,
        )
        .await;
    }
}

pub struct PipelineInputTx {
    pub qc_tx: Option<oneshot::Sender<Arc<QuorumCert>>>,
    pub rand_tx: Option<oneshot::Sender<Option<Randomness>>>,
    pub order_vote_tx: Option<oneshot::Sender<()>>,
    pub order_proof_tx: Option<oneshot::Sender<WrappedLedgerInfo>>,
    pub ordered_blocks_for_observer_tx: Option<oneshot::Sender<OrderedBlocksForObserver>>,
    pub commit_proof_tx: Option<oneshot::Sender<LedgerInfoWithSignatures>>,
    pub secret_shared_key_tx: Option<oneshot::Sender<Option<SecretSharedKey>>>,
}

pub struct PipelineInputRx {
    pub qc_rx: oneshot::Receiver<Arc<QuorumCert>>,
    pub rand_rx: oneshot::Receiver<Option<Randomness>>,
    pub order_vote_rx: oneshot::Receiver<()>,
    pub order_proof_fut: TaskFuture<WrappedLedgerInfo>,
    pub ordered_blocks_for_observer_fut: TaskFuture<OrderedBlocksForObserver>,
    pub commit_proof_fut: TaskFuture<LedgerInfoWithSignatures>,
    pub secret_shared_key_rx: oneshot::Receiver<Option<SecretSharedKey>>,
}

#[derive(Clone)]
pub struct OrderedBlocksForObserver {
    /// 存储 `block_id` 便于在 observer 发布前区块被释放时定位日志。
    blocks: Vec<(HashValue, Weak<PipelinedBlock>)>,
}

impl OrderedBlocksForObserver {
    pub fn new(blocks: &[Arc<PipelinedBlock>]) -> Self {
        Self {
            blocks: blocks
                .iter()
                .map(|block| (block.id(), Arc::downgrade(block)))
                .collect(),
        }
    }

    pub fn pipelined_blocks(&self) -> Result<Vec<Arc<PipelinedBlock>>, HashValue> {
        self.blocks
            .iter()
            .map(|(block_id, block)| block.upgrade().ok_or(*block_id))
            .collect()
    }

    pub fn pipelined_block(
        &self,
        target_block_id: HashValue,
    ) -> Result<Option<Arc<PipelinedBlock>>, HashValue> {
        for (block_id, block) in &self.blocks {
            if *block_id == target_block_id {
                return block.upgrade().map(Some).ok_or(*block_id);
            }
        }
        Ok(None)
    }

    pub fn last_block_id(&self) -> Option<HashValue> {
        self.blocks.last().map(|(block_id, _)| *block_id)
    }

    pub fn block_ids(&self) -> Vec<HashValue> {
        self.blocks.iter().map(|(block_id, _)| *block_id).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ordered_blocks_for_observer_does_not_keep_blocks_alive() {
        let block = Arc::new(PipelinedBlock::new_ordered(
            Block::make_genesis_block(),
            OrderedBlockWindow::empty(),
        ));
        let block_id = block.id();

        let ordered_blocks = OrderedBlocksForObserver::new(std::slice::from_ref(&block));
        assert_eq!(Arc::strong_count(&block), 1);

        {
            let upgraded_blocks = ordered_blocks.pipelined_blocks().unwrap();
            assert_eq!(upgraded_blocks.len(), 1);
            assert_eq!(upgraded_blocks[0].id(), block_id);
        }

        assert_eq!(Arc::strong_count(&block), 1);

        drop(block);
        assert_eq!(ordered_blocks.pipelined_blocks().unwrap_err(), block_id);
    }
}

/// execution pool 执行当前区块前需要的有序区块窗口，不包含当前区块本身。
#[derive(Clone)]
pub struct OrderedBlockWindow {
    /// 存储 `block_id` 便于在 `Weak` 升级失败时定位被释放的区块。
    blocks: Vec<(HashValue, Weak<PipelinedBlock>)>,
}

impl OrderedBlockWindow {
    pub fn new(blocks: Vec<Arc<PipelinedBlock>>) -> Self {
        Self {
            blocks: blocks
                .iter()
                .map(|x| (x.id(), Arc::downgrade(x)))
                .collect::<Vec<(HashValue, Weak<PipelinedBlock>)>>(),
        }
    }

    pub fn empty() -> Self {
        Self { blocks: vec![] }
    }

    /// `OrderedBlockWindow` 中保存的是 [`Weak`](Weak) 指针。
    ///
    /// 若 `PipelinedBlock` 仍然存活，升级后会加入返回的 `blocks`；
    /// 若已经释放，说明执行窗口引用失效，直接 panic 暴露不变量破坏。
    pub fn blocks(&self) -> Vec<Block> {
        let mut blocks: Vec<Block> = vec![];
        for (block_id, block) in self.blocks.iter() {
            let upgraded_block = block.upgrade();
            if let Some(block) = upgraded_block {
                blocks.push(block.block().clone())
            } else {
                panic!(
                    "Block with id: {} not found during upgrade in OrderedBlockWindow::blocks()",
                    block_id
                )
            }
        }
        blocks
    }

    pub fn pipelined_blocks(&self) -> Vec<Arc<PipelinedBlock>> {
        let mut blocks: Vec<Arc<PipelinedBlock>> = Vec::new();
        for (block_id, block) in self.blocks.iter() {
            if let Some(block) = block.upgrade() {
                blocks.push(block);
            } else {
                panic!(
                    "Block with id: {} not found during upgrade in OrderedBlockWindow::pipelined_blocks()",
                    block_id
                )
            }
        }
        blocks
    }
}

/// 已进入执行流水线的区块表示。
/// 它可能处于 ordered 状态等待执行，也可能已执行并缓存本地输出。
/// 该结构不可 `Clone`，跨阶段共享时必须使用 `Arc`，避免复制流水线 future/oneshot 状态。
#[derive(Derivative)]
pub struct PipelinedBlock {
    /// 无法从执行结果重新生成的原始共识区块。
    block: Block,
    /// execution pool 执行当前区块前需要的有序区块窗口，不包含当前区块本身。
    block_window: OrderedBlockWindow,
    /// 按执行顺序排列的输入交易。已废弃，仅为序列化兼容保留。
    input_transactions: Vec<SignedTransaction>,
    /// 本地区块执行结果。
    /// pending block 插入树前会计算该结果，但结果本身不持久化；节点重启后会重新执行 pending block。
    state_compute_result: Mutex<StateComputeResult>,
    randomness: OnceCell<Randomness>,
    secret_shared_key: OnceCell<SecretSharedKey>,
    pipeline_insertion_time: OnceCell<Instant>,
    execution_summary: OnceCell<ExecutionSummary>,
    /// 原本加密、现已解密的交易，用于 observer 发布。
    decrypted_txns: OnceCell<Vec<SignedTransaction>>,
    /// 流水线阶段 future、输入 channel 和 abort handle。
    pipeline_futs: Mutex<Option<PipelineFutures>>,
    pipeline_tx: Mutex<Option<PipelineInputTx>>,
    pipeline_abort_handle: Mutex<Option<Vec<AbortHandle>>>,
    block_qc: Mutex<Option<Arc<QuorumCert>>>,
}

impl PartialEq for PipelinedBlock {
    fn eq(&self, other: &Self) -> bool {
        self.block == other.block
            && self.input_transactions == other.input_transactions
            && self.randomness.get() == other.randomness.get()
            && self.secret_shared_key.get() == other.secret_shared_key.get()
    }
}
impl Eq for PipelinedBlock {}

impl Serialize for PipelinedBlock {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        #[derive(Serialize)]
        #[serde(rename = "PipelineBlock")]
        struct SerializedBlock<'a> {
            block: &'a Block,
            input_transactions: &'a Vec<SignedTransaction>,
            randomness: Option<&'a Randomness>,
        }

        let serialized = SerializedBlock {
            block: &self.block,
            input_transactions: &self.input_transactions,
            randomness: self.randomness.get(),
        };
        serialized.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for PipelinedBlock {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "PipelineBlock")]
        struct SerializedBlock {
            block: Block,
            input_transactions: Vec<SignedTransaction>,
            randomness: Option<Randomness>,
        }

        let SerializedBlock {
            block,
            input_transactions,
            randomness,
        } = SerializedBlock::deserialize(deserializer)?;
        let block = PipelinedBlock::new(block, input_transactions, StateComputeResult::new_dummy());
        if let Some(r) = randomness {
            block.set_randomness(r);
        }
        Ok(block)
    }
}

impl PipelinedBlock {
    pub fn set_compute_result(
        &self,
        state_compute_result: StateComputeResult,
        execution_time: Duration,
    ) {
        let mut to_commit = 0;
        let mut to_retry = 0;
        for txn in state_compute_result.compute_status_for_input_txns() {
            match txn {
                TransactionStatus::Keep(_) => to_commit += 1,
                TransactionStatus::Retry => to_retry += 1,
                _ => {},
            }
        }

        let execution_summary = ExecutionSummary {
            payload_len: self
                .block
                .payload()
                .map_or(0, |payload| payload.len_for_execution()),
            to_commit,
            to_retry,
            execution_time,
            root_hash: state_compute_result.root_hash(),
            gas_used: state_compute_result
                .execution_output
                .block_end_info
                .as_ref()
                .map(|info| info.block_effective_gas_units()),
        };
        *self.state_compute_result.lock() = state_compute_result;

        // 重试执行时统计摘要可能已设置。
        // 该字段仅用于统计，因此保留旧值、丢弃新值不会影响共识正确性。
        if let Some(previous) = self.execution_summary.get() {
            if previous.root_hash == execution_summary.root_hash
                || previous.root_hash == *ACCUMULATOR_PLACEHOLDER_HASH
            {
                warn!(
                    "Skipping re-inserting execution result, from {:?} to {:?}",
                    previous, execution_summary
                );
            } else {
                error!(
                    "Re-inserting execution result with different root hash: from {:?} to {:?}",
                    previous, execution_summary
                );
            }
        } else {
            self.execution_summary
                .set(execution_summary)
                .expect("inserting into empty execution summary");
        }
    }

    /// 在区块上缓存 randomness，并尽早通过 pipeline channel 发送给执行阶段。
    /// 若不提前发送，同一 ordering batch 中的后续区块可能互相等待：
    /// 后续区块的 `has_rand_txns_fut` 等待前序 `execute_fut`，
    /// 而前序 `execute_fut` 又等待 `rand_rx`。
    /// `execution_schedule_phase` 也会作为兜底发送一次；由于使用 `take()`，实际只会发送一次。
    pub fn set_randomness(&self, randomness: Randomness) {
        assert!(self.randomness.set(randomness).is_ok());
        if let Some(tx) = self.pipeline_tx().lock().as_mut() {
            let _ = tx
                .rand_tx
                .take()
                .map(|tx| tx.send(self.randomness().cloned()));
        }
    }

    /// 在区块上缓存解密密钥，并尽早通过 pipeline channel 发送给解密阶段。
    /// `execution_schedule_phase` 也会作为兜底发送一次；由于使用 `take()`，实际只会发送一次。
    pub fn set_decryption_key(&self, key: SecretSharedKey) {
        assert!(self.secret_shared_key.set(key.clone()).is_ok());
        if let Some(tx) = self.pipeline_tx().lock().as_mut() {
            tx.secret_shared_key_tx.take().map(|tx| tx.send(Some(key)));
        }
    }

    pub fn secret_shared_key(&self) -> Option<&SecretSharedKey> {
        self.secret_shared_key.get()
    }

    pub fn set_insertion_time(&self) {
        assert!(self.pipeline_insertion_time.set(Instant::now()).is_ok());
    }

    pub fn set_qc(&self, qc: Arc<QuorumCert>) {
        *self.block_qc.lock() = Some(qc.clone());
        if let Some(tx) = self.pipeline_tx().lock().as_mut() {
            tx.qc_tx.take().map(|tx| tx.send(qc));
        }
    }
}

impl Debug for PipelinedBlock {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for PipelinedBlock {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self.block())
    }
}

/// Drop 保护：区块被释放时中止仍挂起的流水线任务。
impl Drop for PipelinedBlock {
    fn drop(&mut self) {
        let _ = self.abort_pipeline();
    }
}

impl PipelinedBlock {
    pub fn new(
        block: Block,
        input_transactions: Vec<SignedTransaction>,
        state_compute_result: StateComputeResult,
    ) -> Self {
        Self {
            block,
            block_window: OrderedBlockWindow::empty(),
            input_transactions,
            state_compute_result: Mutex::new(state_compute_result),
            randomness: OnceCell::new(),
            secret_shared_key: OnceCell::new(),
            pipeline_insertion_time: OnceCell::new(),
            execution_summary: OnceCell::new(),
            decrypted_txns: OnceCell::new(),
            pipeline_futs: Mutex::new(None),
            pipeline_tx: Mutex::new(None),
            pipeline_abort_handle: Mutex::new(None),
            block_qc: Mutex::new(None),
        }
    }

    pub fn with_block_window(self, window: OrderedBlockWindow) -> Self {
        let mut block = self;
        block.block_window = window;
        block
    }

    pub fn new_ordered(block: Block, window: OrderedBlockWindow) -> Self {
        let input_transactions = Vec::new();
        let state_compute_result = StateComputeResult::new_dummy();
        Self::new(block, input_transactions, state_compute_result).with_block_window(window)
    }

    pub fn block(&self) -> &Block {
        &self.block
    }

    pub fn block_window(&self) -> &OrderedBlockWindow {
        &self.block_window
    }

    pub fn id(&self) -> HashValue {
        self.block().id()
    }

    pub fn epoch(&self) -> u64 {
        self.block.epoch()
    }

    pub fn payload(&self) -> Option<&Payload> {
        self.block().payload()
    }

    pub fn parent_id(&self) -> HashValue {
        self.block.parent_id()
    }

    pub fn quorum_cert(&self) -> &QuorumCert {
        self.block().quorum_cert()
    }

    pub fn round(&self) -> Round {
        self.block().round()
    }

    pub fn validator_txns(&self) -> Option<&Vec<ValidatorTransaction>> {
        self.block().validator_txns()
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.block().timestamp_usecs()
    }

    pub fn compute_result(&self) -> StateComputeResult {
        self.state_compute_result.lock().clone()
    }

    pub fn randomness(&self) -> Option<&Randomness> {
        self.randomness.get()
    }

    pub fn has_randomness(&self) -> bool {
        self.randomness.get().is_some()
    }

    pub fn block_info(&self) -> BlockInfo {
        let compute_result = self.compute_result();
        self.block().gen_block_info(
            compute_result.root_hash(),
            compute_result.last_version_or_0(),
            compute_result.epoch_state().clone(),
        )
    }

    pub fn vote_proposal(&self) -> VoteProposal {
        let compute_result = self.compute_result();
        VoteProposal::new(
            compute_result.extension_proof(),
            self.block.clone(),
            compute_result.epoch_state().clone(),
            true,
        )
    }

    pub fn order_vote_proposal(&self, quorum_cert: Arc<QuorumCert>) -> OrderVoteProposal {
        OrderVoteProposal::new(self.block.clone(), self.block_info(), quorum_cert)
    }

    pub fn subscribable_events(&self) -> Vec<ContractEvent> {
        // reconfiguration 后缀不算作新的事件来源，其 state compute result 从父区块继承。
        if self.is_reconfiguration_suffix() {
            return vec![];
        }
        self.compute_result().subscribable_events().to_vec()
    }

    /// 若区块从父区块继承 epoch state 且没有输入交易，则它是 reconfiguration 后缀区块。
    pub fn is_reconfiguration_suffix(&self) -> bool {
        let state_compute_result = self.compute_result();
        state_compute_result.has_reconfiguration()
            && state_compute_result
                .compute_status_for_input_txns()
                .is_empty()
    }

    pub fn elapsed_in_pipeline(&self) -> Option<Duration> {
        self.pipeline_insertion_time.get().map(|t| t.elapsed())
    }

    pub fn get_execution_summary(&self) -> Option<ExecutionSummary> {
        self.execution_summary.get().cloned()
    }

    pub fn qc(&self) -> Option<Arc<QuorumCert>> {
        self.block_qc.lock().clone()
    }

    pub fn decrypted_txns(&self) -> Option<Vec<SignedTransaction>> {
        self.decrypted_txns.get().cloned()
    }

    pub fn set_decrypted_txns(&self, txns: Vec<SignedTransaction>) {
        self.decrypted_txns
            .set(txns)
            .expect("decrypted_txns already set");
    }
}

/// 流水线相关操作。
impl PipelinedBlock {
    pub fn pipeline_futs(&self) -> Option<PipelineFutures> {
        self.pipeline_futs.lock().clone()
    }

    pub fn set_pipeline_futs(&self, pipeline_futures: PipelineFutures) {
        *self.pipeline_futs.lock() = Some(pipeline_futures);
    }

    pub fn set_pipeline_tx(&self, pipeline_tx: PipelineInputTx) {
        *self.pipeline_tx.lock() = Some(pipeline_tx);
    }

    pub fn set_pipeline_abort_handles(&self, abort_handles: Vec<AbortHandle>) {
        *self.pipeline_abort_handle.lock() = Some(abort_handles);
    }

    pub fn pipeline_tx(&self) -> &Mutex<Option<PipelineInputTx>> {
        &self.pipeline_tx
    }

    pub fn abort_pipeline(&self) -> Option<PipelineFutures> {
        if let Some(abort_handles) = self.pipeline_abort_handle.lock().take() {
            let mut aborted = false;
            for handle in abort_handles {
                if !handle.is_finished() {
                    handle.abort();
                    aborted = true;
                }
            }
            if aborted {
                info!(
                    "[Pipeline] Aborting pipeline for block {} {} {}",
                    self.id(),
                    self.epoch(),
                    self.round()
                );
            }
        }
        self.pipeline_futs.lock().take()
    }

    pub async fn wait_for_compute_result(&self) -> ExecutorResult<(StateComputeResult, Duration)> {
        self.pipeline_futs()
            .ok_or(ExecutorError::InternalError {
                error: "Pipeline aborted".to_string(),
            })?
            .ledger_update_fut
            .await
            .map(|(compute_result, execution_time, _)| (compute_result, execution_time))
            .map_err(|e| ExecutorError::InternalError {
                error: e.to_string(),
            })
    }

    pub async fn wait_for_commit_ledger(&self) {
        // 流水线可能已被 reset 等路径中止。
        if let Some(fut) = self.pipeline_futs() {
            // commit ledger future 可能被取消，等待结果仅用于尽力收尾。
            let _ = fut.commit_ledger_fut.await;
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq)]
pub struct ExecutionSummary {
    pub payload_len: u64,
    pub to_commit: u64,
    pub to_retry: u64,
    pub execution_time: Duration,
    pub root_hash: HashValue,
    pub gas_used: Option<u64>,
}
