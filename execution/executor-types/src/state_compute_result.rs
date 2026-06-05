// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    execution_output::ExecutionOutput, state_checkpoint_output::StateCheckpointOutput,
    ChunkCommitNotification, LedgerUpdateOutput,
};
use aptos_crypto::{
    hash::{TransactionAccumulatorHasher, ACCUMULATOR_PLACEHOLDER_HASH},
    HashValue,
};
use aptos_storage_interface::chunk_to_commit::ChunkToCommit;
use aptos_types::{
    contract_event::ContractEvent,
    epoch_state::EpochState,
    proof::{accumulator::InMemoryTransactionAccumulator, AccumulatorExtensionProof},
    transaction::{Transaction, TransactionStatus, Version},
};
use std::sync::Arc;

/// 共识需要达成一致的执行结果摘要。
///
/// `StateComputeResult` 把执行链路拆出的三类输出重新组合起来：
/// - `execution_output`：VM/Block-STM 产生的交易输出、状态读写、reconfig 信息和可提交交易。
/// - `state_checkpoint_output`：基于执行输出计算出的状态 checkpoint/root 信息。
/// - `ledger_update_output`：transaction accumulator、`TransactionInfo` 与提交证明所需数据。
///
/// 注意，并非 payload 中的每笔交易都会成功进入提交集合。失败、丢弃和 retry 的状态由
/// `execution_output` 保留；StateMachineReplication 不解释这些 VM 细节，只把结果在
/// `StateComputer` 与 payload/client 边界之间传递。
#[derive(Clone, Debug)]
pub struct StateComputeResult {
    pub execution_output: ExecutionOutput,
    pub state_checkpoint_output: StateCheckpointOutput,
    pub ledger_update_output: LedgerUpdateOutput,
}

impl StateComputeResult {
    pub fn new(
        execution_output: ExecutionOutput,
        state_checkpoint_output: StateCheckpointOutput,
        ledger_update_output: LedgerUpdateOutput,
    ) -> Self {
        Self {
            execution_output,
            state_checkpoint_output,
            ledger_update_output,
        }
    }

    pub fn new_dummy_with_accumulator(
        transaction_accumulator: Arc<InMemoryTransactionAccumulator>,
    ) -> Self {
        Self {
            execution_output: ExecutionOutput::new_dummy(),
            state_checkpoint_output: StateCheckpointOutput::new_dummy(),
            ledger_update_output: LedgerUpdateOutput::new_empty(transaction_accumulator),
        }
    }

    /// 构造带指定 root hash 的占位执行结果。
    ///
    /// 该函数主要用于 `RandomComputeResultStateComputer` 等测试替身，用 root hash 变化断言
    /// compute 路径确实被调用。它不代表真实 VM 输出，也不能用于提交存储。
    pub fn new_dummy_with_root_hash(root_hash: HashValue) -> Self {
        Self {
            execution_output: ExecutionOutput::new_dummy(),
            state_checkpoint_output: StateCheckpointOutput::new_dummy(),
            ledger_update_output: LedgerUpdateOutput::new_dummy_with_root_hash(root_hash),
        }
    }

    /// 构造使用 `ACCUMULATOR_PLACEHOLDER_HASH` 的占位执行结果。
    ///
    /// `ordering_state_computer` 会在排序阶段先返回这个 dummy 值；真实执行结果要等
    /// `ordering_state_computer.commit` 把 blocks 与 finality proof 推入 execution phase
    /// 后才生成。因此该值只用于流水线占位，不能被解释为已经完成的状态计算。
    pub fn new_dummy() -> Self {
        Self::new_dummy_with_root_hash(*ACCUMULATOR_PLACEHOLDER_HASH)
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_dummy_with_input_txns(txns: Vec<Transaction>) -> Self {
        Self {
            execution_output: ExecutionOutput::new_dummy_with_input_txns(txns),
            state_checkpoint_output: StateCheckpointOutput::new_dummy(),
            ledger_update_output: LedgerUpdateOutput::new_dummy(),
        }
    }

    pub fn root_hash(&self) -> HashValue {
        self.ledger_update_output.transaction_accumulator.root_hash
    }

    pub fn compute_status_for_input_txns(&self) -> &Vec<TransactionStatus> {
        &self.execution_output.statuses_for_input_txns
    }

    pub fn num_input_transactions(&self) -> usize {
        self.execution_output.statuses_for_input_txns.len()
    }

    pub fn num_transactions_to_commit(&self) -> usize {
        self.execution_output.num_transactions_to_commit()
    }

    pub fn epoch_state(&self) -> &Option<EpochState> {
        &self.execution_output.next_epoch_state
    }

    pub fn extension_proof(&self) -> AccumulatorExtensionProof<TransactionAccumulatorHasher> {
        AccumulatorExtensionProof::new(
            self.ledger_update_output
                .transaction_accumulator
                .frozen_subtree_roots
                .clone(),
            self.ledger_update_output.transaction_accumulator.num_leaves,
            self.transaction_info_hashes().to_vec(),
        )
    }

    pub fn transactions_to_commit(&self) -> &[Transaction] {
        &self.execution_output.to_commit.transactions
    }

    pub fn transaction_info_hashes(&self) -> &Vec<HashValue> {
        &self.ledger_update_output.transaction_info_hashes
    }

    pub fn expect_last_version(&self) -> Version {
        self.execution_output.expect_last_version()
    }

    pub fn next_version(&self) -> Version {
        self.execution_output.next_version()
    }

    pub fn last_version_or_0(&self) -> Version {
        self.next_version().saturating_sub(1)
    }

    pub fn has_reconfiguration(&self) -> bool {
        self.execution_output.next_epoch_state.is_some()
    }

    pub fn subscribable_events(&self) -> &[ContractEvent] {
        &self.execution_output.subscribable_events
    }

    pub fn make_chunk_commit_notification(&self) -> ChunkCommitNotification {
        ChunkCommitNotification {
            subscribable_events: self
                .execution_output
                .subscribable_events
                .get(Some("wait_for_subscribable_events"))
                .clone(),
            committed_transactions: self.execution_output.to_commit.transactions.clone(),
            reconfiguration_occurred: self.execution_output.next_epoch_state.is_some(),
        }
    }

    pub fn as_chunk_to_commit(&self) -> ChunkToCommit<'_> {
        // `ChunkToCommit` 只借用本结构内部的交易、输出、状态和摘要切片，调用方必须保证
        // `StateComputeResult` 在整个数据库提交过程中仍然存活。这里不复制大对象，避免把
        // state sync/consensus 的提交路径变成额外的内存热点。
        ChunkToCommit {
            first_version: self.ledger_update_output.first_version(),
            transactions: &self.execution_output.to_commit.transactions,
            persisted_auxiliary_infos: &self.execution_output.to_commit.persisted_auxiliary_infos,
            transaction_outputs: &self.execution_output.to_commit.transaction_outputs,
            transaction_infos: &self.ledger_update_output.transaction_infos,
            state: &self.execution_output.result_state,
            state_summary: &self.state_checkpoint_output.state_summary,
            state_update_refs: self.execution_output.to_commit.state_update_refs(),
            state_reads: &self.execution_output.state_reads,
            hot_state_updates: &self.execution_output.hot_state_updates,
            is_reconfig: self.execution_output.next_epoch_state.is_some(),
        }
    }
}
