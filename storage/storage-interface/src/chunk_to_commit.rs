// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::{
    state::LedgerState,
    state_summary::LedgerStateSummary,
    state_update_refs::StateUpdateRefs,
    state_view::cached_state_view::ShardedStateCache,
    state_with_summary::{LedgerStateWithSummary, StateWithSummary},
    HotStateUpdates,
};
use aptos_types::transaction::{
    PersistedAuxiliaryInfo, Transaction, TransactionInfo, TransactionOutput, Version,
};

/// 存储提交阶段使用的交易 chunk 借用视图。
///
/// `ChunkToCommit` 不拥有交易、输出、状态摘要或 state update；它只把 executor 已经生成的
/// 连续版本区间借给 `DbWriter`。调用方必须保证这些切片和引用在整个 pre-commit/commit 调用期间
/// 保持有效，并且所有数组长度与 `transactions.len()` 对应同一个 `first_version` 起始的连续区间。
#[derive(Clone)]
pub struct ChunkToCommit<'a> {
    /// chunk 中第一笔交易对应的全局版本。
    pub first_version: Version,
    /// 待提交交易切片；所有后续数组都按相同顺序与它对齐。
    pub transactions: &'a [Transaction],
    /// 每笔交易的持久化辅助信息，按交易版本顺序排列。
    pub persisted_auxiliary_infos: &'a [PersistedAuxiliaryInfo],
    /// VM 执行输出切片，包含 write set、events、gas 等提交输入。
    pub transaction_outputs: &'a [TransactionOutput],
    /// 每笔交易对应的 `TransactionInfo`，用于 ledger accumulator。
    pub transaction_infos: &'a [TransactionInfo],
    /// 执行后的 ledger state，包含 latest 和 last checkpoint 两套状态。
    pub state: &'a LedgerState,
    /// 与 `state` 对齐的 state summary，用于持久化状态根和统计信息。
    pub state_summary: &'a LedgerStateSummary,
    /// state store 写入引用，区分 latest 与 last checkpoint 的批量更新。
    pub state_update_refs: &'a StateUpdateRefs<'a>,
    /// 执行阶段捕获的 state read cache，用于计算旧值、stale index 和 usage。
    pub state_reads: &'a ShardedStateCache,
    /// hot state 的增量更新，提交时与 JMT/state KV 写入保持同一版本边界。
    pub hot_state_updates: &'a HotStateUpdates,
    /// 标记该 chunk 是否包含 reconfiguration 交易，影响后续状态同步和 epoch 边界处理。
    pub is_reconfig: bool,
}

impl ChunkToCommit<'_> {
    /// 返回 chunk 内交易数量。
    pub fn len(&self) -> usize {
        self.transactions.len()
    }

    /// 判断是否为空 chunk；reconfig suffix 可能用空 chunk 表达无交易边界。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 返回 chunk 结束后的下一个版本号。
    pub fn next_version(&self) -> Version {
        self.first_version + self.len() as Version
    }

    /// 返回 chunk 的最后一个交易版本；调用方必须确保 chunk 非空。
    pub fn expect_last_version(&self) -> Version {
        self.next_version() - 1
    }

    /// 构造提交结果对应的 ledger state 与 summary 组合。
    ///
    /// 返回值克隆的是状态句柄/摘要对象，不转移 `ChunkToCommit` 持有的借用；DbWriter 可用它更新
    /// buffered state，而不需要拥有执行器内部的原始状态对象。
    pub fn result_ledger_state_with_summary(&self) -> LedgerStateWithSummary {
        let latest = StateWithSummary::new(
            self.state.latest().clone(),
            self.state_summary.latest().clone(),
        );
        let last_checkpoint = StateWithSummary::new(
            self.state.last_checkpoint().clone(),
            self.state_summary.last_checkpoint().clone(),
        );
        LedgerStateWithSummary::from_latest_and_last_checkpoint(latest, last_checkpoint)
    }

    /// 估算本次提交涉及的 state update 数量。
    ///
    /// 该值用于预估 batch 大小和指标，不参与正确性判断；实际写入仍以 `state_update_refs` 中的
    /// latest 与 last checkpoint 更新集合为准。
    pub fn estimated_total_state_updates(&self) -> usize {
        let for_last_checkpoint = self
            .state_update_refs
            .for_last_checkpoint_batched()
            .map_or(0, |x| x.len());
        let for_latest = self
            .state_update_refs
            .for_latest_batched()
            .map_or(0, |x| x.len());

        for_latest + for_last_checkpoint
    }
}
