// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::{state::LedgerState, state_summary::LedgerStateSummary};
use aptos_config::config::HotStateConfig;
use aptos_types::{
    proof::accumulator::{InMemoryAccumulator, InMemoryTransactionAccumulator},
    transaction::Version,
};
use std::sync::Arc;

/// reader/writer 共享的账本内存摘要。
///
/// `LedgerSummary` 把三条必须按同一版本推进的线索放在一起：
/// 交易累加器提供 ledger 版本，`LedgerState` 保存可用于执行/提交的状态视图，
/// `LedgerStateSummary` 保存对应 root hash。`new()` 会检查 state 与 summary 的版本
/// 是否一致，防止 pre-commit/commit 边界处出现账本版本已经前进但状态根仍停留在旧版本
/// 的不一致快照。
#[derive(Clone, Debug)]
pub struct LedgerSummary {
    /// 最新 ledger state 以及最近 checkpoint state。
    pub state: LedgerState,
    /// 与 `state` 同版本的 root hash 摘要，用于证明和提交校验。
    pub state_summary: LedgerStateSummary,
    /// 内存中的交易累加器；`num_leaves()` 定义下一笔交易版本。
    pub transaction_accumulator: Arc<InMemoryTransactionAccumulator>,
}

impl LedgerSummary {
    pub fn new(
        state: LedgerState,
        state_summary: LedgerStateSummary,
        transaction_accumulator: Arc<InMemoryTransactionAccumulator>,
    ) -> Self {
        state_summary.assert_versions_match(&state);

        Self {
            state,
            state_summary,
            transaction_accumulator,
        }
    }

    pub fn next_version(&self) -> Version {
        self.transaction_accumulator.num_leaves()
    }

    pub fn version(&self) -> Option<Version> {
        self.next_version().checked_sub(1)
    }

    pub fn new_empty(hot_state_config: HotStateConfig) -> Self {
        let state = LedgerState::new_empty(hot_state_config);
        let state_summary = LedgerStateSummary::new_empty(hot_state_config);
        Self::new(
            state,
            state_summary,
            Arc::new(InMemoryAccumulator::new_empty()),
        )
    }
}
