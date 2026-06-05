// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use anyhow::{Context, Result};
use aptos_executor_types::{
    execution_output::ExecutionOutput, state_checkpoint_output::StateCheckpointOutput,
    state_compute_result::StateComputeResult, LedgerUpdateOutput,
};
use aptos_storage_interface::{
    state_store::{state::LedgerState, state_summary::LedgerStateSummary},
    LedgerSummary,
};
use once_cell::sync::OnceCell;

/// 分阶段构造的 state compute 结果。
///
/// chunk executor 会先得到 `ExecutionOutput`，再补齐 state checkpoint，最后补齐 ledger
/// update。`OnceCell` 让对象可以在多个阶段之间共享不可变引用，同时只允许每个阶段结果
/// 设置一次；这表达了“结果逐步完成，但每一步完成后不可回滚或覆盖”的所有权语义。调用
/// 方只有在 `ledger_update_output` 已设置后才能得到完整 `StateComputeResult` 并提交。
#[derive(Clone, Debug)]
pub struct PartialStateComputeResult {
    /// VM 执行或应用 transaction outputs 后的结果，创建时即存在。
    pub execution_output: ExecutionOutput,
    /// state checkpoint 阶段产出的状态摘要，设置一次后供 ledger update 和 commit 使用。
    pub state_checkpoint_output: OnceCell<StateCheckpointOutput>,
    /// ledger update 阶段产出的 transaction accumulator，设置后结果才是完整可提交状态。
    pub ledger_update_output: OnceCell<LedgerUpdateOutput>,
}

impl PartialStateComputeResult {
    pub fn new(execution_output: ExecutionOutput) -> Self {
        Self {
            execution_output,
            state_checkpoint_output: OnceCell::new(),
            ledger_update_output: OnceCell::new(),
        }
    }

    pub fn new_empty(ledger_summary: LedgerSummary) -> Self {
        // 这里刻意不复用 Self::new()，确保空结果的两个 OnceCell 都已设置。空 chunk 常用
        // 于边界对齐，调用方仍可能要求它表现得像完整结果。
        let execution_output = ExecutionOutput::new_empty(ledger_summary.state);
        let ledger_update_output = OnceCell::new();
        ledger_update_output
            .set(LedgerUpdateOutput::new_empty(
                ledger_summary.transaction_accumulator,
            ))
            .expect("First set.");
        let state_checkpoint_output = OnceCell::new();
        state_checkpoint_output
            .set(StateCheckpointOutput::new_empty(
                ledger_summary.state_summary,
            ))
            .expect("First set.");

        Self {
            execution_output,
            state_checkpoint_output,
            ledger_update_output,
        }
    }

    pub fn has_reconfiguration(&self) -> bool {
        self.execution_output.next_epoch_state.is_some()
    }

    pub fn ensure_state_checkpoint_output(&self) -> Result<&StateCheckpointOutput> {
        self.state_checkpoint_output
            .get()
            .context("StateCheckpointOutput not set.")
    }

    pub fn result_state(&self) -> &LedgerState {
        &self.execution_output.result_state
    }

    pub fn ensure_result_state_summary(&self) -> Result<&LedgerStateSummary> {
        self.ensure_state_checkpoint_output()
            .map(|out| &out.state_summary)
    }

    pub fn set_state_checkpoint_output(&self, state_checkpoint_output: StateCheckpointOutput) {
        self.state_checkpoint_output
            .set(state_checkpoint_output)
            .expect("StateCheckpointOutput already set");
    }

    pub fn ensure_ledger_update_output(&self) -> Result<&LedgerUpdateOutput> {
        self.ledger_update_output
            .get()
            .context("LedgerUpdateOutput not set.")
    }

    pub fn set_ledger_update_output(&self, ledger_update_output: LedgerUpdateOutput) {
        self.ledger_update_output
            .set(ledger_update_output)
            .expect("LedgerUpdateOutput already set");
    }

    pub fn get_complete_result(&self) -> Option<StateComputeResult> {
        self.ledger_update_output.get().map(|ledger_update_output| {
            StateComputeResult::new(
                self.execution_output.clone(),
                // 能进入这个闭包说明 ledger_update_output 已在后续阶段设置；完整结果必须
                // 同时拥有 state checkpoint，因此这里可以把缺失视为内部阶段顺序错误。
                self.ensure_state_checkpoint_output()
                    .expect("StateCheckpointOutput missing.")
                    .clone(),
                ledger_update_output.clone(),
            )
        })
    }

    pub fn expect_complete_result(&self) -> StateComputeResult {
        self.get_complete_result().expect("Result is not complete.")
    }
}
