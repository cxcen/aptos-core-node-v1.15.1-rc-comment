// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! executor 的状态计算工作流阶段。
//!
//! 这里把一段交易从“VM 执行输出”到“可提交 ledger 更新”拆成三个步骤：
//! - `DoGetExecutionOutput` 调用 VM/Block-STM 或直接接收输出，并整理 keep/retry/discard。
//! - `DoStateCheckpoint` 根据写集推进状态摘要和 checkpoint root。
//! - `DoLedgerUpdate` 生成 `TransactionInfo` 与 transaction accumulator 扩展。
//!
//! 调用方包括 block executor 和 chunk executor。每个阶段只拥有当前阶段需要的输入；跨阶段
//! 共享的大对象通过借用或 `Arc` 传递，避免在执行流水线中复制整块状态。

use crate::types::partial_state_compute_result::PartialStateComputeResult;
use anyhow::Result;
use aptos_executor_types::execution_output::ExecutionOutput;
use aptos_storage_interface::{
    state_store::state_summary::ProvableStateSummary, DbReader, LedgerSummary,
};
use do_ledger_update::DoLedgerUpdate;
use do_state_checkpoint::DoStateCheckpoint;

pub mod do_get_execution_output;
pub mod do_ledger_update;
pub mod do_state_checkpoint;

pub struct ApplyExecutionOutput;

impl ApplyExecutionOutput {
    pub fn run(
        execution_output: ExecutionOutput,
        base_view: LedgerSummary,
        reader: &(dyn DbReader + Sync),
    ) -> Result<PartialStateComputeResult> {
        let state_checkpoint_output = DoStateCheckpoint::run(
            &execution_output,
            &base_view.state_summary,
            &ProvableStateSummary::new_persisted(reader)?,
            None,
        )?;
        let ledger_update_output = DoLedgerUpdate::run(
            &execution_output,
            &state_checkpoint_output,
            base_view.transaction_accumulator,
        )?;
        let output = PartialStateComputeResult::new(execution_output);
        output.set_state_checkpoint_output(state_checkpoint_output);
        output.set_ledger_update_output(ledger_update_output);

        Ok(output)
    }
}
