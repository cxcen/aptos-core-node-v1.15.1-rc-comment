// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::{
    chunk_executor::chunk_result_verifier::ChunkResultVerifier,
    metrics::CHUNK_OTHER_TIMERS,
    types::{
        executed_chunk::ExecutedChunk, partial_state_compute_result::PartialStateComputeResult,
    },
};
use anyhow::{anyhow, ensure, Result};
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::{
    state_store::{state::LedgerState, state_summary::LedgerStateSummary},
    DbReader, LedgerSummary,
};
use aptos_types::{proof::accumulator::InMemoryTransactionAccumulator, transaction::Version};
use std::{collections::VecDeque, sync::Arc};

pub(crate) struct ChunkToUpdateLedger {
    // 持有已经执行并做完 state checkpoint 的部分结果；ledger update 阶段会在父
    // transaction accumulator 上继续追加 transaction info，随后才能形成完整结果。
    pub output: PartialStateComputeResult,

    /// 来自输入 chunk 的验证器；它依赖 ledger update 产出的 transaction accumulator，
    /// 因此只能在本 chunk 的 accumulator 被更新后检查或选取结尾 LedgerInfo。
    pub chunk_verifier: Arc<dyn ChunkResultVerifier + Send + Sync>,
}

/// State sync chunk 的 pre-commit/commit 两阶段队列：
///           (front)     (front)
///          /           /
///    ... | to_commit | to_update_ledger | ---> (txn version increases)
///                     \                \
///                      \                latest_state
///                       latest_state_summary
///                       latest_txn_accumulator
///
/// `to_update_ledger` 中的 chunk 已经完成 VM 执行和状态树计算，但还没有把
/// transaction info 接到父 accumulator 上；`to_commit` 中的 chunk 已经拥有完整的
/// `StateComputeResult` 和可选 LedgerInfo，下一步只能持久化到 storage。队列头元素在
/// 被取出处理时会先替换成 `None`，这让失败后的恢复边界非常明确：一旦某阶段返回给
/// 调用方，进程必须继续完成对应的 save 或 commit；如果中途崩溃，只能依赖 storage 中
/// 已经 pre-commit/commit 的版本重新构造队列，不能在内存里跳过该 chunk。
pub struct ChunkCommitQueue {
    /// 注意：`latest_state` 和 `latest_txn_accumulator` 刻意处在不同版本。
    ///
    /// `latest_state` 会在 enqueue 时先推进到最新执行结果，供后续 chunk 使用新的父状态；
    /// `latest_txn_accumulator` 只有在 ledger update 完成并保存后才推进。这个错位表示
    /// “状态可继续执行、账本证明仍等待补齐”的 pre-commit 窗口。
    latest_state: LedgerState,
    // 最近一个完成 state checkpoint 的状态摘要，用作下一个 ledger update 的父摘要。
    latest_state_summary: LedgerStateSummary,
    // 最近一个完成 ledger update 的交易累加器，用作 chunk verifier 的父证明边界。
    latest_txn_accumulator: Arc<InMemoryTransactionAccumulator>,
    // 等待写入 storage 的完整 chunk。队头为 None 表示该 chunk 已交给调用方处理。
    to_commit: VecDeque<Option<ExecutedChunk>>,
    // 等待 ledger update 的部分结果。队头为 None 表示 ledger update 正在进行或已完成。
    to_update_ledger: VecDeque<Option<ChunkToUpdateLedger>>,
}

impl ChunkCommitQueue {
    pub(crate) fn new_from_db(db: &Arc<dyn DbReader>) -> Result<Self> {
        let LedgerSummary {
            state,
            state_summary,
            transaction_accumulator,
        } = db.get_pre_committed_ledger_summary()?;

        Ok(Self {
            latest_state: state,
            latest_state_summary: state_summary,
            latest_txn_accumulator: transaction_accumulator,
            to_commit: VecDeque::new(),
            to_update_ledger: VecDeque::new(),
        })
    }

    pub(crate) fn latest_state(&self) -> &LedgerState {
        &self.latest_state
    }

    pub(crate) fn expecting_version(&self) -> Version {
        self.latest_state.next_version()
    }

    pub(crate) fn enqueue_for_ledger_update(
        &mut self,
        chunk_to_update_ledger: ChunkToUpdateLedger,
    ) -> Result<()> {
        let _timer = CHUNK_OTHER_TIMERS.timer_with(&["enqueue_for_ledger_update"]);

        self.latest_state = chunk_to_update_ledger.output.result_state().clone();
        self.to_update_ledger
            .push_back(Some(chunk_to_update_ledger));
        Ok(())
    }

    pub(crate) fn next_chunk_to_update_ledger(
        &mut self,
    ) -> Result<(
        LedgerStateSummary,
        Arc<InMemoryTransactionAccumulator>,
        ChunkToUpdateLedger,
    )> {
        let chunk_opt = self
            .to_update_ledger
            .front_mut()
            .ok_or_else(|| anyhow!("No chunk to update ledger."))?;
        let chunk = chunk_opt
            .take()
            .ok_or_else(|| anyhow!("Next chunk to update ledger has already been processed."))?;
        Ok((
            self.latest_state_summary.clone(),
            self.latest_txn_accumulator.clone(),
            chunk,
        ))
    }

    pub(crate) fn save_ledger_update_output(&mut self, chunk: ExecutedChunk) -> Result<()> {
        let _timer = CHUNK_OTHER_TIMERS.timer_with(&["save_ledger_update_output"]);

        ensure!(
            !self.to_update_ledger.is_empty(),
            "to_update_ledger is empty."
        );
        ensure!(
            self.to_update_ledger.front().unwrap().is_none(),
            "Head of to_update_ledger has not been processed."
        );
        self.latest_state_summary = chunk
            .output
            .ensure_state_checkpoint_output()?
            .state_summary
            .clone();
        self.latest_txn_accumulator = chunk
            .output
            .ensure_ledger_update_output()?
            .transaction_accumulator
            .clone();
        self.to_update_ledger.pop_front();
        self.to_commit.push_back(Some(chunk));

        Ok(())
    }

    pub(crate) fn next_chunk_to_commit(&mut self) -> Result<ExecutedChunk> {
        let chunk_opt = self
            .to_commit
            .front_mut()
            .ok_or_else(|| anyhow!("No chunk to commit."))?;
        let chunk = chunk_opt
            .take()
            .ok_or_else(|| anyhow!("Next chunk to commit has already been processed."))?;
        Ok(chunk)
    }

    pub(crate) fn dequeue_committed(&mut self) -> Result<()> {
        ensure!(!self.to_commit.is_empty(), "to_commit is empty.");
        ensure!(
            self.to_commit.front().unwrap().is_none(),
            "Head of to_commit has not been processed."
        );
        self.to_commit.pop_front();
        Ok(())
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.to_commit.is_empty() && self.to_update_ledger.is_empty()
    }
}
