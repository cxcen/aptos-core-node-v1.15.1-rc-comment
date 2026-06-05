// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{ensure, Result};
use aptos_executor_types::LedgerUpdateOutput;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_types::{
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    proof::{accumulator::InMemoryTransactionAccumulator, TransactionInfoListWithProof},
    transaction::TransactionInfo,
};

/// 验证 chunk 执行结果与外部提供的账本证明是否一致。
///
/// State sync 拉取 chunk 时，本地会重新执行交易或应用远端输出，然后用这里的验证器把
/// 本地计算出的 `LedgerUpdateOutput` 和远端提供的 transaction info、目标
/// LedgerInfo、epoch-change LedgerInfo 对齐。Replay 路径没有外部 proof，只检查输入
/// transaction info 与本地 ledger update 结果一致。
pub trait ChunkResultVerifier {
    /// 校验本 chunk 从 `parent_accumulator` 之后无重叠地延伸，并且每笔交易的
    /// `TransactionInfo` 与本地执行输出一致。
    fn verify_chunk_result(
        &self,
        parent_accumulator: &InMemoryTransactionAccumulator,
        ledger_update_output: &LedgerUpdateOutput,
    ) -> Result<()>;

    /// 返回调用方认为本 chunk 应产生的 transaction infos，用于后续构造提交数据。
    fn transaction_infos(&self) -> &[TransactionInfo];

    /// 在 chunk 边界选择需要随交易一起写入 storage 的 LedgerInfo。
    ///
    /// 只有当 chunk 正好到达 target LI 或 epoch change LI 时才返回 `Some`。普通中间
    /// chunk 返回 `None`，因为它只推进交易和状态，不形成新的可信同步边界。
    fn maybe_select_chunk_ending_ledger_info(
        &self,
        ledger_update_output: &LedgerUpdateOutput,
        next_epoch_state: Option<&EpochState>,
    ) -> Result<Option<LedgerInfoWithSignatures>>;
}

/// State sync 正常同步 chunk 使用的验证器。
///
/// `txn_infos_with_proof` 证明 chunk 如何接到本地父 accumulator；`verified_target_li`
/// 是上层 state sync 已验证过签名和投票权的目标 LI；`epoch_change_li` 在 chunk 结束
/// 于 epoch 边界时携带下一个 validator set。三者共同保证本地执行结果既匹配远端账本
/// 历史，也匹配本地 VM 重新计算出的状态转换。
pub struct StateSyncChunkVerifier {
    pub txn_infos_with_proof: TransactionInfoListWithProof,
    pub verified_target_li: LedgerInfoWithSignatures,
    pub epoch_change_li: Option<LedgerInfoWithSignatures>,
}

impl ChunkResultVerifier for StateSyncChunkVerifier {
    fn verify_chunk_result(
        &self,
        parent_accumulator: &InMemoryTransactionAccumulator,
        ledger_update_output: &LedgerUpdateOutput,
    ) -> Result<()> {
        // consensus-only 模式下，远端 peer 返回的是空 proof，无法把 proof 与本地执行
        // 输出做 accumulator 校验；该 feature 只用于性能测试路径。
        if cfg!(feature = "consensus-only-perf-test") {
            return Ok(());
        }

        THREAD_MANAGER.get_exe_cpu_pool().install(|| {
            let first_version = parent_accumulator.num_leaves();

            // 校验 chunk 从父 accumulator 的下一个版本开始延伸，且没有和已存在叶子重叠。
            let parent_root_hash = parent_accumulator.root_hash();
            let num_overlap = self.txn_infos_with_proof.verify_extends_ledger(
                first_version,
                parent_root_hash,
                Some(first_version),
            )?;
            assert_eq!(num_overlap, 0, "overlapped chunks");

            // 校验远端证明中的 transaction infos 与本地执行、状态 checkpoint 和 ledger
            // update 得到的 transaction infos 完全一致。
            ledger_update_output
                .ensure_transaction_infos_match(&self.txn_infos_with_proof.transaction_infos)?;

            Ok(())
        })
    }

    fn transaction_infos(&self) -> &[TransactionInfo] {
        &self.txn_infos_with_proof.transaction_infos
    }

    fn maybe_select_chunk_ending_ledger_info(
        &self,
        ledger_update_output: &LedgerUpdateOutput,
        next_epoch_state: Option<&EpochState>,
    ) -> Result<Option<LedgerInfoWithSignatures>> {
        let li = self.verified_target_li.ledger_info();
        let txn_accumulator = &ledger_update_output.transaction_accumulator;

        if li.version() + 1 == txn_accumulator.num_leaves() {
            // chunk 正好推进到 target LI 指向的版本时，可以把 target LI 随同 chunk 写入
            // storage，形成 state sync 目标边界。
            ensure!(
                li.transaction_accumulator_hash() == txn_accumulator.root_hash(),
                "Root hash in target ledger info does not match local computation. {:?} != {:?}",
                li,
                txn_accumulator,
            );
            Ok(Some(self.verified_target_li.clone()))
        } else if let Some(epoch_change_li) = &self.epoch_change_li {
            // 如果 state sync 同时给了 epoch-change LI，它必须正好落在本 chunk 结尾；
            // 否则 storage 会把错误 epoch 的 validator set 绑定到当前 accumulator。
            let li = epoch_change_li.ledger_info();

            // 校验给定 LedgerInfo 确实对应本地新 accumulator，并且携带本地执行得到的
            // next_epoch_state。
            ensure!(
                li.transaction_accumulator_hash() == txn_accumulator.root_hash(),
                "Root hash of a given epoch LI does not match local computation. {:?} vs {:?}",
                li,
                txn_accumulator,
            );
            ensure!(
                li.version() + 1 == txn_accumulator.num_leaves(),
                "Version of a given epoch LI does not match local computation. {:?} vs {:?}",
                li,
                txn_accumulator,
            );
            ensure!(
                li.ends_epoch(),
                "Epoch change LI does not carry validator set. version:{}",
                li.version(),
            );
            ensure!(
                li.next_epoch_state() == next_epoch_state,
                "New validator set of a given epoch LI does not match local computation. {:?} vs {:?}",
                li.next_epoch_state(),
                next_epoch_state,
            );
            Ok(Some(epoch_change_li.clone()))
        } else {
            ensure!(
                next_epoch_state.is_none(),
                "End of epoch chunk based on local computation but no EoE LedgerInfo provided. version: {:?}",
                txn_accumulator.num_leaves().checked_sub(1),
            );
            Ok(None)
        }
    }
}

/// 本地 replay 路径使用的轻量验证器。
///
/// Replay 已经拥有期望的 transaction infos，不需要远端 accumulator proof，也不会产生
/// 可写入 storage 的新 LedgerInfo。
pub struct ReplayChunkVerifier {
    pub transaction_infos: Vec<TransactionInfo>,
}

impl ChunkResultVerifier for ReplayChunkVerifier {
    fn verify_chunk_result(
        &self,
        _parent_accumulator: &InMemoryTransactionAccumulator,
        ledger_update_output: &LedgerUpdateOutput,
    ) -> Result<()> {
        ledger_update_output.ensure_transaction_infos_match(&self.transaction_infos)
    }

    fn transaction_infos(&self) -> &[TransactionInfo] {
        &self.transaction_infos
    }

    fn maybe_select_chunk_ending_ledger_info(
        &self,
        _ledger_update_output: &LedgerUpdateOutput,
        _next_epoch_state: Option<&EpochState>,
    ) -> Result<Option<LedgerInfoWithSignatures>> {
        Ok(None)
    }
}
