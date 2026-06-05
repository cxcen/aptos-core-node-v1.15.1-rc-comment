// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use crate::{
    types::executed_chunk::ExecutedChunk,
    workflow::{do_get_execution_output::DoGetExecutionOutput, ApplyExecutionOutput},
};
use anyhow::{anyhow, ensure, format_err, Result};
use aptos_crypto::HashValue;
use aptos_logger::prelude::*;
use aptos_storage_interface::{
    state_store::state_view::cached_state_view::CachedStateView, DbReaderWriter, DbWriter,
    LedgerSummary,
};
use aptos_types::{
    account_config::CORE_CODE_ADDRESS,
    aggregate_signature::AggregateSignature,
    block_executor::{
        config::BlockExecutorConfigFromOnchain,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    block_info::{BlockInfo, GENESIS_EPOCH, GENESIS_ROUND, GENESIS_TIMESTAMP_USECS},
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    on_chain_config::ConfigurationResource,
    state_store::{state_key::StateKey, StateViewId, TStateView},
    timestamp::TimestampResource,
    transaction::{AuxiliaryInfo, AuxiliaryInfoTrait, Transaction},
    waypoint::Waypoint,
};
use aptos_vm::VMBlockExecutor;
use std::sync::Arc;

pub fn generate_waypoint<V: VMBlockExecutor>(
    db: &DbReaderWriter,
    genesis_txn: &Transaction,
) -> Result<Waypoint> {
    let ledger_summary = db.reader.get_pre_committed_ledger_summary()?;

    let committer = calculate_genesis::<V>(db, ledger_summary, genesis_txn)?;
    Ok(committer.waypoint)
}

/// 按 waypoint 决定是否执行并提交 genesis 交易。
///
/// 如果当前 DB 的下一个版本不是 `waypoint.version()`，说明 DB 已经 bootstrap 到更高
/// 版本，或者该节点打算由 state sync 继续追上目标版本，此时跳过 genesis 交易并返回
/// `Ok(None)`。只有当下一个版本正好等于 waypoint 版本时，才本地执行 genesis 交易、
/// 校验生成的 waypoint，并把结果同步提交到 storage。返回的 `LedgerInfo` 是这次
/// bootstrap 产生的 epoch 边界；提交失败会直接返回错误，避免在 waypoint 未落盘时向
/// 上层报告已完成。
pub fn maybe_bootstrap<V: VMBlockExecutor>(
    db: &DbReaderWriter,
    genesis_txn: &Transaction,
    waypoint: Waypoint,
) -> Result<Option<LedgerInfoWithSignatures>> {
    let ledger_summary = db.reader.get_pre_committed_ledger_summary()?;
    // 如果 waypoint 不指向这笔 genesis/hard-fork 交易，它要么已经被本地 DB 覆盖，要么
    // 会由 state sync 后续补齐；这里不能强行重放，否则会破坏版本连续性。
    if ledger_summary.version().map_or(0, |v| v + 1) != waypoint.version() {
        info!(waypoint = %waypoint, "Skip genesis txn.");
        return Ok(None);
    }

    let committer = calculate_genesis::<V>(db, ledger_summary, genesis_txn)?;
    ensure!(
        waypoint == committer.waypoint(),
        "Waypoint verification failed. Expected {:?}, got {:?}.",
        waypoint,
        committer.waypoint(),
    );
    let ledger_info = committer.output.ledger_info_opt.clone();
    committer.commit()?;
    Ok(ledger_info)
}

pub struct GenesisCommitter {
    // 只保存 writer 侧所有权；读取所需的父状态已经在 calculate_genesis 阶段固定下来。
    db: Arc<dyn DbWriter>,
    // 完整的 genesis/hard-fork chunk，包含状态、transaction accumulator 和结尾 LI。
    output: ExecutedChunk,
    // 从结尾 LI 派生出的 epoch-boundary waypoint，用于调用方在 commit 前校验。
    waypoint: Waypoint,
}

impl GenesisCommitter {
    pub fn new(db: Arc<dyn DbWriter>, output: ExecutedChunk) -> Result<Self> {
        let ledger_info = output
            .ledger_info_opt
            .as_ref()
            .ok_or_else(|| anyhow!("LedgerInfo missing."))?
            .ledger_info();
        let waypoint = Waypoint::new_epoch_boundary(ledger_info)?;

        Ok(Self {
            db,
            output,
            waypoint,
        })
    }

    pub fn waypoint(&self) -> Waypoint {
        self.waypoint
    }

    pub fn commit(self) -> Result<()> {
        self.db.save_transactions(
            self.output
                .output
                .expect_complete_result()
                .as_chunk_to_commit(),
            self.output.ledger_info_opt.as_ref(),
            true, /* sync_commit */
        )?;
        info!("Genesis commited.");
        // 到这里 DB 已经写入 genesis/hard-fork 结果。后续不能再执行可能失败的校验或日志
        // 依赖逻辑，否则调用方可能看到错误并尝试重跑，而 storage 中的版本边界已经推进；
        // 正确恢复方式是重启后从 DB 的 pre-committed summary 继续。

        Ok(())
    }
}

pub fn calculate_genesis<V: VMBlockExecutor>(
    db: &DbReaderWriter,
    ledger_summary: LedgerSummary,
    genesis_txn: &Transaction,
) -> Result<GenesisCommitter> {
    // DB bootstrapper 支持两种父边界：空 accumulator 上的真正 genesis，以及已有链上的
    // hard fork。后者用于极端情况下 validator quorum 丢失后用新 epoch 边界恢复链。
    let genesis_version = ledger_summary.version().map_or(0, |v| v + 1);
    let base_state_view = CachedStateView::new(
        StateViewId::Miscellaneous,
        Arc::clone(&db.reader),
        ledger_summary.state.latest().clone(),
    )?;

    let epoch = if genesis_version == 0 {
        GENESIS_EPOCH
    } else {
        get_state_epoch(&base_state_view)?
    };

    let execution_output = DoGetExecutionOutput::by_transaction_execution::<V>(
        &V::new(),
        vec![genesis_txn.clone().into()].into(),
        // TODO(grao): 将来 hard fork 可能需要 auxiliary info；当前 genesis/hard-fork 路径
        // 没有额外辅助数据。
        vec![AuxiliaryInfo::new_empty()],
        &ledger_summary.state,
        base_state_view,
        BlockExecutorConfigFromOnchain::new_no_block_limit(),
        TransactionSliceMetadata::unknown(),
    )?;
    ensure!(
        execution_output.num_transactions_to_commit() != 0,
        "Genesis txn execution failed."
    );
    ensure!(
        execution_output.next_epoch_state.is_some(),
        "Genesis txn didn't output reconfig event."
    );

    let output = ApplyExecutionOutput::run(execution_output, ledger_summary, db.reader.as_ref())?;
    let timestamp_usecs = if genesis_version == 0 {
        // TODO(aldenhu): 在使用真实时间戳并校验链上 epoch 前，需要先修复现有测试。
        GENESIS_TIMESTAMP_USECS
    } else {
        let state_view = CachedStateView::new(
            StateViewId::Miscellaneous,
            Arc::clone(&db.reader),
            output.result_state().latest().clone(),
        )?;
        let next_epoch = epoch
            .checked_add(1)
            .ok_or_else(|| format_err!("integer overflow occurred"))?;
        ensure!(
            next_epoch == get_state_epoch(&state_view)?,
            "Genesis txn didn't bump epoch."
        );
        get_state_timestamp(&state_view)?
    };

    let ledger_info_with_sigs = LedgerInfoWithSignatures::new(
        LedgerInfo::new(
            BlockInfo::new(
                epoch,
                GENESIS_ROUND,
                genesis_block_id(),
                output
                    .ensure_ledger_update_output()?
                    .transaction_accumulator
                    .root_hash(),
                genesis_version,
                timestamp_usecs,
                output.execution_output.next_epoch_state.clone(),
            ),
            genesis_block_id(), /* consensus_data_hash */
        ),
        AggregateSignature::empty(), /* signatures */
    );
    let executed_chunk = ExecutedChunk {
        output,
        ledger_info_opt: Some(ledger_info_with_sigs),
    };

    let committer = GenesisCommitter::new(db.writer.clone(), executed_chunk)?;
    info!(
        "Genesis calculated: ledger_info_with_sigs {:?}, waypoint {:?}",
        &committer.output.ledger_info_opt, committer.waypoint,
    );
    Ok(committer)
}

fn get_state_timestamp(state_view: &CachedStateView) -> Result<u64> {
    let rsrc_bytes = &state_view
        .get_state_value_bytes(&StateKey::resource_typed::<TimestampResource>(
            &CORE_CODE_ADDRESS,
        )?)?
        .ok_or_else(|| format_err!("TimestampResource missing."))?;
    let rsrc = bcs::from_bytes::<TimestampResource>(rsrc_bytes)?;
    Ok(rsrc.timestamp.microseconds)
}

fn get_state_epoch(state_view: &CachedStateView) -> Result<u64> {
    let rsrc_bytes = &state_view
        .get_state_value_bytes(&StateKey::on_chain_config::<ConfigurationResource>()?)?
        .ok_or_else(|| format_err!("ConfigurationResource missing."))?;
    let rsrc = bcs::from_bytes::<ConfigurationResource>(rsrc_bytes)?;
    Ok(rsrc.epoch())
}

fn genesis_block_id() -> HashValue {
    HashValue::zero()
}
