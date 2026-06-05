// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::LedgerDb,
    metrics::{
        BACKUP_EPOCH_ENDING_EPOCH, BACKUP_STATE_SNAPSHOT_LEAF_IDX, BACKUP_STATE_SNAPSHOT_VERSION,
        BACKUP_TXN_VERSION,
    },
    state_store::StateStore,
};
use aptos_crypto::hash::HashValue;
use aptos_schemadb::ReadOptions;
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::{
    contract_event::ContractEvent,
    ledger_info::LedgerInfoWithSignatures,
    proof::{SparseMerkleRangeProof, TransactionAccumulatorRangeProof, TransactionInfoWithProof},
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{PersistedAuxiliaryInfo, Transaction, TransactionInfo, Version},
    write_set::WriteSet,
};
use serde::{Deserialize, Serialize};
use std::{fmt, sync::Arc};

/// 返回带有 `fill_cache(false)` 的 `ReadOptions`，适合不应污染 RocksDB block cache
/// 的批量扫描。backup 读取可能跨越大量历史版本，禁用填充 cache 可以降低对在线读路径的影响。
fn no_cache_read_opts() -> ReadOptions {
    let mut opts = ReadOptions::default();
    opts.fill_cache(false);
    opts
}

/// `BackupHandler` 提供 AptosDB 数据备份功能。
///
/// 它是只读导出器：从本地 ledger/state DB 取出数据、proof 和 epoch ending ledger info。
/// 调用方必须把导出的 proof 链接到可信 waypoint 或可信 ledger info 后再把备份视为可信；
/// 本类型不会自行建立信任根，也不会改变生产提交路径。
#[derive(Clone)]
pub struct BackupHandler {
    state_store: Arc<StateStore>,
    ledger_db: Arc<LedgerDb>,
}

impl BackupHandler {
    pub(crate) fn new(state_store: Arc<StateStore>, ledger_db: Arc<LedgerDb>) -> Self {
        Self {
            state_store,
            ledger_db,
        }
    }

    /// 获取一个产出 transaction 范围的迭代器。
    ///
    /// 这里按 version 同步读取 transaction、auxiliary info、transaction info、events 和 write set。
    /// 若任一列缺失，会在迭代时返回错误，避免生成结构不完整的 chunk。该迭代器本身不携带
    /// accumulator proof；调用方需要配合 `get_transaction_range_proof()` 校验 chunk。
    pub fn get_transaction_iter(
        &self,
        start_version: Version,
        num_transactions: usize,
    ) -> Result<
        impl Iterator<
                Item = Result<(
                    Transaction,
                    PersistedAuxiliaryInfo,
                    TransactionInfo,
                    Vec<ContractEvent>,
                    WriteSet,
                )>,
            > + '_,
    > {
        let txn_iter = self
            .ledger_db
            .transaction_db()
            .get_transaction_iter_with_opts(
                start_version,
                num_transactions,
                no_cache_read_opts(),
            )?;
        let mut txn_info_iter = self
            .ledger_db
            .transaction_info_db()
            .get_transaction_info_iter_with_opts(
                start_version,
                num_transactions,
                no_cache_read_opts(),
            )?;
        let mut event_vec_iter = self
            .ledger_db
            .event_db()
            .get_events_by_version_iter_with_opts(
                start_version,
                num_transactions,
                no_cache_read_opts(),
            )?;
        let mut write_set_iter = self.ledger_db.write_set_db().get_write_set_iter_with_opts(
            start_version,
            num_transactions,
            no_cache_read_opts(),
        )?;
        let mut persisted_aux_info_iter = self
            .ledger_db
            .persisted_auxiliary_info_db()
            .get_persisted_auxiliary_info_iter_with_opts(
                start_version,
                num_transactions,
                no_cache_read_opts,
            )?;

        let zipped = txn_iter.enumerate().map(move |(idx, txn_res)| {
            let version = start_version + idx as u64; // 这里不可能溢出，因为构造 txn_iter 时已经检查过。

            let txn = txn_res?;
            let txn_info = txn_info_iter.next().ok_or_else(|| {
                AptosDbError::NotFound(format!(
                    "TransactionInfo not found when Transaction exists, version {}",
                    version
                ))
            })??;
            let event_vec = event_vec_iter.next().ok_or_else(|| {
                AptosDbError::NotFound(format!(
                    "Events not found when Transaction exists., version {}",
                    version
                ))
            })??;
            let write_set = write_set_iter.next().ok_or_else(|| {
                AptosDbError::NotFound(format!(
                    "WriteSet not found when Transaction exists, version {}",
                    version
                ))
            })??;
            let persisted_aux_info = persisted_aux_info_iter.next().ok_or_else(|| {
                AptosDbError::NotFound(format!(
                    "PersistedAuxiliaryInfo not found when Transaction exists, version {}",
                    version
                ))
            })??;
            BACKUP_TXN_VERSION.set(version as i64);
            Ok((txn, persisted_aux_info, txn_info, event_vec, write_set))
        });
        Ok(zipped)
    }

    /// 获取 transaction chunk 的证明。
    /// 注意：返回的 `LedgerInfo` 一定位于 `last_version` 所属的同一 epoch。
    /// 调用方需要把该 `LedgerInfo` 的签名链继续验证到可信 waypoint 或已信任的 epoch 变更。
    pub fn get_transaction_range_proof(
        &self,
        first_version: Version,
        last_version: Version,
    ) -> Result<(TransactionAccumulatorRangeProof, LedgerInfoWithSignatures)> {
        ensure!(
            last_version >= first_version,
            "Bad transaction range: [{}, {}]",
            first_version,
            last_version
        );
        let num_transactions = last_version - first_version + 1;
        let ledger_metadata_db = self.ledger_db.metadata_db();
        let epoch = ledger_metadata_db.get_epoch(last_version)?;
        let ledger_info = ledger_metadata_db.get_latest_ledger_info_in_epoch(epoch)?;
        let accumulator_proof = self
            .ledger_db
            .transaction_accumulator_db()
            .get_transaction_range_proof(
                Some(first_version),
                num_transactions,
                ledger_info.ledger_info().version(),
            )?;
        Ok((accumulator_proof, ledger_info))
    }

    /// 获取 state snapshot 中的 item 数量。
    pub fn get_state_item_count(&self, version: Version) -> Result<usize> {
        self.state_store.get_value_count(version)
    }

    /// 遍历 state snapshot 中的 item。
    ///
    /// 返回的是指定 version 的 state key/value 视图切片。snapshot 的 root 需要通过
    /// `get_state_root_proof()` 取得并由调用方验证；单独遍历 item 不构成可信 snapshot。
    pub fn get_state_item_iter(
        &self,
        version: Version,
        start_idx: usize,
        limit: usize,
    ) -> Result<impl Iterator<Item = Result<(StateKey, StateValue)>> + Send + use<>> {
        let iterator = self
            .state_store
            .get_state_key_and_value_iter(version, start_idx)?
            .take(limit)
            .enumerate()
            .map(move |(idx, res)| {
                BACKUP_STATE_SNAPSHOT_VERSION.set(version as i64);
                BACKUP_STATE_SNAPSHOT_LEAF_IDX.set((start_idx + idx) as i64);
                res
            });
        Ok(Box::new(iterator))
    }

    /// 获取用于证明 account 范围的证明。
    ///
    /// 该 proof 只说明从 `rightmost_key` 开始的范围与指定 state root 的关系；state root
    /// 自身仍要通过 transaction info proof 和可信 ledger info 验证。
    pub fn get_account_state_range_proof(
        &self,
        rightmost_key: HashValue,
        version: Version,
    ) -> Result<SparseMerkleRangeProof> {
        self.state_store
            .get_value_range_proof(rightmost_key, version)
    }

    /// 获取 DB 的 epoch 和 committed version。
    ///
    /// 这是本地 metadata 的观测值，适合 backup 客户端决定导出范围；它不是远端节点可接受的
    /// 可信声明，不能替代 ledger info proof。
    pub fn get_db_state(&self) -> Result<Option<DbState>> {
        Ok(self
            .ledger_db
            .metadata_db()
            .get_latest_ledger_info_option()
            .map(|li| DbState {
                epoch: li.ledger_info().epoch(),
                committed_version: li.ledger_info().version(),
            }))
    }

    /// 获取指定 version 的 state root 证明。
    /// 注意：返回的 `LedgerInfo` 一定位于该 version 所属的同一 epoch。
    /// restore 侧通常用这里的 transaction info proof 验证 snapshot root，再把 root 传给
    /// `StateSnapshotRestore` 作为 expected root hash。
    pub fn get_state_root_proof(
        &self,
        version: Version,
    ) -> Result<(TransactionInfoWithProof, LedgerInfoWithSignatures)> {
        let ledger_metadata_db = self.ledger_db.metadata_db();
        let epoch = ledger_metadata_db.get_epoch(version)?;
        let ledger_info = ledger_metadata_db.get_latest_ledger_info_in_epoch(epoch)?;
        let txn_info = self
            .ledger_db
            .transaction_info_db()
            .get_transaction_info_with_proof(
                version,
                ledger_info.ledger_info().version(),
                self.ledger_db.transaction_accumulator_db(),
            )?;

        Ok((txn_info, ledger_info))
    }

    pub fn get_epoch_ending_ledger_info_iter(
        &self,
        start_epoch: u64,
        end_epoch: u64,
    ) -> Result<impl Iterator<Item = Result<LedgerInfoWithSignatures>> + '_> {
        Ok(self
            .ledger_db
            .metadata_db()
            .get_epoch_ending_ledger_info_iter_with_opts(
                start_epoch,
                end_epoch,
                no_cache_read_opts(),
            )?
            .enumerate()
            .map(move |(idx, li)| {
                BACKUP_EPOCH_ENDING_EPOCH.set((start_epoch + idx as u64) as i64);
                li
            }))
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct DbState {
    pub epoch: u64,
    pub committed_version: Version,
}

impl fmt::Display for DbState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "epoch: {}, committed_version: {}",
            self.epoch, self.committed_version,
        )
    }
}
