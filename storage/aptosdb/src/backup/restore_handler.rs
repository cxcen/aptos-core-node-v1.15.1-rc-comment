// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    backup::restore_utils,
    ledger_db::LedgerDb,
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema},
    state_restore::{StateSnapshotRestore, StateSnapshotRestoreMode},
    state_store::StateStore,
    AptosDB,
};
use aptos_crypto::HashValue;
use aptos_storage_interface::{DbReader, Result};
use aptos_types::{
    contract_event::ContractEvent,
    ledger_info::LedgerInfoWithSignatures,
    proof::definition::LeafCount,
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{PersistedAuxiliaryInfo, Transaction, TransactionInfo, Version},
    write_set::WriteSet,
};
use std::sync::Arc;

/// 提供 AptosDB 数据恢复功能。
///
/// `RestoreHandler` 是写入端 facade：它把 restore 驱动已经下载并验证过的 ledger infos、
/// transactions、state snapshot 写入本地 DB。可信边界在调用方：waypoint、epoch ending
/// proof、transaction accumulator proof 和 state root proof 必须先验证通过，本类型才应该被调用。
/// 这里的写入用于 bootstrap、state sync v2 或离线恢复，不是生产共识的正常 commit path。
#[derive(Clone)]
pub struct RestoreHandler {
    pub aptosdb: Arc<AptosDB>,
    state_store: Arc<StateStore>,
    ledger_db: Arc<LedgerDb>,
}

impl RestoreHandler {
    pub(crate) fn new(aptosdb: Arc<AptosDB>, state_store: Arc<StateStore>) -> Self {
        Self {
            ledger_db: Arc::clone(&aptosdb.ledger_db),
            aptosdb,
            state_store,
        }
    }

    pub fn get_state_restore_receiver(
        &self,
        version: Version,
        expected_root_hash: HashValue,
        restore_mode: StateSnapshotRestoreMode,
    ) -> Result<StateSnapshotRestore<StateKey, StateValue>> {
        // `expected_root_hash` 应来自已验证的 state root proof；receiver 只负责按该 root
        // 接收 snapshot item 并落盘，不自行决定哪个 root 可信。
        StateSnapshotRestore::new(
            &self.state_store.state_merkle_db,
            &self.state_store,
            version,
            expected_root_hash,
            true, /* async_commit */
            restore_mode,
        )
    }

    pub fn reset_state_store(&self) {
        // 清理本进程内的 state store 缓存，使后续恢复读到刚写入的本地 DB 状态。
        self.state_store.reset();
    }

    pub fn save_ledger_infos(&self, ledger_infos: &[LedgerInfoWithSignatures]) -> Result<()> {
        // 调用方负责验证 ledger info 签名和 waypoint 链接；这里仅持久化。
        restore_utils::save_ledger_infos(self.aptosdb.ledger_db.metadata_db(), ledger_infos, None)
    }

    pub fn confirm_or_save_frozen_subtrees(
        &self,
        num_leaves: LeafCount,
        frozen_subtrees: &[HashValue],
    ) -> Result<()> {
        // frozen subtrees 描述 transaction accumulator 的已冻结前缀；若本地已有节点，
        // restore_utils 会比对 hash，避免把不一致的 accumulator 分支写入同一 DB。
        restore_utils::confirm_or_save_frozen_subtrees(
            self.aptosdb.ledger_db.transaction_accumulator_db_raw(),
            num_leaves,
            frozen_subtrees,
            None,
        )
    }

    pub fn save_transactions(
        &self,
        first_version: Version,
        txns: &[Transaction],
        persisted_aux_info: &[PersistedAuxiliaryInfo],
        txn_infos: &[TransactionInfo],
        events: &[Vec<ContractEvent>],
        write_sets: Vec<WriteSet>,
    ) -> Result<()> {
        // 普通 restore 路径只保存已由 proof 验证过的 transaction chunk，不重放 write set 到 state KV。
        restore_utils::save_transactions(
            self.state_store.clone(),
            self.ledger_db.clone(),
            first_version,
            txns,
            persisted_aux_info,
            txn_infos,
            events,
            write_sets,
            None,
            false,
        )
    }

    pub fn force_state_version_for_kv_restore(&self, version: Option<Version>) -> Result<()> {
        // 仅用于 KV snapshot restore 的恢复/续跑场景，强制设置本地 state version 视图；
        // 它不证明该 version 已被可信 ledger info 承诺。
        self.state_store.init_state_ignoring_summary(version)
    }

    pub fn save_transactions_and_replay_kv(
        &self,
        first_version: Version,
        txns: &[Transaction],
        persisted_aux_info: &[PersistedAuxiliaryInfo],
        txn_infos: &[TransactionInfo],
        events: &[Vec<ContractEvent>],
        write_sets: Vec<WriteSet>,
    ) -> Result<()> {
        // KV replay 用 write set 重建 state KV，适用于缺少完整 KV snapshot 或需要补齐 KV 的恢复模式。
        // replay 的输入仍必须先通过 transaction proof 验证。
        restore_utils::save_transactions(
            self.state_store.clone(),
            self.ledger_db.clone(),
            first_version,
            txns,
            persisted_aux_info,
            txn_infos,
            events,
            write_sets,
            None,
            true,
        )
    }

    pub fn get_next_expected_transaction_version(&self) -> Result<Version> {
        // 读取本地 synced version，帮助 restore 驱动从断点继续下载下一段 transaction。
        Ok(self.aptosdb.get_synced_version()?.map_or(0, |ver| ver + 1))
    }

    pub fn get_state_snapshot_before(
        &self,
        version: Version,
    ) -> Result<Option<(Version, HashValue)>> {
        // 只查询本地已存在的 snapshot root，调用方仍需决定该 snapshot 是否可作为恢复基线。
        self.aptosdb.get_state_snapshot_before(version)
    }

    pub fn get_in_progress_state_kv_snapshot_version(&self) -> Result<Option<Version>> {
        // 从本地 metadata 查找尚未完成的 KV snapshot restore 进度，用于失败后续跑。
        let db = self.aptosdb.state_kv_db.metadata_db_arc();
        let mut iter = db.iter::<DbMetadataSchema>()?;
        iter.seek_to_first();
        while let Some((k, _v)) = iter.next().transpose()? {
            if let DbMetadataKey::StateSnapshotKvRestoreProgress(version) = k {
                return Ok(Some(version));
            }
        }
        Ok(None)
    }
}
