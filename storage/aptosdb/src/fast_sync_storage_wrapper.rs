// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::AptosDB;
use anyhow::anyhow;
use aptos_config::config::{NodeConfig, StorageDirPaths};
use aptos_crypto::HashValue;
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_infallible::RwLock;
use aptos_storage_interface::{
    chunk_to_commit::ChunkToCommit, DbReader, DbWriter, Result, StateSnapshotReceiver,
};
use aptos_types::{
    ledger_info::LedgerInfoWithSignatures,
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{TransactionOutputListWithProofV2, Version},
};
use either::Either;
use std::{sync::Arc, time::Instant};
use tokio::sync::watch::Sender;
pub const SECONDARY_DB_DIR: &str = "fast_sync_secondary";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FastSyncStatus {
    UNKNOWN,
    STARTED,
    FINISHED,
}

/// [AptosDB] 的 fast sync 启动包装器。
///
/// fast sync 初期需要一个只承载 genesis 的临时库来服务框架账户读取，同时把快照恢复和后续
/// ledger/state 写入导向主库。状态机记录快照恢复是否已经开始/完成，reader 和 writer 依据该
/// 状态选择委托对象，避免把 genesis 读取和恢复中的主库写入混在同一个可见视图里。
pub struct FastSyncStorageWrapper {
    // fast sync 期间只保存 genesis 数据，用于在快照完成前服务框架资源读取。
    temporary_db_with_genesis: Arc<AptosDB>,
    // 用于恢复 fast sync 快照，并承接快照完成后的所有读写。
    db_for_fast_sync: Arc<AptosDB>,
    // 记录 fast sync 阶段，reader/writer 根据它决定委托到临时库还是主库。
    fast_sync_status: Arc<RwLock<FastSyncStatus>>,
}

impl FastSyncStorageWrapper {
    /// 如果主库为空且配置为 fast sync，则返回 `FastSyncStorageWrapper`；否则直接返回
    /// `AptosDB`。
    ///
    /// 包装器只在全新节点启动快照同步时存在：主库用于快照和后续提交，secondary DB 保存
    /// genesis，以便恢复完成前仍可读取框架状态。
    pub fn initialize_dbs(
        config: &NodeConfig,
        internal_indexer_db: Option<InternalIndexerDB>,
        update_sender: Option<Sender<(Instant, Version)>>,
    ) -> Result<Either<AptosDB, Self>> {
        let mut db_main = AptosDB::open(
            config.storage.get_dir_paths(),
            /*readonly=*/ false,
            config.storage.storage_pruner_config,
            config.storage.rocksdb_configs,
            config.storage.buffered_state_target_items,
            config.storage.max_num_nodes_per_lru_cache_shard,
            internal_indexer_db,
            config.storage.hot_state_config,
        )
        .map_err(|err| anyhow!("fast sync DB failed to open {}", err))?;
        if let Some(sender) = update_sender {
            db_main.add_version_update_subscriber(sender)?;
        }

        let mut db_dir = config.storage.dir();
        // 只有空库且启用 fast sync 时才创建第二个 DB；已有数据说明节点应按普通 AptosDB 启动。
        if config
            .state_sync
            .state_sync_driver
            .bootstrapping_mode
            .is_fast_sync()
            && (db_main
                .ledger_db
                .metadata_db()
                .get_synced_version()?
                .map_or(0, |v| v)
                == 0)
        {
            db_dir.push(SECONDARY_DB_DIR);
            let secondary_db = AptosDB::open(
                StorageDirPaths::from_path(db_dir.as_path()),
                /*readonly=*/ false,
                config.storage.storage_pruner_config,
                config.storage.rocksdb_configs,
                config.storage.buffered_state_target_items,
                config.storage.max_num_nodes_per_lru_cache_shard,
                None,
                config.storage.hot_state_config,
            )
            .map_err(|err| anyhow!("Secondary DB failed to open {}", err))?;

            Ok(Either::Right(FastSyncStorageWrapper {
                temporary_db_with_genesis: Arc::new(secondary_db),
                db_for_fast_sync: Arc::new(db_main),
                fast_sync_status: Arc::new(RwLock::new(FastSyncStatus::UNKNOWN)),
            }))
        } else {
            Ok(Either::Left(db_main))
        }
    }

    pub fn get_fast_sync_db(&self) -> Arc<AptosDB> {
        self.db_for_fast_sync.clone()
    }

    pub fn get_temporary_db_with_genesis(&self) -> Arc<AptosDB> {
        self.temporary_db_with_genesis.clone()
    }

    pub fn get_fast_sync_status(&self) -> FastSyncStatus {
        *self.fast_sync_status.read()
    }

    /// 检查 fast sync 快照是否已经完成；完成后 reader 也切到主库。
    fn is_fast_sync_bootstrap_finished(&self) -> bool {
        let status = self.get_fast_sync_status();
        status == FastSyncStatus::FINISHED
    }

    /// 检查 fast sync 快照是否已经开始；开始后 writer 必须写主库。
    fn is_fast_sync_bootstrap_started(&self) -> bool {
        let status = self.get_fast_sync_status();
        status == FastSyncStatus::STARTED
    }

    pub(crate) fn get_aptos_db_read_ref(&self) -> &AptosDB {
        if self.is_fast_sync_bootstrap_finished() {
            self.db_for_fast_sync.as_ref()
        } else {
            self.temporary_db_with_genesis.as_ref()
        }
    }

    pub(crate) fn get_aptos_db_write_ref(&self) -> &AptosDB {
        if self.is_fast_sync_bootstrap_started() || self.is_fast_sync_bootstrap_finished() {
            self.db_for_fast_sync.as_ref()
        } else {
            self.temporary_db_with_genesis.as_ref()
        }
    }
}

impl DbWriter for FastSyncStorageWrapper {
    fn get_state_snapshot_receiver(
        &self,
        version: Version,
        expected_root_hash: HashValue,
    ) -> Result<Box<dyn StateSnapshotReceiver<StateKey, StateValue>>> {
        *self.fast_sync_status.write() = FastSyncStatus::STARTED;
        self.get_aptos_db_write_ref()
            .get_state_snapshot_receiver(version, expected_root_hash)
    }

    fn finalize_state_snapshot(
        &self,
        version: Version,
        output_with_proof: TransactionOutputListWithProofV2,
        ledger_infos: &[LedgerInfoWithSignatures],
    ) -> Result<()> {
        let status = self.get_fast_sync_status();
        assert_eq!(status, FastSyncStatus::STARTED);
        self.get_aptos_db_write_ref().finalize_state_snapshot(
            version,
            output_with_proof,
            ledger_infos,
        )?;
        let mut status = self.fast_sync_status.write();
        *status = FastSyncStatus::FINISHED;
        Ok(())
    }

    fn pre_commit_ledger(&self, chunk: ChunkToCommit, sync_commit: bool) -> Result<()> {
        self.get_aptos_db_write_ref()
            .pre_commit_ledger(chunk, sync_commit)
    }

    fn commit_ledger(
        &self,
        version: Version,
        ledger_info_with_sigs: Option<&LedgerInfoWithSignatures>,
        chunk_opt: Option<ChunkToCommit>,
    ) -> Result<()> {
        self.get_aptos_db_write_ref()
            .commit_ledger(version, ledger_info_with_sigs, chunk_opt)
    }
}

impl DbReader for FastSyncStorageWrapper {
    fn get_read_delegatee(&self) -> &dyn DbReader {
        self.get_aptos_db_read_ref()
    }
}
