// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    backup::backup_handler::BackupHandler, event_store::EventStore, ledger_db::LedgerDb,
    pruner::LedgerPrunerManager, rocksdb_property_reporter::RocksdbPropertyReporter,
    state_kv_db::StateKvDb, state_merkle_db::StateMerkleDb, state_store::StateStore,
    transaction_store::TransactionStore,
};
use aptos_config::config::{HotStateConfig, PrunerConfig, RocksdbConfigs, StorageDirPaths};
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_logger::prelude::*;
use aptos_schemadb::{batch::SchemaBatch, Cache, Env};
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, transaction::Version};
use std::{path::Path, sync::Arc, time::Instant};
use tokio::sync::watch::Sender;

#[cfg(test)]
mod aptosdb_test;
#[cfg(any(test, feature = "fuzzing"))]
pub mod test_helper;

/// Aptos 物理存储的顶层句柄。
///
/// `AptosDB` 聚合 ledger DB、state KV、state merkle、event、transaction store 和 pruner。
/// 读接口从这些底层列族组合出 Aptos 的核心数据结构；写接口必须按版本连续推进，并通过 writer
/// 锁防止多个 pre-commit 或多个 commit 同时交错写入同一条存储时间线。
pub struct AptosDB {
    pub(crate) ledger_db: Arc<LedgerDb>,
    pub(crate) hot_state_kv_db: Option<Arc<StateKvDb>>,
    pub(crate) state_kv_db: Arc<StateKvDb>,
    pub(crate) event_store: Arc<EventStore>,
    pub(crate) state_store: Arc<StateStore>,
    pub(crate) transaction_store: Arc<TransactionStore>,
    ledger_pruner: LedgerPrunerManager,
    _rocksdb_property_reporter: RocksdbPropertyReporter,
    /// 检测并拒绝并发 `pre_commit_ledger()`。
    ///
    /// 该锁不是为了保护所有 RocksDB 写入的互斥，而是作为提交协议防线：同一时刻只能有一个
    /// pre-commit 序列推进 buffered state 和各列族版本。
    pre_commit_lock: std::sync::Mutex<()>,
    /// 检测并拒绝并发 `commit_ledger()`。
    ///
    /// commit 可与 pre-commit 并行，但两个 commit 不能同时推进 metadata、ledger info 和 pruner
    /// 目标，否则 synced/committed 版本可能乱序。
    commit_lock: std::sync::Mutex<()>,
    update_subscriber: Option<Sender<(Instant, Version)>>,
}

// `DbReader` 的实现以及它依赖的私有读辅助函数。
mod aptosdb_reader;
// `DbWriter` 的实现以及它依赖的私有写辅助函数。
mod aptosdb_writer;
// 读写接口之外的内部构造、恢复和维护方法。
mod aptosdb_internal;
// 仅测试、fuzzing 或 consensus-only 性能测试使用的辅助方法。
#[cfg(any(test, feature = "fuzzing", feature = "consensus-only-perf-test"))]
mod aptosdb_testonly;

#[cfg(feature = "consensus-only-perf-test")]
pub mod fake_aptosdb;

impl AptosDB {
    pub fn open(
        db_paths: StorageDirPaths,
        readonly: bool,
        pruner_config: PrunerConfig,
        rocksdb_configs: RocksdbConfigs,
        buffered_state_target_items: usize,
        max_num_nodes_per_lru_cache_shard: usize,
        internal_indexer_db: Option<InternalIndexerDB>,
        hot_state_config: HotStateConfig,
    ) -> Result<Self> {
        Self::open_internal(
            &db_paths,
            readonly,
            pruner_config,
            rocksdb_configs,
            buffered_state_target_items,
            max_num_nodes_per_lru_cache_shard,
            false,
            internal_indexer_db,
            hot_state_config,
        )
    }

    pub fn open_kv_only(
        db_paths: StorageDirPaths,
        readonly: bool,
        pruner_config: PrunerConfig,
        rocksdb_configs: RocksdbConfigs,
        buffered_state_target_items: usize,
        max_num_nodes_per_lru_cache_shard: usize,
        internal_indexer_db: Option<InternalIndexerDB>,
    ) -> Result<Self> {
        Self::open_internal(
            &db_paths,
            readonly,
            pruner_config,
            rocksdb_configs,
            buffered_state_target_items,
            max_num_nodes_per_lru_cache_shard,
            true,
            internal_indexer_db,
            HotStateConfig::default(),
        )
    }

    pub fn open_dbs(
        db_paths: &StorageDirPaths,
        rocksdb_configs: RocksdbConfigs,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        max_num_nodes_per_lru_cache_shard: usize,
        hot_state_config: HotStateConfig,
    ) -> Result<(
        LedgerDb,
        Option<StateMerkleDb>,
        StateMerkleDb,
        Option<StateKvDb>,
        StateKvDb,
    )> {
        let ledger_db = LedgerDb::new(
            db_paths.ledger_db_root_path(),
            rocksdb_configs.ledger_db_config,
            env,
            block_cache,
            readonly,
            hot_state_config.persist_hotness_in_write_set,
        )?;
        let hot_state_kv_db = if !readonly {
            Some(StateKvDb::new(
                db_paths,
                rocksdb_configs.state_kv_db_config,
                env,
                block_cache,
                readonly,
                /* is_hot = */ true,
                hot_state_config.delete_on_restart,
            )?)
        } else {
            None
        };
        let state_kv_db = StateKvDb::new(
            db_paths,
            rocksdb_configs.state_kv_db_config,
            env,
            block_cache,
            readonly,
            /* is_hot = */ false,
            /* delete_on_restart = */ false,
        )?;
        let hot_state_merkle_db = if !readonly {
            Some(StateMerkleDb::new(
                db_paths,
                rocksdb_configs.state_merkle_db_config,
                env,
                block_cache,
                readonly,
                max_num_nodes_per_lru_cache_shard,
                /* is_hot = */ true,
                hot_state_config.delete_on_restart,
            )?)
        } else {
            None
        };
        let state_merkle_db = StateMerkleDb::new(
            db_paths,
            rocksdb_configs.state_merkle_db_config,
            env,
            block_cache,
            readonly,
            max_num_nodes_per_lru_cache_shard,
            /* is_hot = */ false,
            /* delete_on_restart = */ false,
        )?;

        Ok((
            ledger_db,
            hot_state_merkle_db,
            state_merkle_db,
            hot_state_kv_db,
            state_kv_db,
        ))
    }

    pub fn add_version_update_subscriber(
        &mut self,
        sender: Sender<(Instant, Version)>,
    ) -> Result<()> {
        self.update_subscriber = Some(sender);
        Ok(())
    }

    /// 创建备份读取句柄。
    ///
    /// 返回的 `BackupHandler` 持有 state store 和 ledger DB 的 `Arc`，可在调用方生命周期内独立读取
    /// 快照和账本数据；它不拥有写入权限，也不改变 pruner 进度。
    pub fn get_backup_handler(&self) -> BackupHandler {
        BackupHandler::new(Arc::clone(&self.state_store), Arc::clone(&self.ledger_db))
    }

    /// 在指定目录创建物理 DB checkpoint。
    ///
    /// checkpoint 会分别覆盖 ledger、state KV、hot state KV、state merkle 和 hot state merkle。
    /// 调用方必须确保源 DB 路径稳定且目标目录可写；该函数只创建 RocksDB checkpoint，不推进任何
    /// ledger version。
    pub fn create_checkpoint(db_path: impl AsRef<Path>, cp_path: impl AsRef<Path>) -> Result<()> {
        let start = Instant::now();

        info!("Creating checkpoint for AptosDB.");

        LedgerDb::create_checkpoint(db_path.as_ref(), cp_path.as_ref())?;
        StateKvDb::create_checkpoint(db_path.as_ref(), cp_path.as_ref(), /* is_hot = */ true)?;
        StateKvDb::create_checkpoint(
            db_path.as_ref(),
            cp_path.as_ref(),
            /* is_hot = */ false,
        )?;
        StateMerkleDb::create_checkpoint(
            db_path.as_ref(),
            cp_path.as_ref(),
            /* is_hot = */ true,
        )?;
        StateMerkleDb::create_checkpoint(
            db_path.as_ref(),
            cp_path.as_ref(),
            /* is_hot = */ false,
        )?;

        info!(
            db_path = db_path.as_ref(),
            cp_path = cp_path.as_ref(),
            time_ms = %start.elapsed().as_millis(),
            "Made AptosDB checkpoint."
        );
        Ok(())
    }

    pub fn commit_genesis_ledger_info(&self, genesis_li: &LedgerInfoWithSignatures) -> Result<()> {
        let ledger_metadata_db = self.ledger_db.metadata_db();
        let current_epoch = ledger_metadata_db
            .get_latest_ledger_info_option()
            .map_or(0, |li| li.ledger_info().next_block_epoch());
        ensure!(
            genesis_li.ledger_info().epoch() == current_epoch && current_epoch == 0,
            "Genesis ledger info epoch is not 0"
        );
        let mut ledger_batch = SchemaBatch::new();
        ledger_metadata_db.put_ledger_info(genesis_li, &mut ledger_batch)?;
        ledger_metadata_db.write_schemas(ledger_batch)
    }
}
