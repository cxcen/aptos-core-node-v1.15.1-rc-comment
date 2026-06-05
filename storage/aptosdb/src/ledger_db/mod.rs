// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 账本数据库分片的装配层。
//!
//! `LedgerDb` 维护交易、交易信息、写集、事件、交易 accumulator、辅助数据和账本 metadata
//! 等多个 RocksDB 实例。调用者通常是 `AptosDB` 的提交、读取、checkpoint 和 pruner 路径；
//! 本模块负责把这些子库按相同根路径打开，并提供统一的 batch 写入顺序。
//!
//! 安全不变量：
//! - 所有子库共享同一账本版本轴，外层提交路径必须保证同一版本的交易、写集、摘要和 metadata
//!   在同一逻辑提交边界内可见。
//! - pruner progress 只能在 fast sync 完成或后台裁剪确认后推进，不能越过仍需服务的最小可读版本。
//! - 本模块禁止 unsafe；跨线程并行打开数据库时只转移初始化阶段的局部 `Option`，不会暴露部分
//!   初始化完成的 `LedgerDb`。

#![forbid(unsafe_code)]

use crate::{
    db_options::{
        gen_event_cfds, gen_ledger_metadata_cfds, gen_persisted_auxiliary_info_cfds,
        gen_transaction_accumulator_cfds, gen_transaction_auxiliary_data_cfds,
        gen_transaction_cfds, gen_transaction_info_cfds, gen_write_set_cfds,
    },
    event_store::EventStore,
    ledger_db::{
        event_db::EventDb, ledger_metadata_db::LedgerMetadataDb,
        persisted_auxiliary_info_db::PersistedAuxiliaryInfoDb,
        transaction_accumulator_db::TransactionAccumulatorDb,
        transaction_auxiliary_data_db::TransactionAuxiliaryDataDb, transaction_db::TransactionDb,
        transaction_info_db::TransactionInfoDb, write_set_db::WriteSetDb,
    },
};
use aptos_config::config::RocksdbConfig;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_logger::prelude::info;
use aptos_rocksdb_options::gen_rocksdb_options;
use aptos_schemadb::{batch::SchemaBatch, Cache, ColumnFamilyDescriptor, Env, DB};
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::{
    path::{Path, PathBuf},
    sync::Arc,
};

mod event_db;
#[cfg(test)]
mod event_db_test;
pub(crate) mod ledger_metadata_db;
#[cfg(test)]
mod ledger_metadata_db_test;
pub(crate) mod persisted_auxiliary_info_db;
#[cfg(test)]
mod persisted_auxiliary_info_db_test;
pub(crate) mod transaction_accumulator_db;
pub(crate) mod transaction_auxiliary_data_db;
#[cfg(test)]
mod transaction_auxiliary_data_db_test;
pub(crate) mod transaction_db;
#[cfg(test)]
pub(crate) mod transaction_db_test;
pub(crate) mod transaction_info_db;
#[cfg(test)]
mod transaction_info_db_test;
pub(crate) mod write_set_db;
#[cfg(test)]
mod write_set_db_test;

pub const LEDGER_DB_FOLDER_NAME: &str = "ledger_db";
pub const LEDGER_METADATA_DB_NAME: &str = "ledger_metadata_db";
pub const EVENT_DB_NAME: &str = "event_db";
pub const PERSISTED_AUXILIARY_INFO_DB_NAME: &str = "persisted_auxiliary_info_db";
pub const TRANSACTION_ACCUMULATOR_DB_NAME: &str = "transaction_accumulator_db";
pub const TRANSACTION_AUXILIARY_DATA_DB_NAME: &str = "transaction_auxiliary_data_db";
pub const TRANSACTION_DB_NAME: &str = "transaction_db";
pub const TRANSACTION_INFO_DB_NAME: &str = "transaction_info_db";
pub const WRITE_SET_DB_NAME: &str = "write_set_db";

#[derive(Debug)]
pub struct LedgerDbSchemaBatches {
    /// `ledger_metadata_db` 的 batch，包含 ledger info、epoch、block 和 usage metadata。
    pub ledger_metadata_db_batches: SchemaBatch,
    /// `event_db` 的 batch，包含事件主表、事件索引和事件 accumulator 更新。
    pub event_db_batches: SchemaBatch,
    /// 持久化辅助信息 batch，与交易版本一一对齐。
    pub persisted_auxiliary_info_db_batches: SchemaBatch,
    /// 交易 accumulator 节点 batch，用于账本证明。
    pub transaction_accumulator_db_batches: SchemaBatch,
    /// 交易辅助数据 batch，保存执行后需要随版本持久化的额外数据。
    pub transaction_auxiliary_data_db_batches: SchemaBatch,
    /// 交易主表和交易查询索引 batch。
    pub transaction_db_batches: SchemaBatch,
    /// `TransactionInfo` 摘要 batch，必须与 accumulator 节点同一逻辑边界写入。
    pub transaction_info_db_batches: SchemaBatch,
    /// 写集 batch，描述状态层需要应用的版本化写入。
    pub write_set_db_batches: SchemaBatch,
}

impl Default for LedgerDbSchemaBatches {
    fn default() -> Self {
        Self {
            ledger_metadata_db_batches: SchemaBatch::new(),
            event_db_batches: SchemaBatch::new(),
            persisted_auxiliary_info_db_batches: SchemaBatch::new(),
            transaction_accumulator_db_batches: SchemaBatch::new(),
            transaction_auxiliary_data_db_batches: SchemaBatch::new(),
            transaction_db_batches: SchemaBatch::new(),
            transaction_info_db_batches: SchemaBatch::new(),
            write_set_db_batches: SchemaBatch::new(),
        }
    }
}

impl LedgerDbSchemaBatches {
    pub fn new() -> Self {
        Self::default()
    }
}

#[derive(Debug)]
pub struct LedgerDb {
    /// ledger info、epoch、block 和状态占用等账本级 metadata。
    ledger_metadata_db: LedgerMetadataDb,
    /// 事件主表、事件索引和事件 accumulator。
    event_db: EventDb,
    /// 与交易版本对齐的持久化辅助信息。
    persisted_auxiliary_info_db: PersistedAuxiliaryInfoDb,
    /// 交易 accumulator 节点，用于交易证明和一致性证明。
    transaction_accumulator_db: TransactionAccumulatorDb,
    /// 交易辅助数据子库。
    transaction_auxiliary_data_db: TransactionAuxiliaryDataDb,
    /// 交易主表及按哈希、按账户等索引。
    transaction_db: TransactionDb,
    /// 每笔交易的提交摘要。
    transaction_info_db: TransactionInfoDb,
    /// VM 执行输出中的写集。
    write_set_db: WriteSetDb,
}

impl LedgerDb {
    pub(crate) fn new<P: AsRef<Path>>(
        db_root_path: P,
        ledger_db_config: RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        persist_write_set_hotness: bool,
    ) -> Result<Self> {
        let ledger_metadata_db_path = Self::metadata_db_path(db_root_path.as_ref());
        let ledger_metadata_db = Arc::new(Self::open_rocksdb(
            ledger_metadata_db_path.clone(),
            LEDGER_METADATA_DB_NAME,
            &ledger_db_config,
            env,
            block_cache,
            readonly,
        )?);

        info!(
            ledger_metadata_db_path = ledger_metadata_db_path,
            "Opened ledger metadata db!"
        );

        let ledger_db_folder = db_root_path.as_ref().join(LEDGER_DB_FOLDER_NAME);

        let mut event_db = None;
        let mut persisted_auxiliary_info_db = None;
        let mut transaction_accumulator_db = None;
        let mut transaction_auxiliary_data_db = None;
        let mut transaction_db = None;
        let mut transaction_info_db = None;
        let mut write_set_db = None;
        THREAD_MANAGER.get_non_exe_cpu_pool().scope(|s| {
            s.spawn(|_| {
                let event_db_raw = Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(EVENT_DB_NAME),
                        EVENT_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                );
                event_db = Some(EventDb::new(
                    event_db_raw.clone(),
                    EventStore::new(event_db_raw),
                ));
            });
            s.spawn(|_| {
                persisted_auxiliary_info_db = Some(PersistedAuxiliaryInfoDb::new(Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(PERSISTED_AUXILIARY_INFO_DB_NAME),
                        PERSISTED_AUXILIARY_INFO_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                )));
            });
            s.spawn(|_| {
                transaction_accumulator_db = Some(TransactionAccumulatorDb::new(Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(TRANSACTION_ACCUMULATOR_DB_NAME),
                        TRANSACTION_ACCUMULATOR_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                )));
            });
            s.spawn(|_| {
                transaction_auxiliary_data_db = Some(TransactionAuxiliaryDataDb::new(Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(TRANSACTION_AUXILIARY_DATA_DB_NAME),
                        TRANSACTION_AUXILIARY_DATA_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                )))
            });
            s.spawn(|_| {
                transaction_db = Some(TransactionDb::new(Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(TRANSACTION_DB_NAME),
                        TRANSACTION_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                )));
            });
            s.spawn(|_| {
                transaction_info_db = Some(TransactionInfoDb::new(Arc::new(
                    Self::open_rocksdb(
                        ledger_db_folder.join(TRANSACTION_INFO_DB_NAME),
                        TRANSACTION_INFO_DB_NAME,
                        &ledger_db_config,
                        env,
                        block_cache,
                        readonly,
                    )
                    .unwrap(),
                )));
            });
            s.spawn(|_| {
                write_set_db = Some(WriteSetDb::new(
                    Arc::new(
                        Self::open_rocksdb(
                            ledger_db_folder.join(WRITE_SET_DB_NAME),
                            WRITE_SET_DB_NAME,
                            &ledger_db_config,
                            env,
                            block_cache,
                            readonly,
                        )
                        .unwrap(),
                    ),
                    persist_write_set_hotness,
                ));
            });
        });

        // TODO(grao): 在这里补充跨子库一致性检查。当前打开阶段假设各子库来自同一次
        // checkpoint 或同一个提交进度；若后续发现进度不一致，应在构造完成前阻止服务读写。

        Ok(Self {
            ledger_metadata_db: LedgerMetadataDb::new(ledger_metadata_db),
            event_db: event_db.unwrap(),
            persisted_auxiliary_info_db: persisted_auxiliary_info_db.unwrap(),
            transaction_accumulator_db: transaction_accumulator_db.unwrap(),
            transaction_auxiliary_data_db: transaction_auxiliary_data_db.unwrap(),
            transaction_db: transaction_db.unwrap(),
            transaction_info_db: transaction_info_db.unwrap(),
            write_set_db: write_set_db.unwrap(),
        })
    }

    pub(crate) fn create_checkpoint(
        db_root_path: impl AsRef<Path>,
        cp_root_path: impl AsRef<Path>,
    ) -> Result<()> {
        let ledger_db = Self::new(
            db_root_path,
            RocksdbConfig::default(),
            None,
            None,
            /*readonly=*/ false,
            /*persist_write_set_hotness=*/ false,
        )?;
        let cp_ledger_db_folder = cp_root_path.as_ref().join(LEDGER_DB_FOLDER_NAME);

        info!("Creating ledger_db checkpoint at: {cp_ledger_db_folder:?}");

        std::fs::remove_dir_all(&cp_ledger_db_folder).unwrap_or(());
        std::fs::create_dir_all(&cp_ledger_db_folder).unwrap_or(());

        ledger_db
            .metadata_db()
            .create_checkpoint(Self::metadata_db_path(cp_root_path.as_ref()))?;

        ledger_db
            .event_db()
            .create_checkpoint(cp_ledger_db_folder.join(EVENT_DB_NAME))?;
        ledger_db
            .persisted_auxiliary_info_db()
            .create_checkpoint(cp_ledger_db_folder.join(PERSISTED_AUXILIARY_INFO_DB_NAME))?;
        ledger_db
            .transaction_accumulator_db()
            .create_checkpoint(cp_ledger_db_folder.join(TRANSACTION_ACCUMULATOR_DB_NAME))?;
        ledger_db
            .transaction_auxiliary_data_db()
            .create_checkpoint(cp_ledger_db_folder.join(TRANSACTION_AUXILIARY_DATA_DB_NAME))?;
        ledger_db
            .transaction_db()
            .create_checkpoint(cp_ledger_db_folder.join(TRANSACTION_DB_NAME))?;
        ledger_db
            .transaction_info_db()
            .create_checkpoint(cp_ledger_db_folder.join(TRANSACTION_INFO_DB_NAME))?;
        ledger_db
            .write_set_db()
            .create_checkpoint(cp_ledger_db_folder.join(WRITE_SET_DB_NAME))?;

        Ok(())
    }

    // 仅供 fast sync 完成后调用，用同一个版本推进所有 ledger 子 pruner 的持久化进度和内存基线。
    // 该操作不删除数据，只记录“此版本以前可视为已同步且可按配置裁剪”的边界。
    pub(crate) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        info!("Fast sync is done, writing pruner progress {version} for all ledger sub pruners.");
        self.event_db.write_pruner_progress(version)?;
        self.persisted_auxiliary_info_db
            .write_pruner_progress(version)?;
        self.transaction_accumulator_db
            .write_pruner_progress(version)?;
        self.transaction_auxiliary_data_db
            .write_pruner_progress(version)?;
        self.transaction_db.write_pruner_progress(version)?;
        self.transaction_info_db.write_pruner_progress(version)?;
        self.write_set_db.write_pruner_progress(version)?;
        self.ledger_metadata_db.write_pruner_progress(version)?;

        Ok(())
    }

    pub(crate) fn metadata_db(&self) -> &LedgerMetadataDb {
        &self.ledger_metadata_db
    }

    pub(crate) fn metadata_db_raw(&self) -> &DB {
        self.ledger_metadata_db.db()
    }

    // TODO(grao): 分片迁移完成后移除该裸 DB 入口，调用方应通过 `LedgerMetadataDb` 的类型化接口访问。
    pub(crate) fn metadata_db_arc(&self) -> Arc<DB> {
        self.ledger_metadata_db.db_arc()
    }

    pub(crate) fn event_db(&self) -> &EventDb {
        &self.event_db
    }

    // TODO(grao): 分片迁移完成后移除该裸 DB 入口，避免外部绕过 `EventDb` 的索引和 accumulator 约束。
    pub(crate) fn event_db_raw(&self) -> &DB {
        self.event_db.db()
    }

    pub(crate) fn persisted_auxiliary_info_db(&self) -> &PersistedAuxiliaryInfoDb {
        &self.persisted_auxiliary_info_db
    }

    pub(crate) fn persisted_auxiliary_info_db_raw(&self) -> &DB {
        self.persisted_auxiliary_info_db.db()
    }

    pub(crate) fn transaction_accumulator_db(&self) -> &TransactionAccumulatorDb {
        &self.transaction_accumulator_db
    }

    pub(crate) fn transaction_accumulator_db_raw(&self) -> &DB {
        self.transaction_accumulator_db.db()
    }

    pub(crate) fn transaction_auxiliary_data_db(&self) -> &TransactionAuxiliaryDataDb {
        &self.transaction_auxiliary_data_db
    }

    pub(crate) fn transaction_auxiliary_data_db_raw(&self) -> &DB {
        self.transaction_auxiliary_data_db.db()
    }

    pub(crate) fn transaction_db(&self) -> &TransactionDb {
        &self.transaction_db
    }

    // TODO(grao): 分片迁移完成后移除该裸 DB 入口，交易表写入应集中在 `TransactionDb` 中维护索引一致性。
    pub(crate) fn transaction_db_raw(&self) -> &DB {
        self.transaction_db.db()
    }

    pub(crate) fn transaction_info_db(&self) -> &TransactionInfoDb {
        &self.transaction_info_db
    }

    pub(crate) fn transaction_info_db_raw(&self) -> &DB {
        self.transaction_info_db.db()
    }

    pub(crate) fn write_set_db(&self) -> &WriteSetDb {
        &self.write_set_db
    }

    pub(crate) fn write_set_db_raw(&self) -> &DB {
        self.write_set_db.db()
    }

    fn open_rocksdb(
        path: PathBuf,
        name: &str,
        db_config: &RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
    ) -> Result<DB> {
        let db = if readonly {
            DB::open_cf_readonly(
                gen_rocksdb_options(db_config, env, true),
                path.clone(),
                name,
                Self::gen_cfds_by_name(db_config, block_cache, name),
            )?
        } else {
            DB::open_cf(
                gen_rocksdb_options(db_config, env, false),
                path.clone(),
                name,
                Self::gen_cfds_by_name(db_config, block_cache, name),
            )?
        };

        info!("Opened {name} at {path:?}!");

        Ok(db)
    }

    fn gen_cfds_by_name(
        db_config: &RocksdbConfig,
        cache: Option<&Cache>,
        name: &str,
    ) -> Vec<ColumnFamilyDescriptor> {
        match name {
            LEDGER_METADATA_DB_NAME => gen_ledger_metadata_cfds(db_config, cache),
            EVENT_DB_NAME => gen_event_cfds(db_config, cache),
            PERSISTED_AUXILIARY_INFO_DB_NAME => gen_persisted_auxiliary_info_cfds(db_config, cache),
            TRANSACTION_ACCUMULATOR_DB_NAME => gen_transaction_accumulator_cfds(db_config, cache),
            TRANSACTION_AUXILIARY_DATA_DB_NAME => {
                gen_transaction_auxiliary_data_cfds(db_config, cache)
            },
            TRANSACTION_DB_NAME => gen_transaction_cfds(db_config, cache),
            TRANSACTION_INFO_DB_NAME => gen_transaction_info_cfds(db_config, cache),
            WRITE_SET_DB_NAME => gen_write_set_cfds(db_config, cache),
            _ => unreachable!(),
        }
    }

    fn metadata_db_path<P: AsRef<Path>>(db_root_path: P) -> PathBuf {
        db_root_path
            .as_ref()
            .join(LEDGER_DB_FOLDER_NAME)
            .join("metadata")
    }

    pub fn write_schemas(&self, schemas: LedgerDbSchemaBatches) -> Result<()> {
        self.write_set_db
            .write_schemas(schemas.write_set_db_batches)?;
        self.transaction_info_db
            .write_schemas(schemas.transaction_info_db_batches)?;
        self.transaction_db
            .write_schemas(schemas.transaction_db_batches)?;
        self.persisted_auxiliary_info_db
            .write_schemas(schemas.persisted_auxiliary_info_db_batches)?;
        self.event_db.write_schemas(schemas.event_db_batches)?;
        self.transaction_accumulator_db
            .write_schemas(schemas.transaction_accumulator_db_batches)?;
        self.transaction_auxiliary_data_db
            .write_schemas(schemas.transaction_auxiliary_data_db_batches)?;
        // TODO: 分片迁移完成后移除该特殊顺序入口，由各子库统一通过外层提交器协调。当前顺序保证
        // ledger metadata 最后写入，使读路径不会先看到比子表更靠前的证明边界。
        self.ledger_metadata_db
            .write_schemas(schemas.ledger_metadata_db_batches)
    }
}
