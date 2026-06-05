// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本地 AptosDB 截断修复命令。
//!
//! 这是高风险、会修改 RocksDB 的离线运维工具，用于把本地 DB 回退到某个已存在的 version。
//! 它不是线上共识回滚机制，也不会通知其他节点或重写链上历史。除非明确选择 opt-out，
//! 命令会先创建 checkpoint；对生产 DB 使用时应先停掉相关进程并确认恢复计划。

use crate::{
    db::AptosDB,
    utils::truncation_helper::{
        get_current_version_in_state_merkle_db, get_state_kv_commit_progress,
    },
};
use aptos_config::config::{HotStateConfig, RocksdbConfigs, StorageDirPaths};
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use claims::assert_le;
use clap::Parser;
use std::{fs, path::PathBuf, sync::Arc};

#[derive(Parser)]
#[clap(about = "Delete all data after the provided version.")]
#[clap(group(clap::ArgGroup::new("backup")
        .required(true)
        .args(&["backup_checkpoint_dir", "opt_out_backup_checkpoint"]),
))]
pub struct Cmd {
    // TODO(grao): 在这里支持 db_path_overrides。
    #[clap(long, value_parser)]
    db_dir: PathBuf,

    #[clap(long)]
    target_version: u64,

    #[clap(long, default_value_t = 1000)]
    ledger_db_batch_size: usize,

    #[clap(long, value_parser, group = "backup")]
    backup_checkpoint_dir: Option<PathBuf>,

    #[clap(long, group = "backup")]
    opt_out_backup_checkpoint: bool,
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        if !self.opt_out_backup_checkpoint {
            // 默认先创建本地 checkpoint，保留截断前的文件视图，便于误操作后恢复。
            let backup_checkpoint_dir = self.backup_checkpoint_dir.unwrap();
            ensure!(
                !backup_checkpoint_dir.exists(),
                "Backup dir already exists."
            );
            println!("Creating backup at: {:?}", &backup_checkpoint_dir);
            fs::create_dir_all(&backup_checkpoint_dir)?;
            AptosDB::create_checkpoint(&self.db_dir, backup_checkpoint_dir)?;
            println!("Done!");
        } else {
            // opt-out 适合已有外部备份或一次性测试；生产 DB 上跳过 checkpoint 风险很高。
            println!("Opted out backup creation!.");
        }

        let db_dir = StorageDirPaths::from_path(&self.db_dir);

        // 打开 DBs 以验证各子 DB 的 progress，并解析实际可截断到的 target_version。
        let mut target_version = self.target_version;
        {
            let (ledger_db, _hot_state_merkle_db, state_merkle_db, _hot_state_kv_db, state_kv_db) =
                AptosDB::open_dbs(
                    &db_dir,
                    RocksdbConfigs::default(),
                    None,
                    None,
                    /*readonly=*/ false,
                    /*max_num_nodes_per_lru_cache_shard=*/ 0,
                    HotStateConfig {
                        delete_on_restart: true,
                        persist_hotness_in_write_set: false,
                        ..HotStateConfig::default()
                    },
                )?;

            let ledger_db = Arc::new(ledger_db);
            let state_merkle_db = Arc::new(state_merkle_db);
            let state_kv_db = Arc::new(state_kv_db);

            let overall_version = ledger_db
                .metadata_db()
                .get_synced_version()
                .expect("DB read failed.")
                .expect("Overall commit progress must exist.");
            let ledger_db_version = ledger_db
                .metadata_db()
                .get_ledger_commit_progress()
                .expect("Current version of ledger db must exist.");
            let state_kv_db_version = get_state_kv_commit_progress(&state_kv_db)?
                .expect("Current version of state kv db must exist.");
            let state_merkle_db_version = get_current_version_in_state_merkle_db(&state_merkle_db)?
                .expect("Current version of state merkle db must exist.");

            assert_le!(overall_version, ledger_db_version);
            assert_le!(overall_version, state_kv_db_version);
            assert_le!(state_merkle_db_version, overall_version);
            assert_le!(target_version, overall_version);

            println!(
                "overall_version: {}, ledger_db_version: {}, state_kv_db_version: {}, \
                 state_merkle_db_version: {}, target_version: {}",
                overall_version,
                ledger_db_version,
                state_kv_db_version,
                state_merkle_db_version,
                target_version,
            );

            if ledger_db.metadata_db().get_usage(target_version).is_err() {
                // state usage/VersionData 不存在时，回退到之前最近的有效 version，
                // 避免截断到一个恢复后无法正确计算 storage usage 的点。
                println!(
                    "Unable to truncate to version {}, since there is no VersionData on that version.",
                    target_version
                );
                println!(
                    "Trying to fallback to the largest valid version before version {}.",
                    target_version,
                );
                target_version = ledger_db
                    .metadata_db()
                    .get_usage_before_or_at(target_version)?
                    .0;
            }
        }

        println!("Starting db truncation to version {}...", target_version);
        // 真正的 destructive 操作集中在 AptosDB::truncate_to_version。
        AptosDB::truncate_to_version(&db_dir, target_version)?;
        println!("Done!");

        Ok(())
    }
}
