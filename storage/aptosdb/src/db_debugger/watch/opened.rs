// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 打开本地 AptosDB 并保持进程不退出。
//!
//! 该命令用于观察 DB 被打开后的文件句柄、锁和后台行为。它不是 storage service，
//! 不对外提供读写接口；结束方式是终止该调试进程。

use crate::AptosDB;
use aptos_config::config::StorageConfig;
use aptos_storage_interface::Result;
use clap::Parser;
use std::path::PathBuf;

#[derive(Parser)]
#[clap(about = "Print the version of each types of data.")]
pub struct Cmd {
    #[clap(long, value_parser)]
    db_dir: PathBuf,
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        let mut config = StorageConfig::default();
        config.set_data_dir(self.db_dir);
        config.hot_state_config.delete_on_restart = false;

        // 以普通 AptosDB::open 路径打开本地 DB，便于复现实际打开流程和 RocksDB 锁行为。
        let _db = AptosDB::open(
            config.get_dir_paths(),
            false, /* readonly */
            config.storage_pruner_config,
            config.rocksdb_configs,
            config.buffered_state_target_items,
            config.max_num_nodes_per_lru_cache_shard,
            None,
            config.hot_state_config,
        )
        .expect("Failed to open AptosDB");

        println!("AptosDB opened. Kill to exit.");

        loop {
            // 持有 `_db` 直到进程被外部终止。
            std::thread::sleep(std::time::Duration::from_secs(1));
        }
    }
}
