// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! db_debugger 子命令共享的本地 DB 打开和解析工具。
//!
//! 这里的 helper 只面向 CLI 运维工具，不应被生产存储服务复用。默认路径来自 `--db-dir`，
//! 各命令应自行声明是否只读、是否可能修复或截断本地 DB。

use crate::{ledger_db::LedgerDb, state_kv_db::StateKvDb, state_merkle_db::StateMerkleDb};
use aptos_config::config::{RocksdbConfig, StorageDirPaths};
use aptos_storage_interface::Result;
use aptos_types::nibble::{nibble_path::NibblePath, Nibble};
use clap::Parser;
use std::path::{Path, PathBuf};

pub const PAGE_SIZE: usize = 10;

#[derive(Parser, Clone)]
pub struct DbDir {
    // TODO(grao): 在这里支持 path override。
    #[clap(long, value_parser)]
    db_dir: PathBuf,
}

impl DbDir {
    /// 打开本地 state Merkle DB。
    ///
    /// 该 helper 目前以可写方式打开 state Merkle DB，以兼容部分底层打开流程；调用它的
    /// 诊断命令只应读取数据，真正会修改 DB 的命令必须在自己的模块中明确标注风险。
    pub fn open_state_merkle_db(&self) -> Result<StateMerkleDb> {
        let env = None;
        let block_cache = None;
        StateMerkleDb::new(
            &StorageDirPaths::from_path(&self.db_dir),
            RocksdbConfig::default(),
            env,
            block_cache,
            /* read_only = */ false,
            /* max_nodes_per_lru_cache_shard = */ 0,
            /* is_hot = */ false,
            /* delete_on_restart = */ false,
        )
    }

    /// 以只读方式打开本地 state KV DB，用于查询或扫描 snapshot。
    pub fn open_state_kv_db(&self) -> Result<StateKvDb> {
        let env = None;
        let block_cache = None;
        StateKvDb::new(
            &StorageDirPaths::from_path(&self.db_dir),
            RocksdbConfig::default(),
            env,
            block_cache,
            /* read_only = */ true,
            /* is_hot = */ false,
            /* delete_on_restart = */ false,
        )
    }

    /// 以只读方式打开本地 ledger DB，用于 transaction、event、proof 和 metadata 检查。
    pub fn open_ledger_db(&self) -> Result<LedgerDb> {
        let env = None;
        let block_cache = None;
        LedgerDb::new(
            self.db_dir.as_path(),
            RocksdbConfig::default(),
            env,
            block_cache,
            /*readonly=*/ true,
            /*persist_write_set_hotness=*/ false,
        )
    }
}

impl AsRef<Path> for DbDir {
    fn as_ref(&self) -> &Path {
        self.db_dir.as_path()
    }
}

pub fn parse_nibble_path(src: &str) -> Result<NibblePath> {
    // CLI 参数使用十六进制 nibble 串表示 JMT 路径，解析失败会直接返回给调用命令。
    src.chars()
        .map(|c| Ok(Nibble::from(u8::from_str_radix(&c.to_string(), 16)?)))
        .collect()
}
