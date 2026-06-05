// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本地 DB checkpoint 命令。
//!
//! 该命令通过 RocksDB hardlink checkpoint 复制当前本地 DB 文件视图，供离线排查或高风险修复前备份。
//! 它不验证 ledger proof，也不向其他节点声明该 checkpoint 可信。

use crate::{db_debugger::common::DbDir, AptosDB};
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use clap::Parser;
use std::{fs, path::PathBuf};

#[derive(Parser)]
#[clap(about = "Make a DB checkpoint by hardlinks.")]
pub struct Cmd {
    #[clap(flatten)]
    db_dir: DbDir,

    #[clap(long, value_parser)]
    output_dir: PathBuf,
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        // checkpoint 输出目录必须不存在，避免把多次备份混到同一个目录中。
        ensure!(!self.output_dir.exists(), "Output dir already exists.");
        fs::create_dir_all(&self.output_dir)?;
        AptosDB::create_checkpoint(self.db_dir, self.output_dir)
    }
}
