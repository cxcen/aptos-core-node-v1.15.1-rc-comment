// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本地 DB 只读查看命令。
//!
//! `examine` 只打印本地 RocksDB 中的 metadata 或指定 version 原始数据，不校验证明，
//! 也不表示这些数据已经被远端或 waypoint 信任。

mod print_db_versions;
mod print_raw_data_by_version;

use aptos_storage_interface::Result;

#[derive(clap::Subcommand)]
#[clap(about = "Examine databases.")]
pub enum Cmd {
    PrintDbVersions(print_db_versions::Cmd),
    PrintRawDataByVersion(print_raw_data_by_version::Cmd),
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::PrintDbVersions(cmd) => cmd.run(),
            Self::PrintRawDataByVersion(cmd) => cmd.run(),
        }
    }
}
