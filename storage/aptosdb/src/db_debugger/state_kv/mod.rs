// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本地 state KV 查看和扫描命令。
//!
//! 这些命令以只读方式打开 state KV DB，用于定位某个 state key 的历史值或扫描 snapshot
//! 性能异常。snapshot 是否可信仍由 state root proof 和 ledger info 决定。

mod get_value;
mod scan_snapshot;

use aptos_storage_interface::Result;

#[derive(clap::Subcommand)]
pub enum Cmd {
    GetValue(get_value::Cmd),
    ScanSnapshot(scan_snapshot::Cmd),
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::GetValue(cmd) => cmd.run(),
            Self::ScanSnapshot(cmd) => cmd.run(),
        }
    }
}
