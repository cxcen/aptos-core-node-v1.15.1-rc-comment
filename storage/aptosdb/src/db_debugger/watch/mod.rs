// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 保持本地 DB 打开状态的观察命令。
//!
//! 这类命令用于排查文件锁、打开耗时或外部工具与 AptosDB 的交互，不处理请求、不参与共识，
//! 也不执行修复。

mod opened;

use aptos_storage_interface::Result;

#[derive(clap::Subcommand)]
#[clap(about = "Examine databases.")]
pub enum Cmd {
    Opened(opened::Cmd),
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::Opened(cmd) => cmd.run(),
        }
    }
}
