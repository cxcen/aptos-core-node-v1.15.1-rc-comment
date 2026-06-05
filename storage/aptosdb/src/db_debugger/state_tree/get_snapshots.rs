// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 列出本地 state Merkle DB 中早于给定 version 的 snapshot versions。
//!
//! 该列表来自本地 metadata/树状态，适合选择调试起点；是否可作为 restore snapshot
//! 仍需要 proof 和可信 ledger info 验证。

use crate::db_debugger::common::{DbDir, PAGE_SIZE};
use anyhow::Result;
use aptos_types::transaction::Version;
use clap::Parser;

#[derive(Parser)]
#[clap(about = "List state snapshots before input version.")]
pub struct Cmd {
    #[clap(flatten)]
    db_dir: DbDir,

    #[clap(long, default_value_t = 18446744073709551615)]
    next_version: Version,
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        println!(
            "* Looking for state snapshots strictly before version {}. \n",
            self.next_version
        );

        if self.next_version > 0 {
            let db = self.db_dir.open_state_merkle_db()?;

            let mut version = self.next_version - 1;
            for n in 0..PAGE_SIZE {
                let res = db.get_state_snapshot_version_before(version)?;

                if let Some(ver) = res {
                    println!("{} {}", n, ver);
                    if ver == 0 {
                        break;
                    }
                    version = ver - 1;
                } else {
                    break;
                }
            }
        }

        Ok(())
    }
}
