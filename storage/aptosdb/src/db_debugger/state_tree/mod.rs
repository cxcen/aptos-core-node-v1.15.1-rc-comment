// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本地 state Merkle tree 查看和校验命令。
//!
//! 这些命令用于列出 snapshot、沿 nibble path 打印节点、查询 leaf，或检查 stale node
//! 是否已经被 pruner 清理。它们面向本地运维排查，不参与状态同步 proof 验证。

mod check_stale_nodes;
mod get_leaf;
mod get_path;
mod get_snapshots;

use aptos_storage_interface::Result;

#[derive(clap::Subcommand)]
pub enum Cmd {
    GetSnapshots(get_snapshots::Cmd),
    GetPath(get_path::Cmd),
    GetLeaf(get_leaf::Cmd),
    CheckStaleNodes(check_stale_nodes::Cmd),
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        match self {
            Self::GetSnapshots(cmd) => Ok(cmd.run()?),
            Self::GetPath(cmd) => cmd.run(),
            Self::GetLeaf(cmd) => cmd.run(),
            Self::CheckStaleNodes(cmd) => cmd.run(),
        }
    }
}
