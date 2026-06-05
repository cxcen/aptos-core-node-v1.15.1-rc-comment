// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! AptosDB 本地调试和运维工具集合。
//!
//! 这些命令通过 CLI 直接打开本地 RocksDB，用于检查版本、证明、state tree、state KV、
//! indexer 数据，或在明确请求时执行 truncate 修复。它们不是 validator 的线上共识、
//! state sync 或 storage service 请求路径；对生产 DB 使用写入型命令前必须先停服并准备 checkpoint。

pub mod checkpoint;
mod common;
mod examine;
pub mod ledger;
pub mod state_kv;
pub mod state_tree;
pub mod truncate;
pub mod validation;
mod watch;

use aptos_storage_interface::Result;
use clap::Parser;

#[derive(Parser)]
pub enum Cmd {
    /// 检查或打印本地 state Merkle tree 结构。
    #[clap(subcommand)]
    StateTree(state_tree::Cmd),

    /// 检查或扫描本地 state KV 数据。
    #[clap(subcommand)]
    StateKv(state_kv::Cmd),

    /// 为本地 AptosDB 创建 checkpoint。
    Checkpoint(checkpoint::Cmd),

    /// 校验本地 ledger accumulator 和 transaction info。
    #[clap(subcommand)]
    Ledger(ledger::Cmd),

    /// 截断本地 DB 到指定 version，属于高风险修复操作。
    Truncate(truncate::Cmd),

    /// 打印本地 DB 版本和指定 version 的原始数据。
    #[clap(subcommand)]
    Examine(examine::Cmd),

    /// 对比本地 AptosDB 与 internal indexer DB。
    #[clap(subcommand)]
    IndexerValidation(validation::Cmd),

    /// 打开并保持本地 DB 句柄，用于观察锁或进程占用。
    #[clap(subcommand)]
    Watch(watch::Cmd),
}

impl Cmd {
    pub fn run(self) -> Result<()> {
        match self {
            Cmd::StateTree(cmd) => cmd.run(),
            Cmd::StateKv(cmd) => cmd.run(),
            Cmd::Checkpoint(cmd) => cmd.run(),
            Cmd::Ledger(cmd) => cmd.run(),
            Cmd::Truncate(cmd) => cmd.run(),
            Cmd::Examine(cmd) => cmd.run(),
            Cmd::IndexerValidation(cmd) => cmd.run(),
            Cmd::Watch(cmd) => cmd.run(),
        }
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    Cmd::command().debug_assert()
}
