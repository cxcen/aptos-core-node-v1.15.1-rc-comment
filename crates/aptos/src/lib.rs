// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![deny(unsafe_code)]

pub mod account;
mod aptos_context;
pub mod common;
pub mod config;
pub mod genesis;
pub mod governance;
pub mod node;
pub mod op;
pub mod stake;
#[cfg(any(test, feature = "fuzzing"))]
pub mod test;
pub mod update;
pub mod workspace;

use crate::common::{
    types::{CliCommand, CliError, CliResult, CliTypedResult},
    utils::cli_build_information,
};
pub use aptos_context::RealAptosContext;
use aptos_move_cli::MoveEnv;
use aptos_move_debugger::aptos_debugger::AptosDebugger;
use aptos_workspace_server::WorkspaceCommand;
use async_trait::async_trait;
use clap::Parser;
use std::{collections::BTreeMap, sync::Arc};

/// 创建已接入 `RealAptosContext` 和 debugger 的完整 `MoveEnv`。
///
/// 当主 CLI 分发之外需要构造 Move CLI 命令（例如 `RunScript`、`RunFunction`）时使用。
/// 该环境会让 Move 子命令复用 Aptos CLI 的 profile、REST client、交易选项和本地模拟路径。
pub fn create_move_env() -> Arc<MoveEnv> {
    Arc::new(MoveEnv::new(
        Box::new(RealAptosContext),
        Box::new(|client| Ok(Box::new(AptosDebugger::rest_client(client)?))),
    ))
}

/// 用于开发、链上交互和节点运维的 Aptos CLI 顶层命令。
#[derive(Parser)]
#[clap(name = "aptos", author, version, propagate_version = true, styles = aptos_cli_common::aptos_cli_style())]
pub enum Tool {
    #[clap(subcommand)]
    Account(account::AccountTool),
    #[clap(subcommand)]
    Config(config::ConfigTool),
    #[clap(subcommand)]
    Genesis(genesis::GenesisTool),
    #[clap(subcommand)]
    Governance(governance::GovernanceTool),
    Info(InfoTool),
    Init(common::init::InitTool),
    #[clap(subcommand)]
    Key(op::key::KeyTool),
    #[clap(subcommand)]
    Move(aptos_move_cli::MoveTool),
    #[clap(subcommand)]
    Multisig(account::MultisigAccountTool),
    #[clap(subcommand)]
    Node(node::NodeTool),
    #[clap(subcommand)]
    Stake(stake::StakeTool),
    #[clap(subcommand)]
    Update(update::UpdateTool),
    #[clap(subcommand, hide(true))]
    Workspace(WorkspaceCommand),
}

impl Tool {
    pub async fn execute(self) -> CliResult {
        use Tool::*;
        match self {
            Account(tool) => tool.execute().await,
            Config(tool) => tool.execute().await,
            Genesis(tool) => tool.execute().await,
            Governance(tool) => tool.execute().await,
            Info(tool) => tool.execute_serialized().await,
            // TODO: 完全替换为 config init。
            Init(tool) => tool.execute_serialized_success().await,
            Key(tool) => tool.execute().await,
            Move(tool) => tool.execute(create_move_env()).await,
            Multisig(tool) => tool.execute().await,
            Node(tool) => tool.execute().await,
            Stake(tool) => tool.execute().await,
            Update(tool) => tool.execute().await,
            Workspace(workspace) => {
                let start_time = std::time::Instant::now();
                let result: CliTypedResult<()> = workspace
                    .run()
                    .await
                    .map_err(|e| CliError::UnexpectedError(format!("{:#}", e)));
                aptos_cli_common::to_common_success_result("Workspace", start_time, result, true)
                    .await
            },
        }
    }
}

/// 展示 CLI 构建信息。
///
/// 该信息可用于排障，也可帮助判断 CLI 与节点或工具版本是否兼容。
#[derive(Parser)]
pub struct InfoTool {}

#[async_trait]
impl CliCommand<BTreeMap<String, String>> for InfoTool {
    fn command_name(&self) -> &'static str {
        "GetCLIInfo"
    }

    async fn execute(self) -> CliTypedResult<BTreeMap<String, String>> {
        Ok(cli_build_information())
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    Tool::command().debug_assert()
}
