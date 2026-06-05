// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod generate_openapi;
mod run;
mod server_args;
mod validate_config;

use anyhow::Result;
use clap::Subcommand;
use generate_openapi::GenerateOpenapi;
pub use run::{FunderKeyEnum, RunConfig};
use run::{Run, RunSimple};
use validate_config::ValidateConfig;

#[derive(Clone, Debug, Subcommand)]
pub enum Server {
    /// 使用完整 YAML 配置运行 server。
    Run(Run),

    /// 使用 CLI 参数运行简化版 server；表达能力低于完整配置，主要供 local
    /// testnet 搭配使用。
    RunSimple(RunSimple),

    /// 验证 server 配置可被解析和构造。
    ValidateConfig(ValidateConfig),

    /// 生成 OpenAPI spec。
    GenerateOpenapi(GenerateOpenapi),
}

impl Server {
    pub async fn run_command(&self) -> Result<()> {
        let result: Result<()> = match self {
            Server::Run(args) => args.run().await,
            Server::RunSimple(args) => args.run_simple().await,
            Server::GenerateOpenapi(args) => args.generate_openapi().await,
            Server::ValidateConfig(args) => args.validate_config().await,
        };
        result
    }
}
