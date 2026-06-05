// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{health_checker::HealthChecker, traits::ServiceManager, RunLocalnet};
use anyhow::Result;
use aptos_faucet_core::server::{FunderKeyEnum, RunConfig};
use async_trait::async_trait;
use clap::Parser;
use maplit::hashset;
use reqwest::Url;
use std::{collections::HashSet, net::Ipv4Addr, path::PathBuf};

/// localnet 中运行 faucet 的参数。
#[derive(Debug, Parser)]
pub struct FaucetArgs {
    /// 不随节点运行 faucet。
    ///
    /// 随节点运行 faucet 便于测试中创建账号并发放资金。
    #[clap(long)]
    pub no_faucet: bool,

    /// 该 flag 当前不执行任何动作，因为默认已经运行 faucet。
    /// 保留它只是为了兼容旧测试；等添加 `--no-faucet` 的变更进入 testnet 分支后可移除。
    #[clap(long, hide = true)]
    pub with_faucet: bool,

    /// faucet 监听端口。
    ///
    /// 运行后可通过 `http://127.0.0.1:<port>/mint` 使用 faucet，例如：
    /// `http//127.0.0.1:8081/mint`
    #[clap(long, default_value_t = 8081)]
    pub faucet_port: u16,

    /// 禁用把 faucet minting 委托给专用账号的行为。
    #[clap(long)]
    pub do_not_delegate: bool,
}

#[derive(Clone, Debug)]
pub struct FaucetManager {
    pub config: RunConfig,
    pub prerequisite_health_checkers: HashSet<HealthChecker>,
}

impl FaucetManager {
    pub fn new(
        args: &RunLocalnet,
        prerequisite_health_checkers: HashSet<HealthChecker>,
        bind_to: Ipv4Addr,
        test_dir: PathBuf,
        node_api_url: Url,
    ) -> Result<Self> {
        Ok(Self {
            config: RunConfig::build_for_cli(
                node_api_url.clone(),
                bind_to.to_string(),
                args.faucet_args.faucet_port,
                FunderKeyEnum::KeyFile(test_dir.join("mint.key")),
                args.faucet_args.do_not_delegate,
                None,
            ),
            prerequisite_health_checkers,
        })
    }
}

#[async_trait]
impl ServiceManager for FaucetManager {
    fn get_name(&self) -> String {
        "Faucet".to_string()
    }

    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        hashset! {HealthChecker::http_checker_from_port(
            self.config.server_config.listen_port,
            self.get_name(),
        )}
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        self.prerequisite_health_checkers.iter().collect()
    }

    async fn run_service(self: Box<Self>) -> Result<()> {
        self.config.run().await
    }
}
