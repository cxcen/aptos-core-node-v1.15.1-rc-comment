// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    account::create::DEFAULT_FUNDED_COINS,
    common::types::{CliCommand, CliTypedResult, FaucetOptions, ProfileOptions, RestOptions},
};
use aptos_types::account_address::AccountAddress;
use async_trait::async_trait;
use clap::Parser;

/// 通过 faucet 为账号充值。
///
/// 该命令只向 faucet 服务发起请求并等待其交易完成；账号是否创建、实际发放数量和限流策略
/// 由 faucet 服务和链上执行决定，主要用于 local development 和 devnet。
#[derive(Debug, Default, Parser)]
pub struct FundWithFaucet {
    /// 要充值的账号地址。
    ///
    /// 如果账号尚未创建，faucet 可能在充值交易中一并创建。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub account: Option<AccountAddress>,

    /// 请求 faucet 发放的 Octas 数量。
    ///
    /// 实际到账数量可能受 faucet 限制影响，可能小于请求值。
    #[clap(long, default_value_t = DEFAULT_FUNDED_COINS)]
    pub amount: u64,

    #[clap(flatten)]
    pub(crate) faucet_options: FaucetOptions,
    #[clap(flatten)]
    pub(crate) rest_options: RestOptions,
    #[clap(flatten)]
    pub(crate) profile_options: ProfileOptions,
}

#[async_trait]
impl CliCommand<String> for FundWithFaucet {
    fn command_name(&self) -> &'static str {
        "FundWithFaucet"
    }

    async fn execute(self) -> CliTypedResult<String> {
        let address = if let Some(account) = self.account {
            account
        } else {
            self.profile_options.account_address()?
        };
        let client = self.rest_options.client(&self.profile_options)?;
        self.faucet_options
            .fund_account(client, &self.profile_options, self.amount, address)
            .await?;
        return Ok(format!(
            "Added {} Octas to account {}",
            self.amount, address
        ));
    }
}
