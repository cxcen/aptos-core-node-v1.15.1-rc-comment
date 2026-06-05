// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::types::{CliCommand, CliTypedResult};
use aptos_move_cli::ResourceAccountSeed;
use aptos_types::account_address::{create_resource_address, AccountAddress};
use async_trait::async_trait;
use clap::Parser;

/// 推导 resource account 地址。
///
/// 这是纯客户端确定性计算，不会创建 resource account，也不会访问 REST；实际创建仍需提交
/// resource account 交易并由链上验证。
#[derive(Debug, Parser)]
pub struct DeriveResourceAccount {
    /// 创建者账号地址。
    #[clap(long, alias = "account", value_parser = crate::common::types::load_account_arg)]
    pub(crate) address: AccountAddress,

    #[clap(flatten)]
    pub(crate) seed_args: ResourceAccountSeed,
}

#[async_trait]
impl CliCommand<AccountAddress> for DeriveResourceAccount {
    fn command_name(&self) -> &'static str {
        "DeriveResourceAccountAddress"
    }

    async fn execute(self) -> CliTypedResult<AccountAddress> {
        let seed = self.seed_args.seed()?;
        Ok(create_resource_address(self.address, &seed))
    }
}
