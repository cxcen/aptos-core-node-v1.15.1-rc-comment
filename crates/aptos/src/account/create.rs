// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::types::{
    CliCommand, CliTypedResult, TransactionOptions, TransactionOptionsExt, TransactionSummary,
};
use aptos_cached_packages::aptos_stdlib;
use aptos_types::account_address::AccountAddress;
use async_trait::async_trait;
use clap::Parser;

// 默认充值数量为 1 APT。
pub const DEFAULT_FUNDED_COINS: u64 = 100_000_000;

/// 在链上创建新账号。
///
/// 账号既可以通过转账隐式创建，也可以显式调用 create account。此命令只构造并提交
/// 显式创建账号交易；新账号不会自带余额，后续需另行转账或通过 faucet 充值。
#[derive(Debug, Parser)]
pub struct CreateAccount {
    /// 新账号地址。
    #[clap(long, value_parser = crate::common::types::load_account_arg)]
    pub(crate) account: AccountAddress,

    #[clap(flatten)]
    pub(crate) txn_options: TransactionOptions,
}

#[async_trait]
impl CliCommand<TransactionSummary> for CreateAccount {
    fn command_name(&self) -> &'static str {
        "CreateAccount"
    }

    async fn execute(self) -> CliTypedResult<TransactionSummary> {
        let address = self.account;
        self.txn_options
            .submit_transaction(aptos_stdlib::aptos_account_create_account(address))
            .await
            .map(TransactionSummary::from)
    }
}
