// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{Context, Result};
use aptos_faucet_core::funder::{
    ApiConnectionConfig, AssetConfig, FunderTrait, MintAssetConfig, MintFunder,
    TransactionSubmissionConfig, DEFAULT_ASSET_NAME,
};
use aptos_sdk::{
    crypto::ed25519::Ed25519PublicKey,
    types::{
        account_address::AccountAddress, transaction::authenticator::AuthenticationKey,
        LocalAccount,
    },
};
use clap::Parser;
use std::{
    collections::{HashMap, HashSet},
    path::PathBuf,
    str::FromStr,
};
use tokio::sync::RwLock;

#[tokio::main]
async fn main() -> Result<()> {
    aptos_logger::Logger::new()
        .level(aptos_logger::Level::Warn)
        .init();
    let args: FaucetCliArgs = FaucetCliArgs::parse();
    args.run().await
}

#[derive(Debug, Parser)]
#[clap(name = "aptos-faucet-cli", author, version)]
pub struct FaucetCliArgs {
    #[clap(flatten)]
    api_connection_args: ApiConnectionConfig,

    /// 要 mint 的数量，单位为 OCTA。
    #[clap(long)]
    pub amount: u64,

    /// 接收 mint 的账户地址列表，用逗号分隔。
    #[clap(long)]
    pub accounts: String,

    /// 发送 mint 交易的账户地址。例如 testnet 上可能是 `a550c18`；未设置时
    /// 使用私钥对应的账户地址。如果仍使用 root key 但未正确设置，会导致失败。
    #[clap(long)]
    pub mint_account_address: Option<AccountAddress>,

    /// mint 私钥文件路径。手动生成 keypair 可使用 generate-key：
    /// `cargo run -p generate-keypair -- -o <output_file_path>`
    #[clap(long, default_value = "/opt/aptos/etc/mint.key")]
    pub key_file_path: PathBuf,

    /// 单笔交易允许消耗的最大 gas，单位为 OCTA。
    #[clap(long, default_value_t = 500_000)]
    pub max_gas_amount: u64,
}

impl FaucetCliArgs {
    async fn run(&self) -> Result<()> {
        // 构造 AssetConfig 以读取 mint 私钥。
        let asset_config = AssetConfig::new(None, self.key_file_path.clone());

        // 从 asset 配置读取网络 root/mint key。
        let key = asset_config.get_key().context("Failed to build root key")?;

        // 构造 MintFunder 启动时使用的本地账户。
        let faucet_account = LocalAccount::new(
            self.mint_account_address.unwrap_or_else(|| {
                AuthenticationKey::ed25519(&Ed25519PublicKey::from(&key)).account_address()
            }),
            key,
            0,
        );

        // 构造 Funder 的交易提交配置。
        let transaction_submission_config = TransactionSubmissionConfig::new(
            30,   // gas_unit_price_ttl_secs
            None, // gas_unit_price_override
            self.max_gas_amount,
            25,   // transaction_expiration_secs
            30,   // wait_for_outstanding_txns_secs
            true, // wait_for_transactions
        );

        // 为默认 asset 创建 mint 配置。
        let base_asset_config = AssetConfig::new(None, self.key_file_path.clone());
        let mint_asset_config = MintAssetConfig::new(
            base_asset_config,
            self.mint_account_address,
            false, // do_not_delegate 为 false，CLI 路径会使用委托账户。
        );

        // 构造只包含默认 asset 的 assets map。
        let mut assets = HashMap::new();
        assets.insert(
            DEFAULT_ASSET_NAME.to_string(),
            (mint_asset_config, RwLock::new(faucet_account)),
        );

        // 构造 MintFunder；后续调用会提交真实 mint 交易。
        let mint_funder = MintFunder::new(
            self.api_connection_args.node_url.clone(),
            self.api_connection_args.api_key.clone(),
            self.api_connection_args.additional_headers.clone(),
            self.api_connection_args.chain_id,
            transaction_submission_config,
            assets,
            DEFAULT_ASSET_NAME.to_string(),
            self.amount,
        );

        // 创建并使用委托账户来持有 mint capability。
        let delegated_account = mint_funder
            .use_delegated_account(DEFAULT_ASSET_NAME)
            .await
            .context("Failed to make MintFunder use delegated account")?;

        // 用持有 mint capability 的委托账户更新默认 asset 账户。
        mint_funder
            .update_asset_account(DEFAULT_ASSET_NAME, delegated_account)
            .await
            .context("Failed to update asset account with delegated account")?;

        let accounts: HashSet<AccountAddress> = self
            .accounts
            .trim()
            .split(',')
            .map(process_account_address)
            .collect();

        // 对每个目标账户提交 mint 交易。
        for account in accounts {
            let response = mint_funder
                .fund(Some(self.amount), account, None, false, false)
                .await;
            match response {
                Ok(response) => println!(
                    "SUCCESS: Account: {}, txn hashes: {:?}",
                    account,
                    response
                        .into_iter()
                        .map(|r| r.committed_hash().to_string())
                        .collect::<Vec<_>>()
                ),
                Err(err) => println!("FAILURE: Account: {} Response: {:#}", account, err),
            }
        }

        Ok(())
    }
}

/// 允许账户地址带 `0x` 前缀。
fn process_account_address(str: &str) -> AccountAddress {
    let str = str.trim();
    if let Ok(address) = AccountAddress::from_str(str) {
        address
    } else {
        panic!("Account address is in an invalid format {}", str)
    }
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    FaucetCliArgs::command().debug_assert()
}
