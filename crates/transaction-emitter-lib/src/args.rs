// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{bail, format_err, Result};
use aptos_config::keys::ConfigKey;
use aptos_crypto::{ed25519::Ed25519PrivateKey, encoding_type::EncodingType};
use aptos_sdk::types::chain_id::ChainId;
use aptos_transaction_generator_lib::AccountType;
use clap::{ArgGroup, Parser};
use serde::{Deserialize, Serialize};
use std::{
    convert::TryFrom,
    fs::File,
    io::{BufRead, BufReader},
    path::Path,
};
use url::Url;

const DEFAULT_API_PORT: u16 = 8080;

#[derive(Clone, Debug, Default, Deserialize, Parser, Serialize)]
pub struct CoinSourceArgs {
    /// 用于 mint coin 的 `Ed25519PrivateKey`，兼容旧的 mint 参数名。
    #[clap(long, value_parser = ConfigKey::<Ed25519PrivateKey>::from_encoded_string)]
    pub mint_key: Option<ConfigKey<Ed25519PrivateKey>>,

    #[clap(long, conflicts_with = "mint_key")]
    pub mint_file: Option<String>,

    /// 用于提供压测资金来源的 `Ed25519PrivateKey`，不一定是 root account。
    #[clap(long, value_parser = ConfigKey::<Ed25519PrivateKey>::from_encoded_string, conflicts_with_all = &["mint_key", "mint_file"])]
    pub coin_source_key: Option<ConfigKey<Ed25519PrivateKey>>,

    #[clap(long, conflicts_with_all = &["mint_key", "mint_file", "coin_source_key"])]
    pub coin_source_file: Option<String>,
}

impl CoinSourceArgs {
    pub fn get_private_key(&self) -> Result<(Ed25519PrivateKey, bool)> {
        match (
            &self.mint_key,
            &self.mint_file,
            &self.coin_source_key,
            &self.coin_source_file,
        ) {
            (Some(key), None, None, None) => Ok((key.private_key(), true)),
            (None, Some(path), None, None) => Ok((
                EncodingType::BCS
                    .load_key::<Ed25519PrivateKey>("mint key pair", Path::new(path))?,
                true,
            )),
            (None, None, Some(key), None) => Ok((key.private_key(), false)),
            (None, None, None, Some(path)) => Ok((
                EncodingType::BCS
                    .load_key::<Ed25519PrivateKey>("mint key pair", Path::new(path))?,
                false,
            )),
            _ => Err(anyhow::anyhow!("Please provide exactly one of mint-key, mint-file, coin-source-key, or coin-source-file")),
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Parser, Serialize)]
pub struct ClusterArgs {
    /// cluster 要连接的节点 URL，例如 `http://node.mysite.com:8080`。
    ///
    /// URL 未显式指定端口时默认使用 8080。
    #[clap(short, long, required = true, num_args = 1.., value_parser = parse_target)]
    pub targets: Option<Vec<Url>>,

    #[clap(long, conflicts_with = "targets")]
    pub targets_file: Option<String>,

    // 未提供 chain_id 时，会从目标 endpoint 的 ledger info 中推导。
    #[clap(long)]
    pub chain_id: Option<ChainId>,

    #[clap(flatten)]
    pub coin_source_args: CoinSourceArgs,

    /// 访问 node API 时使用的 key。
    ///
    /// 该值会被设置为 `Authorization: Bearer <key>`，通常用于经过限流或鉴权的 endpoint。
    #[clap(long, env)]
    pub node_api_key: Option<String>,
}

impl ClusterArgs {
    pub fn get_targets(&self) -> Result<Vec<Url>> {
        match (&self.targets, &self.targets_file) {
            (Some(targets), _) => Ok(targets.clone()),
            (None, Some(target_file)) => Self::get_targets_from_file(target_file),
            (_, _) => Err(anyhow::anyhow!("Expected either targets or target_file")),
        }
    }

    fn get_targets_from_file(path: &String) -> Result<Vec<Url>> {
        let reader = BufReader::new(File::open(path)?);
        let mut urls = Vec::new();

        for line in reader.lines() {
            let url_string = &line?;
            urls.push(parse_target(url_string)?);
        }
        Ok(urls)
    }
}

#[derive(Clone, Debug, Default, Deserialize, Parser, Serialize)]
#[clap(group(
    ArgGroup::new("mode")
        .required(true)
        .args(&["mempool_backlog", "target_tps"]),
))]
pub struct EmitArgs {
    #[clap(long)]
    /// 目标 mempool backlog 中未完成交易数量。
    ///
    /// 该模式用于确保 emitter 提供足够压力来逼近系统最高 TPS，通常配置为可达峰值 TPS 的约 4 倍。
    /// 使用 `target_tps` 模式时该值为 0/None。
    pub mempool_backlog: Option<usize>,

    /// 目标恒定 TPS；使用 `mempool_backlog` 模式时该值为 0/None。
    #[clap(long)]
    pub target_tps: Option<usize>,

    #[clap(long, default_value_t = 30)]
    pub txn_expiration_time_secs: u64,

    /// `--emit-tx` 运行时长，单位为秒。
    #[clap(long, default_value_t = 60)]
    pub duration: u64,

    #[clap(long)]
    pub gas_price: Option<u64>,

    #[clap(long)]
    pub max_gas_per_txn: Option<u64>,

    #[clap(long)]
    pub init_max_gas_per_txn: Option<u64>,

    #[clap(long)]
    pub init_gas_price_multiplier: Option<u64>,

    #[clap(long)]
    pub expected_max_txns: Option<u64>,

    #[clap(long)]
    pub expected_gas_per_txn: Option<u64>,

    #[clap(long)]
    pub expected_gas_per_transfer: Option<u64>,

    #[clap(long)]
    pub expected_gas_per_account_create: Option<u64>,

    #[clap(long, conflicts_with = "num_accounts")]
    pub max_transactions_per_account: Option<usize>,

    #[clap(long, conflicts_with = "max_transactions_per_account")]
    pub num_accounts: Option<usize>,

    #[clap(long, default_value = "false")]
    /// 初始化阶段跳过账户充值。
    pub skip_funding_accounts: bool,

    #[clap(long)]
    pub latency_polling_interval_s: Option<f32>,

    // 多台机器同时运行 txn emitter 时，可用该延迟保证账户 mint 和 workload 初始化先完成，
    // 再开始施加主要负载。
    //
    // 启用后还会调整多实例并发所需的几个边界：
    // - 在延迟结束前重试 minting 阶段。
    // - root/source account 只发一笔交易，降低多个 emitter 之间的 sequence number 竞争。
    // - 实际会先创建新的 source account，再由它创建 seed account。
    #[clap(long)]
    pub coordination_delay_between_instances: Option<u64>,

    #[clap(long)]
    pub account_minter_seed: Option<String>,

    #[clap(long)]
    pub coins_per_account_override: Option<u64>,

    #[clap(flatten)]
    pub account_type_args: AccountTypeArgs,

    #[clap(long, default_value = "false", hide = true)]
    pub encrypt_transactions: bool,
}

#[derive(Clone, Debug, Default, Deserialize, Parser, Serialize)]
pub struct AccountTypeArgs {
    #[clap(long, value_enum, default_value = "local", ignore_case = true)]
    pub account_type: AccountType,

    #[clap(long, value_parser = ConfigKey::<Ed25519PrivateKey>::from_encoded_string, requires = "proof_file_path", requires = "epk_expiry_date_secs", requires = "keyless_jwt")]
    pub keyless_ephem_secret_key: Option<ConfigKey<Ed25519PrivateKey>>,

    #[clap(long)]
    pub proof_file_path: Option<String>,

    #[clap(long)]
    pub epk_expiry_date_secs: Option<u64>,

    #[clap(long)]
    pub keyless_jwt: Option<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Parser, Serialize)]
pub struct CreateAccountsArgs {
    /// 要创建的账户数量。
    #[clap(long)]
    pub count: usize,

    /// 创建账户交易允许消耗的最大 gas。
    #[clap(long)]
    pub max_gas_per_txn: u64,

    /// 可选 seed，与 `emit-tx` 模式兼容。
    ///
    /// 未提供时会生成随机 seed 并打印，便于后续复现同一批账户。
    #[clap(long)]
    pub account_minter_seed: Option<String>,

    #[clap(long)]
    pub keyless_jwt: Option<String>,

    #[clap(long)]
    pub proof_file_path: Option<String>,
}

fn parse_target(target: &str) -> Result<Url> {
    let mut url = Url::try_from(target).map_err(|e| {
        format_err!(
            "Failed to parse listen address, try adding a scheme, e.g. http://: {:?}",
            e
        )
    })?;
    if url.scheme().is_empty() {
        bail!("Scheme must not be empty, try prefixing URL with http://");
    }
    if url.port_or_known_default().is_none() {
        url.set_port(Some(DEFAULT_API_PORT)).map_err(|_| {
            anyhow::anyhow!(
                "Failed to set port to default value, make sure you have set a scheme like http://"
            )
        })?;
    }
    Ok(url)
}
