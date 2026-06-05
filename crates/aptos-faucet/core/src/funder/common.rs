// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::endpoints::{AptosTapError, AptosTapErrorCode};
use anyhow::{anyhow, Context, Result};
use aptos_config::keys::ConfigKey;
use aptos_logger::{info, warn};
use aptos_sdk::{
    crypto::ed25519::Ed25519PrivateKey,
    rest_client::{AptosBaseUrl, Client},
    types::{account_address::AccountAddress, chain_id::ChainId, transaction::SignedTransaction},
};
use clap::Parser;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::PathBuf,
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

const DEFAULT_KEY_FILE_PATH: &str = "/opt/aptos/etc/mint.key";

/// 请求未指定 asset 时使用的默认 asset 名称。
pub const DEFAULT_ASSET_NAME: &str = "apt";

/// 默认注资数量，单位为 OCTA。
pub const DEFAULT_AMOUNT_TO_FUND: u64 = 100_000_000_000;

/// 需要访问真实 Aptos REST API 的 Funder 共用连接配置，目前包括 MintFunder
/// 和 TransferFunder。`clap` derive 仅供 faucet CLI 复用，服务端读取 YAML
/// 配置时并不依赖 CLI 解析。
#[derive(Clone, Debug, Deserialize, Parser, Serialize)]
pub struct ApiConnectionConfig {
    /// Aptos 节点 REST API URL；如果不使用 scheme 默认端口，需要显式包含端口。
    #[clap(long, default_value = "https://fullnode.testnet.aptoslabs.com/")]
    pub node_url: Url,

    /// 访问节点 API 使用的 API key。
    #[clap(long)]
    pub api_key: Option<String>,

    /// 随节点请求附带的额外 header；CLI 不接收该配置。
    #[clap(skip)]
    pub additional_headers: Option<HashMap<String, String>>,

    /// 连接网络的 chain id。例如 mainnet 可写 `"MAINNET"` 或 `1`，testnet
    /// 可写 `"TESTNET"` 或 `2`；没有预定义别名时使用数字。chain id 0 不允许。
    #[clap(long, default_value_t = ChainId::testnet())]
    pub chain_id: ChainId,
}

impl ApiConnectionConfig {
    pub fn new(
        node_url: Url,
        api_key: Option<String>,
        additional_headers: Option<HashMap<String, String>>,
        chain_id: ChainId,
    ) -> Self {
        Self {
            node_url,
            api_key,
            additional_headers,
            chain_id,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TransactionSubmissionConfig {
    /// gas 单价估算值的缓存时间。
    #[serde(default = "TransactionSubmissionConfig::default_gas_unit_price_ttl_secs")]
    gas_unit_price_ttl_secs: u16,

    /// 配置后固定使用该 gas 单价；未配置时周期性调用节点 gas price estimation API。
    pub gas_unit_price_override: Option<u64>,

    /// 单笔提交愿意消耗的最大 gas 数量。
    #[serde(default = "TransactionSubmissionConfig::default_max_gas_amount")]
    pub max_gas_amount: u64,

    /// 构造交易时设置的过期时间。
    #[serde(default = "TransactionSubmissionConfig::default_transaction_expiration_secs")]
    pub transaction_expiration_secs: u64,

    /// 等待 sequence number 追上的最长时间，超时后会重置本地账户状态。
    #[serde(default = "TransactionSubmissionConfig::default_wait_for_outstanding_txns_secs")]
    pub wait_for_outstanding_txns_secs: u64,

    /// 是否等待交易执行完成后再返回。
    #[serde(default)]
    pub wait_for_transactions: bool,
}

impl TransactionSubmissionConfig {
    pub fn new(
        gas_unit_price_ttl_secs: u16,
        gas_unit_price_override: Option<u64>,
        max_gas_amount: u64,
        transaction_expiration_secs: u64,
        wait_for_outstanding_txns_secs: u64,
        wait_for_transactions: bool,
    ) -> Self {
        Self {
            gas_unit_price_ttl_secs,
            gas_unit_price_override,
            max_gas_amount,
            transaction_expiration_secs,
            wait_for_outstanding_txns_secs,
            wait_for_transactions,
        }
    }

    fn default_gas_unit_price_ttl_secs() -> u16 {
        30
    }

    fn default_max_gas_amount() -> u64 {
        500_000
    }

    fn default_transaction_expiration_secs() -> u64 {
        25
    }

    fn default_wait_for_outstanding_txns_secs() -> u64 {
        30
    }

    pub fn get_gas_unit_price_ttl_secs(&self) -> Duration {
        Duration::from_secs(self.gas_unit_price_ttl_secs.into())
    }
}

/// 提交已签名交易；`wait_for_transactions` 为 true 时等待执行完成，否则提交
/// 到 mempool 后即返回。
pub async fn submit_transaction(
    client: &Client,
    signed_transaction: SignedTransaction,
    receiver_address: &AccountAddress,
    wait_for_transactions: bool,
) -> Result<SignedTransaction, AptosTapError> {
    let (result, event_on_success) = if wait_for_transactions {
        // 等待路径失败通常表示用户请求导致链上前置条件不满足，例如账户已
        // 存在；也可能只是超时。底层返回 opaque anyhow error，当前无法
        // 精确区分：https://github.com/aptos-labs/aptos-tap/issues/60。
        (
            client
                .submit_and_wait_bcs(&signed_transaction)
                .await
                .map(|_| ())
                .map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::TransactionFailed)
                }),
            "transaction_success",
        )
    } else {
        (
            client
                .submit_bcs(&signed_transaction)
                .await
                .map(|_| ())
                .map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::TransactionFailed)
                }),
            "transaction_submitted",
        )
    };

    match result {
        Ok(_) => {
            info!(
                hash = signed_transaction.committed_hash(),
                address = receiver_address,
                event = event_on_success,
            );
            Ok(signed_transaction)
        },
        Err(e) => {
            warn!(
                hash = signed_transaction.committed_hash(),
                address = receiver_address,
                event = "transaction_failure",
                error_message = format!("{:#}", e)
            );
            Err(e)
        },
    }
}

/// gas 单价缓存管理器。调用方读取时，如果缓存超过 TTL，会重新向节点请求
/// gas price estimation 并更新缓存。
pub struct GasUnitPriceManager {
    api_client: aptos_sdk::rest_client::Client,
    gas_unit_price: AtomicU64,
    last_updated: Arc<RwLock<Option<Instant>>>,
    cache_ttl: Duration,
}

impl GasUnitPriceManager {
    pub fn new(
        node_url: Url,
        cache_ttl: Duration,
        api_key: Option<String>,
        additional_headers: Option<&HashMap<String, String>>,
    ) -> Self {
        let mut builder = Client::builder(AptosBaseUrl::Custom(node_url));

        if let Some(api_key) = api_key {
            builder = builder.api_key(&api_key).expect("Failed to set API key");
        }

        if let Some(headers) = additional_headers {
            for (key, value) in headers {
                builder = builder.header(key, value).expect("Failed to set header");
            }
        }

        Self {
            api_client: builder.build(),
            gas_unit_price: AtomicU64::new(0),
            last_updated: Arc::new(RwLock::new(None)),
            cache_ttl,
        }
    }

    pub async fn get_gas_unit_price(&self) -> Result<u64> {
        let now = Instant::now();

        // 缓存仍在 TTL 内时直接返回当前值。
        if let Some(last_updated) = *self.last_updated.read().await {
            if now.duration_since(last_updated) < self.cache_ttl {
                return Ok(self.gas_unit_price.load(Ordering::Acquire));
            }
        }

        // 缓存过期后刷新 gas 单价和更新时间。
        let mut last_updated = self.last_updated.write().await;
        let new_price = self.fetch_gas_unit_price().await?;
        self.gas_unit_price.store(new_price, Ordering::Release);
        *last_updated = Some(now);

        info!(gas_unit_price = new_price, event = "gas_unit_price_updated");
        Ok(new_price)
    }

    async fn fetch_gas_unit_price(&self) -> Result<u64> {
        Ok(self
            .api_client
            .estimate_gas_price()
            .await?
            .into_inner()
            .gas_estimate)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, Parser)]
pub struct AssetConfig {
    /// 私钥文件路径。MintFunder 用它创建/使用 mint 账户，TransferFunder 用它
    /// 从预注资账户转账。为了简化 Testnet 配置，可能复用 aptos root 私钥。
    /// 手动生成 keypair 可使用 generate-key：
    /// `cargo run -p generate-keypair -- -o <output_file_path>`
    #[serde(default = "AssetConfig::default_key_file_path")]
    #[clap(long, default_value = DEFAULT_KEY_FILE_PATH, value_parser)]
    pub key_file_path: PathBuf,

    /// Ed25519PrivateKey 的十六进制字符串，用于 mint 或 transfer。
    #[serde(skip_serializing_if = "Option::is_none")]
    #[clap(long, value_parser = ConfigKey::<Ed25519PrivateKey>::from_encoded_string)]
    pub key: Option<ConfigKey<Ed25519PrivateKey>>,
}

impl AssetConfig {
    pub fn new(key: Option<ConfigKey<Ed25519PrivateKey>>, key_file_path: PathBuf) -> Self {
        Self { key, key_file_path }
    }

    fn default_key_file_path() -> PathBuf {
        PathBuf::from_str(DEFAULT_KEY_FILE_PATH).unwrap()
    }

    pub fn get_key(&self) -> Result<Ed25519PrivateKey> {
        if let Some(ref key) = self.key {
            return Ok(key.private_key());
        }
        let key_bytes = std::fs::read(self.key_file_path.as_path()).with_context(|| {
            format!(
                "Failed to read key file: {}",
                self.key_file_path.to_string_lossy()
            )
        })?;
        // 先按 BCS 解码私钥；失败后再把文件内容当作十六进制字符串解析。
        let result = aptos_sdk::bcs::from_bytes(&key_bytes);
        if let Ok(x) = result {
            return Ok(x);
        }
        let keystr = String::from_utf8(key_bytes).map_err(|e| anyhow!(e))?;
        Ok(ConfigKey::from_encoded_string(keystr.as_str())
            .with_context(|| {
                format!(
                    "{}: key file failed as both bcs and hex",
                    self.key_file_path.to_string_lossy()
                )
            })?
            .private_key())
    }
}
