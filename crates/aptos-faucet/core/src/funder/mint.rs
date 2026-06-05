// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{FunderHealthMessage, FunderTrait};
use crate::endpoints::{AptosTapError, AptosTapErrorCode};
use anyhow::{Context, Result};
use aptos_logger::info;
use aptos_sdk::{
    crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
    move_types::{identifier::Identifier, language_storage::ModuleId},
    rest_client::{AptosBaseUrl, Client},
    transaction_builder::{aptos_stdlib, TransactionFactory},
    types::{
        account_address::AccountAddress,
        chain_id::ChainId,
        transaction::{
            authenticator::AuthenticationKey, EntryFunction, Script, SignedTransaction,
            TransactionArgument, TransactionPayload,
        },
        LocalAccount,
    },
};
use async_trait::async_trait;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use tokio::sync::RwLock;

static MINTER_SCRIPT: &[u8] = include_bytes!(
    "../../../../../aptos-move/move-examples/scripts/minter/build/Minter/bytecode_scripts/main.mv"
);

use super::common::{
    submit_transaction, ApiConnectionConfig, AssetConfig, GasUnitPriceManager,
    TransactionSubmissionConfig, DEFAULT_AMOUNT_TO_FUND, DEFAULT_ASSET_NAME,
};

/// entry function 交易方式的标识，描述模块地址、模块名和函数名。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub struct EntryFunctionId {
    /// entry function 所在模块地址。
    pub module_address: AccountAddress,
    /// entry function 所在模块名。
    pub module_name: String,
    /// entry function 函数名。
    pub function_name: String,
}

/// mint 交易的构造方式。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Default)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TransactionMethod {
    /// 使用脚本交易，保持旧 mint 路径默认行为。
    #[default]
    Script,
    /// 使用配置指定的 entry function 交易。
    EntryFunction(EntryFunctionId),
}

/// 单个 asset 的 mint 配置，在基础密钥配置之外声明 mint 账户、交易方式和
/// 金额上限。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MintAssetConfig {
    #[serde(flatten)]
    pub default: AssetConfig,

    /// 发送 mint 交易的账户地址。例如 localnet 上可能是 `a550c18`。未配置
    /// 时使用私钥对应的账户地址。
    pub mint_account_address: Option<AccountAddress>,

    /// 直接使用配置中的账户 mint，不创建新账户并委托 mint capability。
    pub do_not_delegate: bool,

    /// 交易构造方式：默认 script，也可配置为 entry_function。
    #[serde(default)]
    pub transaction_method: TransactionMethod,

    /// 普通请求对该 asset 可获得的最大数量，单位为该 asset 的最小单位。
    /// 设置为 0 表示普通请求禁用该 asset；未设置则不施加上限。
    pub maximum_amount: Option<u64>,

    /// 被 Bypasser 放行并跳过 Checker 的请求可使用的独立上限。该值只作用于
    /// bypass 请求；非 bypass 请求仍使用 `maximum_amount`。未设置时两类
    /// 请求共用 `maximum_amount`。设置为 0 仅禁用 bypass 请求的 mint。
    pub maximum_amount_with_bypass: Option<u64>,

    /// 请求未指定 amount 时该 asset 的默认注资数量；未设置时回退到
    /// funder 级别的 `amount_to_fund`。
    pub amount_to_fund: Option<u64>,
}

impl MintAssetConfig {
    pub fn new(
        default: AssetConfig,
        mint_account_address: Option<AccountAddress>,
        do_not_delegate: bool,
    ) -> Self {
        Self {
            default,
            mint_account_address,
            do_not_delegate,
            transaction_method: TransactionMethod::default(),
            maximum_amount: None,
            maximum_amount_with_bypass: None,
            amount_to_fund: None,
        }
    }

    /// 委托给内嵌 `AssetConfig` 读取 mint 私钥。
    pub fn get_key(&self) -> Result<Ed25519PrivateKey> {
        self.default.get_key()
    }

    /// 计算该请求实际适用的 asset 上限。被 Bypasser 放行且配置了
    /// `maximum_amount_with_bypass` 时返回 bypass 上限，否则返回普通上限。
    pub fn get_maximum_amount(&self, did_bypass_checkers: bool) -> Option<u64> {
        match (self.maximum_amount_with_bypass, did_bypass_checkers) {
            (Some(max), true) => Some(max),
            _ => self.maximum_amount,
        }
    }
}

/// MintFunder 的完整配置，包括节点连接、交易提交参数和每个 asset 的 mint
/// 配置。真实 `/fund` 请求会使用这里的 asset 选择与金额上限构造交易。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MintFunderConfig {
    #[serde(flatten)]
    pub api_connection_config: ApiConnectionConfig,

    #[serde(flatten)]
    pub transaction_submission_config: TransactionSubmissionConfig,

    pub assets: HashMap<String, MintAssetConfig>,

    /// 请求未指定 asset 时使用的默认 asset；未配置时为 `"apt"`。
    #[serde(default = "MintFunderConfig::get_default_asset_name")]
    pub default_asset: String,

    /// funder 级别默认注资数量；未配置时为 `100_000_000_000`。
    #[serde(default = "MintFunderConfig::get_default_amount_to_fund")]
    pub amount_to_fund: u64,
}

impl MintFunderConfig {
    pub async fn build_funder(self) -> Result<MintFunder> {
        // 至少需要配置一个 asset，才能决定 mint 哪种资产。
        if self.assets.is_empty() {
            return Err(anyhow::anyhow!("No assets configured"));
        }

        // 默认 asset 必须在 assets map 中存在。
        self.assets.get(&self.default_asset).ok_or_else(|| {
            anyhow::anyhow!(
                "Default asset '{}' is not configured in assets map",
                self.default_asset
            )
        })?;

        let mut assets_with_accounts = HashMap::new();

        for (asset_name, asset_config) in self.assets {
            let key = asset_config.get_key()?;

            // 为每个 asset 构造本地 mint 账户表示。
            let mint_account = LocalAccount::new(
                asset_config.mint_account_address.unwrap_or_else(|| {
                    AuthenticationKey::ed25519(&Ed25519PublicKey::from(&key)).account_address()
                }),
                key,
                0,
            );

            assets_with_accounts.insert(asset_name, (asset_config, RwLock::new(mint_account)));
        }

        let minter = MintFunder::new(
            self.api_connection_config.node_url.clone(),
            self.api_connection_config.api_key.clone(),
            self.api_connection_config.additional_headers.clone(),
            self.api_connection_config.chain_id,
            self.transaction_submission_config,
            assets_with_accounts,
            self.default_asset,
            self.amount_to_fund,
        );

        let asset_names: Vec<String> = minter.assets.keys().cloned().collect();
        for asset_name in asset_names {
            let (asset_config, _) = minter
                .get_asset(&asset_name)
                .with_context(|| format!("Asset '{}' not found", asset_name))?;

            if !asset_config.do_not_delegate {
                // 将 mint 权限委托给新账户，避免直接使用根/原始 mint 账户。
                let delegated_account = minter
                    .use_delegated_account(&asset_name)
                    .await
                    .with_context(|| {
                        format!("Failed to delegate account for asset '{}'", asset_name)
                    })?;

                // 用已获得 mint capability 的委托账户替换 asset 账户。
                minter
                    .update_asset_account(&asset_name, delegated_account)
                    .await
                    .with_context(|| {
                        format!("Failed to update asset account for '{}'", asset_name)
                    })?;
            }
        }

        Ok(minter)
    }

    pub fn get_default_asset_name() -> String {
        DEFAULT_ASSET_NAME.to_string()
    }

    fn get_default_amount_to_fund() -> u64 {
        DEFAULT_AMOUNT_TO_FUND
    }
}

pub struct MintFunder {
    /// Aptos 节点 REST API URL。
    node_url: Url,
    node_api_key: Option<String>,
    node_additional_headers: Option<HashMap<String, String>>,

    txn_config: TransactionSubmissionConfig,

    transaction_factory: TransactionFactory,

    gas_unit_price_manager: GasUnitPriceManager,

    // 多 asset 支持：保存 asset 配置及其对应的本地账户状态。
    assets: HashMap<String, (MintAssetConfig, RwLock<LocalAccount>)>,
    default_asset: String,
    amount_to_fund: u64,
}

impl MintFunder {
    pub fn new(
        node_url: Url,
        node_api_key: Option<String>,
        node_additional_headers: Option<HashMap<String, String>>,
        chain_id: ChainId,
        txn_config: TransactionSubmissionConfig,
        assets: HashMap<String, (MintAssetConfig, RwLock<LocalAccount>)>,
        default_asset: String,
        amount_to_fund: u64,
    ) -> Self {
        let gas_unit_price_manager = GasUnitPriceManager::new(
            node_url.clone(),
            txn_config.get_gas_unit_price_ttl_secs(),
            node_api_key.clone(),
            node_additional_headers.as_ref(),
        );
        let transaction_factory = TransactionFactory::new(chain_id)
            .with_max_gas_amount(txn_config.max_gas_amount)
            .with_transaction_expiration_time(txn_config.transaction_expiration_secs)
            .with_use_replay_protection_nonce(true);
        Self {
            node_url,
            node_api_key,
            node_additional_headers,
            txn_config,
            transaction_factory,
            gas_unit_price_manager,
            assets,
            default_asset,
            amount_to_fund,
        }
    }

    async fn get_gas_unit_price(&self) -> Result<u64, AptosTapError> {
        match self.txn_config.gas_unit_price_override {
            Some(gas_unit_price) => Ok(gas_unit_price),
            None => self
                .gas_unit_price_manager
                .get_gas_unit_price()
                .await
                .map_err(|e| {
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::AptosApiError)
                }),
        }
    }

    async fn get_transaction_factory(&self) -> Result<TransactionFactory, AptosTapError> {
        Ok(self
            .transaction_factory
            .clone()
            .with_gas_unit_price(self.get_gas_unit_price().await?))
    }

    /// 创建委托账户并完成 mint capability 委托。MintFunder 使用的
    /// `coin::mint` 要求调用者持有 MintCapability，因此启动时会先创建
    /// 新账户、给它注资，再把 mint capability 委托并 claim 到该账户。
    pub async fn use_delegated_account(&self, asset_name: &str) -> Result<LocalAccount> {
        // 为本次启动委托流程创建节点 API client。
        let client = self.get_api_client();

        // 创建随机委托账户，后续由它提交真实 mint 交易。
        let delegated_account = LocalAccount::generate(&mut rand::rngs::OsRng);

        // 先创建并注资委托账户，确保它能支付后续 claim 交易 gas。
        self.process(
            &client,
            100_000_000_000,
            delegated_account
                .authentication_key()
                .clone()
                .account_address(),
            false,
            true,
            asset_name,
        )
        .await
        .context("Failed to create new account")?;

        // 使用 GasUnitPriceManager 给出的 gas 单价构造交易，降低因 gas 价格
        // 过低导致提交失败的概率。
        let transaction_factory = self.get_transaction_factory().await?;

        // 从原 mint 账户把 mint capability 委托给新账户。
        {
            let faucet_account = self.get_asset_account(asset_name)?.read().await;
            client
                .submit_and_wait(&faucet_account.sign_with_transaction_builder(
                    transaction_factory.payload(aptos_stdlib::aptos_coin_delegate_mint_capability(
                        delegated_account.address(),
                    )),
                ))
                .await
                .context("Failed to delegate minting to the new account")?;
        }

        // 委托账户 claim mint capability。
        client
            .submit_and_wait(&delegated_account.sign_with_transaction_builder(
                transaction_factory.payload(aptos_stdlib::aptos_coin_claim_mint_capability()),
            ))
            .await
            .context("Failed to claim the minting capability")?;

        info!(
            "Successfully configured MintFunder to use delegated account for asset '{}': {}",
            asset_name,
            delegated_account.address()
        );

        Ok(delegated_account)
    }

    /// 单个请求内应只创建一次 client 并复用到底。该 client 使用 cookie，能让
    /// 负载均衡后的多次 REST 调用尽量落到同一个节点。
    pub fn get_api_client(&self) -> Client {
        let mut builder = Client::builder(AptosBaseUrl::Custom(self.node_url.clone()));

        if let Some(api_key) = self.node_api_key.clone() {
            builder = builder.api_key(&api_key).expect("Failed to set API key");
        }

        if let Some(additional_headers) = &self.node_additional_headers {
            for (key, value) in additional_headers {
                builder = builder.header(key, value).expect("Failed to set header");
            }
        }

        builder.build()
    }

    /// 根据 asset 名称取得配置和账户；正常配置下 asset 不存在只会发生在
    /// 请求传入未知 asset 或配置不一致时。
    fn get_asset(
        &self,
        asset_name: &str,
    ) -> Result<&(MintAssetConfig, RwLock<LocalAccount>), AptosTapError> {
        self.assets.get(asset_name).ok_or_else(|| {
            AptosTapError::new(
                format!("Asset '{}' not found", asset_name),
                AptosTapErrorCode::InvalidRequest,
            )
        })
    }

    /// 根据 asset 名称取得账户锁；asset 不存在时返回请求错误。
    fn get_asset_account(&self, asset_name: &str) -> Result<&RwLock<LocalAccount>, AptosTapError> {
        self.get_asset(asset_name).map(|(_, account)| account)
    }

    /// 根据 asset 名称取得 mint 配置；asset 不存在时返回请求错误。
    fn get_asset_config(&self, asset_name: &str) -> Result<&MintAssetConfig, AptosTapError> {
        self.get_asset(asset_name).map(|(config, _)| config)
    }

    /// 更新某个 asset 对应的账户；启动时完成 mint capability 委托后会调用。
    pub async fn update_asset_account(
        &self,
        asset_name: &str,
        new_account: LocalAccount,
    ) -> Result<()> {
        let account_rwlock = self
            .get_asset_account(asset_name)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
        *account_rwlock.write().await = new_account;
        Ok(())
    }

    /// 综合请求 amount、asset 默认值和 asset 上限，计算本次实际可 mint 数量。
    fn get_amount(
        &self,
        amount: Option<u64>,
        maximum_amount: Option<u64>,
        asset_amount_to_fund: Option<u64>,
    ) -> u64 {
        let default = asset_amount_to_fund.unwrap_or(self.amount_to_fund);
        match (amount, maximum_amount) {
            (Some(amount), Some(maximum_amount)) => std::cmp::min(amount, maximum_amount),
            (Some(amount), None) => amount,
            (None, Some(maximum_amount)) => std::cmp::min(default, maximum_amount),
            (None, None) => default,
        }
    }

    /// MintFunder 的核心处理逻辑。`check_only` 为 true 时只检查接收账户与
    /// amount 边界并返回空列表；为 false 时构造 mint payload、签名并提交
    /// 到节点 API。
    pub async fn process(
        &self,
        client: &Client,
        amount: u64,
        receiver_address: AccountAddress,
        check_only: bool,
        wait_for_transactions: bool,
        asset_name: &str,
    ) -> Result<Vec<SignedTransaction>, AptosTapError> {
        if amount == 0 {
            let receiver_exists = client.get_account(receiver_address).await.is_ok();
            if receiver_exists {
                return Err(AptosTapError::new(
                    format!(
                        "Account {} already exists and amount asked for is 0",
                        receiver_address
                    ),
                    AptosTapErrorCode::InvalidRequest,
                ));
            }
        }

        if check_only {
            return Ok(vec![]);
        }

        let asset_config = self.get_asset_config(asset_name)?;
        let transaction_factory = self.get_transaction_factory().await?;

        let txn = {
            // orderless 交易不会递增 sequence number，因此读取账户状态用读锁即可。
            let faucet_account = self.get_asset_account(asset_name)?.read().await;

            let payload = match &asset_config.transaction_method {
                TransactionMethod::EntryFunction(entry_function_id) => {
                    // 根据配置的 module_address 与 module_name 构造 ModuleId。
                    let module_id = ModuleId::new(
                        entry_function_id.module_address,
                        Identifier::new(entry_function_id.module_name.as_str()).map_err(|e| {
                            AptosTapError::new(
                                format!(
                                    "Invalid module_name '{}': {}",
                                    entry_function_id.module_name, e
                                ),
                                AptosTapErrorCode::InvalidRequest,
                            )
                        })?,
                    );

                    // 构造 entry function 的函数标识。
                    let function_identifier =
                        Identifier::new(entry_function_id.function_name.as_str()).map_err(|e| {
                            AptosTapError::new(
                                format!(
                                    "Invalid function_name '{}': {}",
                                    entry_function_id.function_name, e
                                ),
                                AptosTapErrorCode::InvalidRequest,
                            )
                        })?;

                    // 序列化 entry function 参数：receiver_address 和 amount。
                    use aptos_sdk::bcs;
                    let args = vec![
                        bcs::to_bytes(&receiver_address).map_err(|e| {
                            AptosTapError::new(
                                format!("Failed to serialize receiver_address: {}", e),
                                AptosTapErrorCode::InvalidRequest,
                            )
                        })?,
                        bcs::to_bytes(&amount).map_err(|e| {
                            AptosTapError::new(
                                format!("Failed to serialize amount: {}", e),
                                AptosTapErrorCode::InvalidRequest,
                            )
                        })?,
                    ];

                    let entry_function =
                        EntryFunction::new(module_id, function_identifier, vec![], args);

                    TransactionPayload::EntryFunction(entry_function)
                },
                TransactionMethod::Script => {
                    // 默认脚本交易路径，兼容旧 minter 脚本。
                    TransactionPayload::Script(Script::new(MINTER_SCRIPT.to_vec(), vec![], vec![
                        TransactionArgument::Address(receiver_address),
                        TransactionArgument::U64(amount),
                    ]))
                },
            };

            faucet_account.sign_with_transaction_builder(transaction_factory.payload(payload))
        };

        Ok(vec![
            submit_transaction(client, txn, &receiver_address, wait_for_transactions).await?,
        ])
    }
}

#[async_trait]
impl FunderTrait for MintFunder {
    async fn fund(
        &self,
        amount: Option<u64>,
        receiver_address: AccountAddress,
        asset: Option<String>,
        check_only: bool,
        did_bypass_checkers: bool,
    ) -> Result<Vec<SignedTransaction>, AptosTapError> {
        // 解析请求 asset；未指定时使用配置的默认 asset。
        let asset_name = asset.as_deref().unwrap_or(&self.default_asset);

        let asset_config = self.get_asset_config(asset_name)?;
        let maximum_amount = asset_config.get_maximum_amount(did_bypass_checkers);

        // 实际上限为 0 表示该请求路径下 asset 被禁用。
        if maximum_amount == Some(0) {
            return Err(AptosTapError::new(
                format!("Minting is disabled for asset '{}'", asset_name),
                AptosTapErrorCode::AssetDisabled,
            ));
        }

        let client = self.get_api_client();
        let amount = self.get_amount(amount, maximum_amount, asset_config.amount_to_fund);
        self.process(
            &client,
            amount,
            receiver_address,
            check_only,
            self.txn_config.wait_for_transactions,
            asset_name,
        )
        .await
    }

    /// 健康检查：确认默认 asset 的 mint 账户能被节点读到。
    async fn is_healthy(&self) -> FunderHealthMessage {
        let account_address = match self.get_asset_account(&self.default_asset) {
            Ok(account) => account.read().await.address(),
            Err(e) => {
                return FunderHealthMessage {
                    can_process_requests: false,
                    message: Some(format!(
                        "Default asset '{}' not found: {}",
                        self.default_asset, e
                    )),
                };
            },
        };
        let client = self.get_api_client();
        match client.get_account_bcs(account_address).await {
            Ok(_) => FunderHealthMessage {
                can_process_requests: true,
                message: None,
            },
            Err(e) => return FunderHealthMessage {
                can_process_requests: false,
                message: Some(format!(
                    "Failed to read account information for {}, it may not exist or the fullnode might not be fully synced: {:#}",
                    account_address, e
                )),
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::funder::common::AssetConfig;
    use std::path::PathBuf;

    fn make_asset_config(
        maximum_amount: Option<u64>,
        maximum_amount_with_bypass: Option<u64>,
    ) -> MintAssetConfig {
        MintAssetConfig {
            default: AssetConfig::new(None, PathBuf::from("/dummy")),
            mint_account_address: None,
            do_not_delegate: true,
            transaction_method: TransactionMethod::default(),
            maximum_amount,
            maximum_amount_with_bypass,
            amount_to_fund: None,
        }
    }

    #[test]
    fn test_get_maximum_amount_no_limits() {
        let config = make_asset_config(None, None);
        assert_eq!(config.get_maximum_amount(false), None);
        assert_eq!(config.get_maximum_amount(true), None);
    }

    #[test]
    fn test_get_maximum_amount_only_regular_limit() {
        let config = make_asset_config(Some(100), None);
        assert_eq!(config.get_maximum_amount(false), Some(100));
        assert_eq!(config.get_maximum_amount(true), Some(100));
    }

    #[test]
    fn test_get_maximum_amount_with_bypass_limit() {
        let config = make_asset_config(Some(100), Some(10000));
        assert_eq!(config.get_maximum_amount(false), Some(100));
        assert_eq!(config.get_maximum_amount(true), Some(10000));
    }

    #[test]
    fn test_get_maximum_amount_disabled_without_bypass() {
        let config = make_asset_config(Some(0), Some(1000));
        assert_eq!(config.get_maximum_amount(false), Some(0));
        assert_eq!(config.get_maximum_amount(true), Some(1000));
    }

    #[test]
    fn test_get_maximum_amount_disabled_entirely() {
        let config = make_asset_config(Some(0), Some(0));
        assert_eq!(config.get_maximum_amount(false), Some(0));
        assert_eq!(config.get_maximum_amount(true), Some(0));
    }
}
