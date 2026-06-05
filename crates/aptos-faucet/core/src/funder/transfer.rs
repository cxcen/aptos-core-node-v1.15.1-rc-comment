// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{
    common::{
        submit_transaction, ApiConnectionConfig, AssetConfig, GasUnitPriceManager,
        TransactionSubmissionConfig, DEFAULT_ASSET_NAME,
    },
    FunderHealthMessage, FunderTrait,
};
use crate::{
    endpoints::{AptosTapError, AptosTapErrorCode, RejectionReason, RejectionReasonCode},
    middleware::TRANSFER_FUNDER_ACCOUNT_BALANCE,
};
use anyhow::{Context, Result};
use aptos_logger::info;
use aptos_sdk::{
    crypto::{ed25519::Ed25519PrivateKey, PrivateKey},
    rest_client::{AptosBaseUrl, Client},
    transaction_builder::{aptos_stdlib, TransactionFactory},
    types::{
        account_address::AccountAddress,
        chain_id::ChainId,
        transaction::{authenticator::AuthenticationKey, SignedTransaction, TransactionPayload},
        LocalAccount,
    },
};
use async_trait::async_trait;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, str::FromStr, time::Duration};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct TransferFunderConfig {
    #[serde(flatten)]
    pub api_connection_config: ApiConnectionConfig,

    #[serde(flatten)]
    pub transaction_submission_config: TransactionSubmissionConfig,

    /// funder 账户必须持有的最低余额。低于该值时服务会在健康检查中报告
    /// 不可服务，避免继续接受会失败的真实转账请求。
    pub minimum_funds: MinimumFunds,

    /// 每次向接收账户转出的默认数量。
    pub amount_to_fund: AmountToFund,

    /// 可转出的 asset 配置；当前 TransferFunder 要求包含默认 `apt` asset。
    pub assets: HashMap<String, AssetConfig>,
}

impl TransferFunderConfig {
    pub async fn build_funder(&self) -> Result<TransferFunder> {
        // 读取预注资账户私钥。
        let apt_asset_config = self.assets.get(DEFAULT_ASSET_NAME).ok_or_else(|| {
            anyhow::anyhow!(
                "TransferFunder requires an '{}' asset configuration. Please add it to the assets map.",
                DEFAULT_ASSET_NAME
            )
        })?;
        let key = apt_asset_config.get_key()?;

        // 根据私钥推导预注资账户地址。
        let account_address = account_address_from_private_key(&key);

        // 构造本地账户表示，用于签名后续真实转账。
        let faucet_account = LocalAccount::new(account_address, key, 0);

        let funder = TransferFunder::new(
            faucet_account,
            self.api_connection_config.chain_id,
            self.api_connection_config.node_url.clone(),
            self.api_connection_config.api_key.clone(),
            self.api_connection_config.additional_headers.clone(),
            self.minimum_funds,
            self.amount_to_fund,
            self.transaction_submission_config
                .get_gas_unit_price_ttl_secs(),
            self.transaction_submission_config.gas_unit_price_override,
            self.transaction_submission_config.max_gas_amount,
            self.transaction_submission_config
                .transaction_expiration_secs,
            self.transaction_submission_config.wait_for_transactions,
        );

        Ok(funder)
    }
}

pub struct TransferFunder {
    faucet_account: LocalAccount,

    transaction_factory: TransactionFactory,

    /// Aptos 节点 REST API URL。
    node_url: Url,
    node_api_key: Option<String>,
    node_additional_headers: Option<HashMap<String, String>>,

    /// Funder 可继续服务请求所需的最低余额。
    minimum_funds: MinimumFunds,

    /// 单次请求最多转出的数量。
    amount_to_fund: AmountToFund,

    /// gas 单价缓存管理器，用于周期性读取节点估算值。
    gas_unit_price_manager: GasUnitPriceManager,

    /// 配置了固定 gas 单价时使用该值；否则从 `gas_unit_price_manager` 读取。
    gas_unit_price_override: Option<u64>,

    /// 为 true 时等待交易执行完成后再返回响应；否则提交成功即返回。
    wait_for_transactions: bool,
}

impl TransferFunder {
    pub fn new(
        faucet_account: LocalAccount,
        chain_id: ChainId,
        node_url: Url,
        node_api_key: Option<String>,
        node_additional_headers: Option<HashMap<String, String>>,
        minimum_funds: MinimumFunds,
        amount_to_fund: AmountToFund,
        gas_unit_price_ttl_secs: Duration,
        gas_unit_price_override: Option<u64>,
        max_gas_amount: u64,
        transaction_expiration_secs: u64,
        wait_for_transactions: bool,
    ) -> Self {
        let gas_unit_price_manager = GasUnitPriceManager::new(
            node_url.clone(),
            gas_unit_price_ttl_secs,
            node_api_key.clone(),
            node_additional_headers.as_ref(),
        );

        Self {
            faucet_account,
            transaction_factory: TransactionFactory::new(chain_id)
                .with_max_gas_amount(max_gas_amount)
                .with_transaction_expiration_time(transaction_expiration_secs)
                .with_use_replay_protection_nonce(true),
            node_url,
            node_api_key,
            node_additional_headers,
            minimum_funds,
            amount_to_fund,
            gas_unit_price_manager,
            gas_unit_price_override,
            wait_for_transactions,
        }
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

    async fn get_gas_unit_price(&self) -> Result<u64, AptosTapError> {
        match self.gas_unit_price_override {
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

    /// 构造、签名并提交一笔转账交易；是否等待执行结果由
    /// `wait_for_transactions` 决定。
    async fn execute_transaction(
        &self,
        client: &Client,
        payload: TransactionPayload,
        // 仅用于日志记录。
        receiver_address: &AccountAddress,
    ) -> Result<SignedTransaction, AptosTapError> {
        // 使用 GasUnitPriceManager 给出的 gas 单价构造交易，降低因 gas 价格
        // 过低导致提交失败的概率。
        let transaction_factory = self
            .transaction_factory
            .clone()
            .with_gas_unit_price(self.get_gas_unit_price().await?);

        let transaction_builder = transaction_factory.payload(payload);

        let signed_transaction = self
            .faucet_account
            .sign_with_transaction_builder(transaction_builder);

        submit_transaction(
            client,
            signed_transaction,
            receiver_address,
            self.wait_for_transactions,
        )
        .await
    }

    fn get_amount(&self, amount: Option<u64>) -> u64 {
        match amount {
            Some(amount) => std::cmp::min(amount, self.amount_to_fund.0),
            None => self.amount_to_fund.0,
        }
    }

    async fn is_healthy_as_result(&self) -> Result<(), AptosTapError> {
        let funder_health = self.is_healthy().await;
        if !funder_health.can_process_requests {
            return Err(AptosTapError::new(
                format!(
                    "Tap TransferFunder is not able to handle requests right now: {}",
                    funder_health
                        .message
                        .unwrap_or_else(|| "no message".to_string()),
                ),
                AptosTapErrorCode::FunderAccountProblem,
            ));
        }
        Ok(())
    }
}

#[async_trait]
impl FunderTrait for TransferFunder {
    /// 在提交真实转账前先做前置检查，包括 funder 余额是否足够、接收账户是否
    /// 已存在。这些检查不能完全消除竞态，真正保证来自提交的 Move 转账逻辑；
    /// 前置检查主要用于减少无意义的 gas 消耗。`check_only` 为 true 时只做
    /// 检查，不提交交易。
    async fn fund(
        &self,
        amount: Option<u64>,
        receiver_address: AccountAddress,
        _asset: Option<String>,
        check_only: bool,
        _did_bypass_checkers: bool,
    ) -> Result<Vec<SignedTransaction>, AptosTapError> {
        // 确认 funder 余额充足；余额不足是服务侧问题，会很快通过 `/` 健康
        // 检查让负载均衡摘除该实例。
        self.is_healthy_as_result().await?;

        let client = self.get_api_client();

        // 计算本次实际转账数量。
        let amount = self.get_amount(amount);

        // 读取链上状态，提前拒绝已存在的接收账户。
        let receiver_exists = client.get_account(receiver_address).await.is_ok();

        if receiver_exists {
            return Err(AptosTapError::new(
                "Account ineligible".to_string(),
                AptosTapErrorCode::Rejected,
            )
            .rejection_reasons(vec![RejectionReason::new(
                format!("Account {} already exists", receiver_address),
                RejectionReasonCode::AccountAlreadyExists,
            )]));
        }

        // `aptos_account::transfer` 会在链上执行账户存在性与转账逻辑；
        // `check_only` 为 false 时才提交这笔真实交易。
        let transactions = if check_only {
            vec![]
        } else {
            let txn = self
                .execute_transaction(
                    &client,
                    aptos_stdlib::aptos_account_transfer(receiver_address, amount),
                    &receiver_address,
                )
                .await?;
            info!(
                hash = txn.committed_hash().to_hex_literal(),
                address = receiver_address,
                amount = amount,
                event = "transaction_submitted"
            );
            vec![txn]
        };

        Ok(transactions)
    }

    /// 健康检查：确认预注资账户存在且余额不低于配置下限。
    async fn is_healthy(&self) -> FunderHealthMessage {
        let account_address = self.faucet_account.address();
        let funder_balance = match self
            .get_api_client()
            .view_apt_account_balance(account_address)
            .await
        {
            Ok(response) => response.into_inner(),
            Err(e) => return FunderHealthMessage {
                can_process_requests: false,
                message: Some(format!(
                    "Failed to get account balance to determine whether tap account has sufficient funds: {:#}",
                    e
                )),
            },
        };

        TRANSFER_FUNDER_ACCOUNT_BALANCE.set(funder_balance as i64);

        if funder_balance < self.minimum_funds.0 {
            FunderHealthMessage {
                can_process_requests: false,
                message: Some(format!(
                    "Funder account {} has insufficient funds. It has {}, but the minimum is {}",
                    account_address, funder_balance, self.minimum_funds.0
                )),
            }
        } else {
            FunderHealthMessage {
                can_process_requests: true,
                message: None,
            }
        }
    }
}

fn account_address_from_private_key(private_key: &Ed25519PrivateKey) -> AccountAddress {
    let public_key = private_key.public_key();
    let auth_key = AuthenticationKey::ed25519(&public_key);
    AccountAddress::new(*auth_key.account_address())
}

// 使用 newtype 避免把最低余额和单次注资数量混用。

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct MinimumFunds(pub u64);

impl std::fmt::Display for MinimumFunds {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl FromStr for MinimumFunds {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = s
            .parse::<u64>()
            .with_context(|| format!("Parsing u64 string {} failed", s))?;
        Ok(Self(data))
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct AmountToFund(pub u64);

impl std::fmt::Display for AmountToFund {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", &self.0)
    }
}

impl FromStr for AmountToFund {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let data = s
            .parse::<u64>()
            .with_context(|| format!("Parsing u64 string {} failed", s))?;
        Ok(Self(data))
    }
}
