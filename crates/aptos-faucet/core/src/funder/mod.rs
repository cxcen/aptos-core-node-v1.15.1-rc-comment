// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod common;
mod fake;
mod mint;
mod transfer;

pub use self::{
    common::{ApiConnectionConfig, AssetConfig, TransactionSubmissionConfig, DEFAULT_ASSET_NAME},
    mint::{MintAssetConfig, MintFunderConfig},
};
use self::{fake::FakeFunderConfig, transfer::TransferFunderConfig};
use crate::endpoints::AptosTapError;
use anyhow::{Context, Result};
use aptos_sdk::types::{account_address::AccountAddress, transaction::SignedTransaction};
use async_trait::async_trait;
use enum_dispatch::enum_dispatch;
pub use fake::FakeFunder;
pub use mint::MintFunder;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
pub use transfer::TransferFunder;

/// Funder 是 faucet 真正执行“给账户注资”的组件。不同实现的语义不同：
/// FakeFunder 只用于测试/占位，不提交交易；MintFunder 通过 mint 能力构造
/// 并提交真实 mint 交易；TransferFunder 从预注资账户构造并提交真实转账。
#[async_trait]
#[enum_dispatch]
pub trait FunderTrait: Sync + Send + 'static {
    /// 执行 Funder 相关的资格检查和注资。资格检查通常需要读取链上状态，
    /// 例如接收账户是否已存在、funder 账户是否健康。`check_only` 为 true
    /// 时只做这些前置检查，不提交任何交易；为 false 时才可能向节点 API
    /// 提交真实交易。
    async fn fund(
        &self,
        amount: Option<u64>,
        receiver_address: AccountAddress,
        asset: Option<String>,
        check_only: bool,
        // 如果某个 Bypasser 已允许该请求跳过 Checker，则为 true。
        did_bypass_checkers: bool,
    ) -> Result<Vec<SignedTransaction>, AptosTapError>;

    /// 返回 Funder 是否健康并能继续接收请求。健康检查会通过 `/` 端点暴露，
    /// 例如 TransferFunder 余额不足时会在这里报告不可服务。
    async fn is_healthy(&self) -> FunderHealthMessage {
        FunderHealthMessage {
            can_process_requests: true,
            message: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum FunderConfig {
    /// 测试/占位用 funder，不提交交易，始终返回空交易列表。
    FakeFunder(FakeFunderConfig),

    /// 使用 mint capability 进行注资；真实请求会向节点提交 mint 交易。
    MintFunder(MintFunderConfig),

    /// 使用配置中的预注资账户向接收账户转账；真实请求会提交转账交易。
    TransferFunder(TransferFunderConfig),
}

impl FunderConfig {
    pub async fn build(self) -> Result<Arc<Funder>> {
        match self {
            FunderConfig::FakeFunder(_) => Ok(Arc::new(Funder::from(FakeFunder))),
            FunderConfig::MintFunder(config) => Ok(Arc::new(Funder::from(
                config
                    .build_funder()
                    .await
                    .context("Failed to build MintFunder")?,
            ))),
            FunderConfig::TransferFunder(config) => Ok(Arc::new(Funder::from(
                config
                    .build_funder()
                    .await
                    .context("Failed to build TransferFunder")?,
            ))),
        }
    }
}

/// 运行期 Funder 分发枚举，包含所有 `FunderTrait` 实现。
#[enum_dispatch(FunderTrait)]
pub enum Funder {
    FakeFunder,
    MintFunder,
    TransferFunder,
}

#[derive(Debug, Clone)]
pub struct FunderHealthMessage {
    /// 如果 Funder 仍可处理请求，应返回 true。
    pub can_process_requests: bool,
    pub message: Option<String>,
}
