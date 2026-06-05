// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod auth_token;
mod ip_allowlist;

use self::{auth_token::AuthTokenBypasser, ip_allowlist::IpAllowlistBypasser};
use crate::{
    checkers::CheckerData,
    common::{IpRangeManagerConfig, ListManagerConfig},
};
use anyhow::Result;
use async_trait::async_trait;
use enum_dispatch::enum_dispatch;
use serde::{Deserialize, Serialize};

/// Bypasser 在 Checker 之前运行，用于判断请求是否可以完全绕过所有 Checker
/// 和相关存储写入，例如内部 IP allowlist 或专用 auth token。
#[async_trait]
#[enum_dispatch]
pub trait BypasserTrait: Sync + Send + 'static {
    /// 返回 true 表示请求可短路通过；调用方不会再执行 checker，也不会让
    /// checker 在完成阶段写入状态。
    async fn request_can_bypass(&self, data: CheckerData) -> Result<bool>;
}

/// 配置文件中的 Bypasser 枚举；仅在启动读取配置时使用，运行期会转换成
/// `Bypasser` 依次尝试。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum BypasserConfig {
    AuthToken(ListManagerConfig),
    IpAllowlist(IpRangeManagerConfig),
}

impl BypasserConfig {
    pub fn build(self) -> Result<Bypasser> {
        Ok(match self {
            BypasserConfig::AuthToken(config) => Bypasser::from(AuthTokenBypasser::new(config)?),

            BypasserConfig::IpAllowlist(config) => {
                Bypasser::from(IpAllowlistBypasser::new(config)?)
            },
        })
    }
}

/// 运行期 Bypasser 分发枚举，包含所有 `BypasserTrait` 实现。
#[enum_dispatch(BypasserTrait)]
pub enum Bypasser {
    AuthTokenBypasser,
    IpAllowlistBypasser,
}
