// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! JWK consensus 的链上配置。
//!
//! 该配置决定 validator 是否通过共识观察并发布 OIDC provider 的 JWK 集合。
//! 关闭时 keyless 交易不能依赖共识更新的新 JWK；开启时 provider 列表必须来自
//! 链上治理或兼容迁移路径，避免任意外部 URL 进入签名验证信任根。

use crate::{
    jwks::SupportedOIDCProviders,
    move_any::{Any as MoveAny, Any, AsMoveAny},
    move_utils::as_move_value::AsMoveValue,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
};
use anyhow::anyhow;
use move_core_types::value::{MoveStruct, MoveValue};
use serde::{Deserialize, Serialize};

/// JWK consensus 关闭时的 Move variant。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigOff {}

impl AsMoveAny for ConfigOff {
    const MOVE_TYPE_NAME: &'static str = "0x1::jwk_consensus_config::ConfigOff";
}

/// 被允许参与 JWK consensus 的 OIDC provider。
///
/// `name` 通常对应 JWT 的 `iss`，`config_url` 指向 OIDC discovery 文档。
/// 它只是信任根入口，实际签名仍需要匹配 provider 发布的 JWK。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct OIDCProvider {
    pub name: String,
    pub config_url: String,
}

/// JWK consensus V1 配置，包含可观察的 OIDC provider 列表。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigV1 {
    pub oidc_providers: Vec<OIDCProvider>,
}

impl AsMoveAny for ConfigV1 {
    const MOVE_TYPE_NAME: &'static str = "0x1::jwk_consensus_config::ConfigV1";
}

/// JWK consensus 的链上状态。
///
/// `Off` 是安全默认值；`V1` 只表示允许 validator 观察这些 provider，
/// 不表示某个 JWT 已通过验证。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum OnChainJWKConsensusConfig {
    Off,
    V1(ConfigV1),
}

impl OnChainJWKConsensusConfig {
    pub fn default_enabled() -> Self {
        Self::V1(ConfigV1 {
            oidc_providers: vec![OIDCProvider {
                name: "https://accounts.google.com".to_string(),
                config_url: "https://accounts.google.com/.well-known/openid-configuration"
                    .to_string(),
            }],
        })
    }

    pub fn default_disabled() -> Self {
        Self::Off
    }

    pub fn default_if_missing() -> Self {
        Self::Off
    }

    pub fn default_for_genesis() -> Self {
        // 语义上这里应使用 default_enabled()；genesis/CI 使用空列表，避免测试
        // 基础设施或真实 provider 被大量请求。
        Self::V1(ConfigV1 {
            oidc_providers: vec![],
        })
    }

    pub fn jwk_consensus_enabled(&self) -> bool {
        match self {
            Self::Off => false,
            Self::V1 { .. } => true,
        }
    }

    pub fn oidc_providers_cloned(&self) -> Vec<OIDCProvider> {
        match self {
            Self::Off => vec![],
            Self::V1(v1) => v1.oidc_providers.clone(),
        }
    }
}

impl OnChainConfig for OnChainJWKConsensusConfig {
    const MODULE_IDENTIFIER: &'static str = "jwk_consensus_config";
    const TYPE_IDENTIFIER: &'static str = "JWKConsensusConfig";

    fn deserialize_into_config(bytes: &[u8]) -> anyhow::Result<Self> {
        let variant = bcs::from_bytes::<MoveAny>(bytes)?;
        match variant.type_name.as_str() {
            ConfigOff::MOVE_TYPE_NAME => Ok(Self::Off),
            ConfigV1::MOVE_TYPE_NAME => {
                let config_v1 = Any::unpack::<ConfigV1>(ConfigV1::MOVE_TYPE_NAME, variant).map_err(|e|anyhow!("OnChainJWKConsensusConfig deserialization failed with ConfigV1 unpack error: {e}"))?;
                Ok(Self::V1(config_v1))
            },
            _ => Err(anyhow!("unknown variant type")),
        }
    }
}

impl AsMoveValue for OnChainJWKConsensusConfig {
    fn as_move_value(&self) -> MoveValue {
        let packed_variant = match self {
            Self::Off => ConfigOff {}.as_move_any(),
            Self::V1(v1) => v1.as_move_any(),
        };
        MoveValue::Struct(MoveStruct::Runtime(vec![packed_variant.as_move_value()]))
    }
}

/// `JWKConsensusConfig` 初始化前的兼容迁移路径。
///
/// 旧链上状态通过 `Features::JWK_CONSENSUS` 和 `SupportedOIDCProviders` 表示
/// provider 集合；新配置缺失时不能默认开启。
impl From<(Option<Features>, Option<SupportedOIDCProviders>)> for OnChainJWKConsensusConfig {
    fn from(
        (features, supported_oidc_providers): (Option<Features>, Option<SupportedOIDCProviders>),
    ) -> Self {
        if let Some(features) = features {
            if features.is_enabled(FeatureFlag::JWK_CONSENSUS) {
                let oidc_providers = supported_oidc_providers
                    .unwrap_or_default()
                    .providers
                    .into_iter()
                    .filter_map(|deprecated| OIDCProvider::try_from(deprecated).ok())
                    .collect();
                Self::V1(ConfigV1 { oidc_providers })
            } else {
                Self::Off
            }
        } else {
            Self::Off
        }
    }
}
