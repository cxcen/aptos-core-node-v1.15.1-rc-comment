// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Chunky DKG 链上配置。
//!
//! 该配置决定下一轮 Chunky DKG 是否启用，以及 secrecy/reconstruction 阈值如何
//! 从 stake 比例映射到加权分享配置。阈值会影响随机数和加密交易解密路径，
//! 必须和 epoch 的 dealer/target validator set 一起解释。

use crate::{
    move_any::{Any as MoveAny, AsMoveAny},
    move_fixed_point::FixedPoint64MoveStruct,
    move_utils::as_move_value::AsMoveValue,
    on_chain_config::OnChainConfig,
};
use anyhow::bail;
use fixed::types::U64F64;
use move_core_types::value::{MoveStruct, MoveValue};
use serde::{Deserialize, Serialize};

/// Chunky DKG 关闭时的 Move variant。
#[derive(Deserialize, Serialize)]
pub struct ConfigOff {}

impl AsMoveAny for ConfigOff {
    const MOVE_TYPE_NAME: &'static str = "0x1::chunky_dkg_config::ConfigOff";
}

/// Chunky DKG V1 阈值配置。
///
/// `secrecy_threshold` 表示低于该 stake 比例时不应恢复秘密；
/// `reconstruction_threshold` 表示超过该比例时应能恢复秘密。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigV1 {
    pub secrecy_threshold: FixedPoint64MoveStruct,
    pub reconstruction_threshold: FixedPoint64MoveStruct,
}

impl Default for ConfigV1 {
    fn default() -> Self {
        Self {
            secrecy_threshold: FixedPoint64MoveStruct::from_u64f64(
                U64F64::from_num(1) / U64F64::from_num(2),
            ),
            reconstruction_threshold: FixedPoint64MoveStruct::from_u64f64(
                U64F64::from_num(2) / U64F64::from_num(3),
            ),
        }
    }
}

impl AsMoveAny for ConfigV1 {
    const MOVE_TYPE_NAME: &'static str = "0x1::chunky_dkg_config::ConfigV1";
}

/// shadow mode 下的 Chunky DKG V1 配置。
///
/// `grace_period_secs` 给 shadow rollout 留出观察窗口，避免配置刚生效就被当作
/// 完整生产路径处理。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigShadowV1 {
    pub secrecy_threshold: FixedPoint64MoveStruct,
    pub reconstruction_threshold: FixedPoint64MoveStruct,
    pub grace_period_secs: u64,
}

impl AsMoveAny for ConfigShadowV1 {
    const MOVE_TYPE_NAME: &'static str = "0x1::chunky_dkg_config::ConfigShadowV1";
}

/// Move `Any` 包装后的 Chunky DKG 配置资源。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ChunkyDKGConfigMoveStruct {
    variant: MoveAny,
}

/// Chunky DKG 的链上配置状态。
///
/// `Off` 是缺省安全状态；`ShadowV1` 表示链上配置可被读取和观察，但调用方仍需
/// 结合 shadow mode 语义决定是否进入完整 DKG/解密路径。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum OnChainChunkyDKGConfig {
    Off,
    V1(ConfigV1),
    ShadowV1(ConfigShadowV1),
}

impl OnChainChunkyDKGConfig {
    pub fn new_v1(
        secrecy_threshold_in_percentage: u64,
        reconstruct_threshold_in_percentage: u64,
    ) -> Self {
        let secrecy_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(secrecy_threshold_in_percentage) / U64F64::from_num(100),
        );
        let reconstruction_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(reconstruct_threshold_in_percentage) / U64F64::from_num(100),
        );
        Self::V1(ConfigV1 {
            secrecy_threshold,
            reconstruction_threshold,
        })
    }

    /// 新 epoch 上 DKG 与共识使用的有效 Chunky DKG 配置。
    ///
    /// 若本地 seq num 已领先链上 seq num，说明本地配置更新尚未被链上确认，
    /// 此时回退为关闭，避免节点对同一 epoch 使用不同阈值。
    pub fn from_configs(
        local_seqnum: u64,
        onchain_seqnum: u64,
        onchain_raw_config: Option<ChunkyDKGConfigMoveStruct>,
    ) -> Self {
        if local_seqnum > onchain_seqnum {
            Self::default_disabled()
        } else {
            onchain_raw_config
                .and_then(|onchain_raw| OnChainChunkyDKGConfig::try_from(onchain_raw).ok())
                .unwrap_or_else(OnChainChunkyDKGConfig::default_if_missing)
        }
    }
}

impl TryFrom<ChunkyDKGConfigMoveStruct> for OnChainChunkyDKGConfig {
    type Error = anyhow::Error;

    fn try_from(value: ChunkyDKGConfigMoveStruct) -> Result<Self, Self::Error> {
        let ChunkyDKGConfigMoveStruct { variant } = value;
        let variant_type_name = variant.type_name.as_str();
        match variant_type_name {
            ConfigOff::MOVE_TYPE_NAME => Ok(OnChainChunkyDKGConfig::Off),
            ConfigV1::MOVE_TYPE_NAME => {
                let v1 = MoveAny::unpack(ConfigV1::MOVE_TYPE_NAME, variant)?;
                Ok(OnChainChunkyDKGConfig::V1(v1))
            },
            ConfigShadowV1::MOVE_TYPE_NAME => {
                let sv1 = MoveAny::unpack(ConfigShadowV1::MOVE_TYPE_NAME, variant)?;
                Ok(OnChainChunkyDKGConfig::ShadowV1(sv1))
            },
            unknown => bail!("unknown variant type: {}", unknown),
        }
    }
}

impl From<OnChainChunkyDKGConfig> for ChunkyDKGConfigMoveStruct {
    fn from(value: OnChainChunkyDKGConfig) -> Self {
        let variant = match value {
            OnChainChunkyDKGConfig::Off => MoveAny::pack(ConfigOff::MOVE_TYPE_NAME, ConfigOff {}),
            OnChainChunkyDKGConfig::V1(v1) => MoveAny::pack(ConfigV1::MOVE_TYPE_NAME, v1),
            OnChainChunkyDKGConfig::ShadowV1(sv1) => {
                MoveAny::pack(ConfigShadowV1::MOVE_TYPE_NAME, sv1)
            },
        };
        ChunkyDKGConfigMoveStruct { variant }
    }
}

impl OnChainChunkyDKGConfig {
    pub fn default_enabled() -> Self {
        OnChainChunkyDKGConfig::V1(ConfigV1::default())
    }

    pub fn new_shadow_v1(
        secrecy_threshold_in_percentage: u64,
        reconstruct_threshold_in_percentage: u64,
        grace_period_secs: u64,
    ) -> Self {
        let secrecy_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(secrecy_threshold_in_percentage) / U64F64::from_num(100),
        );
        let reconstruction_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(reconstruct_threshold_in_percentage) / U64F64::from_num(100),
        );
        Self::ShadowV1(ConfigShadowV1 {
            secrecy_threshold,
            reconstruction_threshold,
            grace_period_secs,
        })
    }

    pub fn default_disabled() -> Self {
        OnChainChunkyDKGConfig::Off
    }

    pub fn default_if_missing() -> Self {
        OnChainChunkyDKGConfig::Off
    }

    pub fn default_for_genesis() -> Self {
        OnChainChunkyDKGConfig::Off
    }

    pub fn chunky_dkg_enabled(&self) -> bool {
        match self {
            OnChainChunkyDKGConfig::Off => false,
            OnChainChunkyDKGConfig::V1(_) | OnChainChunkyDKGConfig::ShadowV1(_) => true,
        }
    }

    pub fn is_shadow_mode(&self) -> bool {
        matches!(self, OnChainChunkyDKGConfig::ShadowV1(_))
    }

    pub fn secrecy_threshold(&self) -> Option<U64F64> {
        match self {
            OnChainChunkyDKGConfig::Off => None,
            OnChainChunkyDKGConfig::V1(v1) => Some(v1.secrecy_threshold.as_u64f64()),
            OnChainChunkyDKGConfig::ShadowV1(sv1) => Some(sv1.secrecy_threshold.as_u64f64()),
        }
    }

    pub fn reconstruct_threshold(&self) -> Option<U64F64> {
        match self {
            OnChainChunkyDKGConfig::Off => None,
            OnChainChunkyDKGConfig::V1(v1) => Some(v1.reconstruction_threshold.as_u64f64()),
            OnChainChunkyDKGConfig::ShadowV1(sv1) => Some(sv1.reconstruction_threshold.as_u64f64()),
        }
    }
}

impl OnChainConfig for ChunkyDKGConfigMoveStruct {
    const MODULE_IDENTIFIER: &'static str = "chunky_dkg_config";
    const TYPE_IDENTIFIER: &'static str = "ChunkyDKGConfig";
}

impl AsMoveValue for ChunkyDKGConfigMoveStruct {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.variant.as_move_value()]))
    }
}

/// Chunky DKG 配置的链上序号。
///
/// DKG/共识用它判断本地配置和链上配置是否在同一版本，防止跨 epoch 或跨治理
/// 更新混用阈值。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ChunkyDKGConfigSeqNum {
    pub seq_num: u64,
}

impl ChunkyDKGConfigSeqNum {
    pub fn default_if_missing() -> Self {
        Self { seq_num: 0 }
    }
}

impl OnChainConfig for ChunkyDKGConfigSeqNum {
    const MODULE_IDENTIFIER: &'static str = "chunky_dkg_config_seqnum";
    const TYPE_IDENTIFIER: &'static str = "ChunkyDKGConfigSeqNum";
}
