// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识随机数的链上配置。
//!
//! 随机数配置由 DKG 与 consensus 在 epoch 边界读取。`secrecy_threshold` 与
//! `reconstruction_threshold` 控制加权分享的安全/活性边界，必须和目标 validator
//! set 的投票权一起解释；配置缺失时默认关闭，以避免未治理启用的随机数路径参与共识。

use crate::{
    move_any::{Any as MoveAny, AsMoveAny},
    move_fixed_point::FixedPoint64MoveStruct,
    move_utils::as_move_value::AsMoveValue,
    on_chain_config::OnChainConfig,
};
use anyhow::anyhow;
use fixed::types::U64F64;
use move_core_types::value::{MoveStruct, MoveValue};
use serde::{Deserialize, Serialize};

/// 随机数关闭时的 Move variant。
#[derive(Deserialize, Serialize)]
pub struct ConfigOff {}

impl AsMoveAny for ConfigOff {
    const MOVE_TYPE_NAME: &'static str = "0x1::randomness_config::ConfigOff";
}

/// 随机数 V1 阈值配置。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigV1 {
    /// 低于该 stake 比例时不应泄露随机数。
    pub secrecy_threshold: FixedPoint64MoveStruct,
    /// 达到该 stake 比例时应能重构随机数。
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
    const MOVE_TYPE_NAME: &'static str = "0x1::randomness_config::ConfigV1";
}

/// `ConfigV2` 曾用于 randomness fast path。
///
/// fast path 已移除，但保留 `ConfigV2` 以兼容使用过 V2 的历史 DKG 交易 replay。
/// 当前它等价于 V1，`fast_path_secrecy_threshold` 字段会被忽略。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConfigV2 {
    pub secrecy_threshold: FixedPoint64MoveStruct,
    pub reconstruction_threshold: FixedPoint64MoveStruct,
    pub fast_path_secrecy_threshold: FixedPoint64MoveStruct,
}

impl AsMoveAny for ConfigV2 {
    const MOVE_TYPE_NAME: &'static str = "0x1::randomness_config::ConfigV2";
}

/// 随机数配置的链上序号。
///
/// DKG 与共识用它判断本地配置是否已被链上确认，避免同一 epoch 内阈值视图不一致。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct RandomnessConfigSeqNum {
    pub seq_num: u64,
}

impl RandomnessConfigSeqNum {
    pub fn default_if_missing() -> Self {
        Self { seq_num: 0 }
    }
}

impl OnChainConfig for RandomnessConfigSeqNum {
    const MODULE_IDENTIFIER: &'static str = "randomness_config_seqnum";
    const TYPE_IDENTIFIER: &'static str = "RandomnessConfigSeqNum";
}

/// Move `Any` 包装后的随机数配置资源。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct RandomnessConfigMoveStruct {
    variant: MoveAny,
}

/// 随机数链上配置状态。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum OnChainRandomnessConfig {
    Off,
    V1(ConfigV1),
    /// 为历史兼容保留；当前按 V1 处理，忽略 fast path 阈值。
    V2(ConfigV2),
}

impl OnChainRandomnessConfig {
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

    pub fn new_v2(
        secrecy_threshold_in_percentage: u64,
        reconstruct_threshold_in_percentage: u64,
        fast_path_secrecy_threshold_in_percentage: u64,
    ) -> Self {
        let secrecy_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(secrecy_threshold_in_percentage) / U64F64::from_num(100),
        );
        let reconstruction_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(reconstruct_threshold_in_percentage) / U64F64::from_num(100),
        );
        let fast_path_secrecy_threshold = FixedPoint64MoveStruct::from_u64f64(
            U64F64::from_num(fast_path_secrecy_threshold_in_percentage) / U64F64::from_num(100),
        );
        Self::V2(ConfigV2 {
            secrecy_threshold,
            reconstruction_threshold,
            fast_path_secrecy_threshold,
        })
    }

    /// 新 epoch 上 DKG 与共识实际采用的随机数配置。
    ///
    /// 若本地 seq num 大于链上 seq num，说明本地配置尚未在链上确认，此时关闭
    /// 随机数，避免 validator 对同一 epoch 使用不同阈值。
    pub fn from_configs(
        local_seqnum: u64,
        onchain_seqnum: u64,
        onchain_raw_config: Option<RandomnessConfigMoveStruct>,
    ) -> Self {
        if local_seqnum > onchain_seqnum {
            Self::default_disabled()
        } else {
            onchain_raw_config
                .and_then(|onchain_raw| OnChainRandomnessConfig::try_from(onchain_raw).ok())
                .unwrap_or_else(OnChainRandomnessConfig::default_if_missing)
        }
    }
}

impl TryFrom<RandomnessConfigMoveStruct> for OnChainRandomnessConfig {
    type Error = anyhow::Error;

    fn try_from(value: RandomnessConfigMoveStruct) -> Result<Self, Self::Error> {
        let RandomnessConfigMoveStruct { variant } = value;
        let variant_type_name = variant.type_name.as_str();
        match variant_type_name {
            ConfigOff::MOVE_TYPE_NAME => Ok(Self::Off),
            ConfigV1::MOVE_TYPE_NAME => {
                let v1 = MoveAny::unpack(ConfigV1::MOVE_TYPE_NAME, variant)
                    .map_err(|e| anyhow!("unpack as v1 failed: {e}"))?;
                Ok(Self::V1(v1))
            },
            ConfigV2::MOVE_TYPE_NAME => {
                let v2 = MoveAny::unpack(ConfigV2::MOVE_TYPE_NAME, variant)
                    .map_err(|e| anyhow!("unpack as v2 failed: {e}"))?;
                Ok(Self::V2(v2))
            },
            _ => Err(anyhow!("unknown variant type")),
        }
    }
}

impl From<OnChainRandomnessConfig> for RandomnessConfigMoveStruct {
    fn from(value: OnChainRandomnessConfig) -> Self {
        let variant = match value {
            OnChainRandomnessConfig::Off => MoveAny::pack(ConfigOff::MOVE_TYPE_NAME, ConfigOff {}),
            OnChainRandomnessConfig::V1(v1) => MoveAny::pack(ConfigV1::MOVE_TYPE_NAME, v1),
            OnChainRandomnessConfig::V2(v2) => MoveAny::pack(ConfigV2::MOVE_TYPE_NAME, v2),
        };
        Self { variant }
    }
}

impl OnChainRandomnessConfig {
    pub fn default_enabled() -> Self {
        Self::V1(ConfigV1::default())
    }

    pub fn default_disabled() -> Self {
        Self::Off
    }

    pub fn default_if_missing() -> Self {
        Self::Off
    }

    pub fn default_for_genesis() -> Self {
        Self::V1(ConfigV1::default())
    }

    pub fn randomness_enabled(&self) -> bool {
        match self {
            Self::Off => false,
            Self::V1(_) | Self::V2(_) => true,
        }
    }

    pub fn secrecy_threshold(&self) -> Option<U64F64> {
        match self {
            Self::Off => None,
            Self::V1(v1) => Some(v1.secrecy_threshold.as_u64f64()),
            Self::V2(v2) => Some(v2.secrecy_threshold.as_u64f64()),
        }
    }

    pub fn reconstruct_threshold(&self) -> Option<U64F64> {
        match self {
            Self::Off => None,
            Self::V1(v1) => Some(v1.reconstruction_threshold.as_u64f64()),
            Self::V2(v2) => Some(v2.reconstruction_threshold.as_u64f64()),
        }
    }

    pub fn fast_path_secrecy_threshold(&self) -> Option<U64F64> {
        match self {
            Self::Off | Self::V1(_) => None,
            Self::V2(v2) => Some(v2.fast_path_secrecy_threshold.as_u64f64()),
        }
    }
}

impl OnChainConfig for RandomnessConfigMoveStruct {
    const MODULE_IDENTIFIER: &'static str = "randomness_config";
    const TYPE_IDENTIFIER: &'static str = "RandomnessConfig";
}

impl AsMoveValue for RandomnessConfigMoveStruct {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.variant.as_move_value()]))
    }
}
