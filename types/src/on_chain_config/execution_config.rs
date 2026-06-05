// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 执行层链上配置。
//!
//! 这些配置会进入 block executor、transaction shuffler、deduper、block gas limit
//! 和 auxiliary info 生成路径。所有 validator 必须对同一 block 使用同一链上配置；
//! 本地配置只能影响性能或缓存，不能改变执行结果。

use crate::{
    block_executor::config::BlockExecutorConfigFromOnchain, on_chain_config::OnChainConfig,
};
use anyhow::{format_err, Result};
use serde::{Deserialize, Serialize};

/// 链上执行配置的版本化表示。
///
/// 使用 enum 包装是为了安全追加字段并保持历史 BCS 布局。`Missing` 是一个显式
/// 历史回放状态：当链上资源尚不存在时，访问器必须返回注册该配置之前的行为。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum OnChainExecutionConfig {
    V1(ExecutionConfigV1),
    V2(ExecutionConfigV2),
    V3(ExecutionConfigV3),
    /// 为保持 replay 兼容，`Missing` 下任何新 feature 都必须回退到
    /// `OnChainExecutionConfig` 注册前的旧行为。
    Missing,
    // 提醒：V4 及未来版本应追加在 `Missing` 之后，enum 顺序影响 BCS 布局。
    V4(ExecutionConfigV4),
    V5(ExecutionConfigV5),
    V6(ExecutionConfigV6),
    V7(ExecutionConfigV7),
}

/// 对外暴露执行配置的访问层。
///
/// 每个方法都承担版本兼容转换责任，调用方不应自行匹配旧版本字段再猜测默认值。
impl OnChainExecutionConfig {
    /// 当前使用的交易重排策略。
    pub fn transaction_shuffler_type(&self) -> TransactionShufflerType {
        match self {
            Self::Missing => TransactionShufflerType::NoShuffling,
            Self::V1(config) => config.transaction_shuffler_type,
            Self::V2(config) => config.transaction_shuffler_type,
            Self::V3(config) => config.transaction_shuffler_type,
            Self::V4(config) => config.transaction_shuffler_type,
            Self::V5(config) => config.transaction_shuffler_type,
            Self::V6(config) => config.transaction_shuffler_type,
            Self::V7(config) => config.transaction_shuffler_type,
        }
    }

    /// 当前使用的每 block gas limit 形式。
    pub fn block_gas_limit_type(&self) -> BlockGasLimitType {
        match self {
            Self::Missing => BlockGasLimitType::NoLimit,
            Self::V1(_config) => BlockGasLimitType::NoLimit,
            Self::V2(config) => config
                .block_gas_limit
                .map_or(BlockGasLimitType::NoLimit, BlockGasLimitType::Limit),
            Self::V3(config) => config
                .block_gas_limit
                .map_or(BlockGasLimitType::NoLimit, BlockGasLimitType::Limit),
            Self::V4(config) => config.block_gas_limit_type,
            Self::V5(config) => config.block_gas_limit_type,
            Self::V6(config) => config.block_gas_limit_type,
            Self::V7(config) => config.block_gas_limit_type,
        }
    }

    pub fn enable_per_block_gas_limit(&self) -> bool {
        match self {
            Self::Missing | Self::V1(_) | Self::V2(_) | Self::V3(_) | Self::V4(_) => false,
            Self::V5(config) => config.enable_per_block_gas_limit,
            Self::V6(config) => config.enable_per_block_gas_limit,
            Self::V7(config) => config.enable_per_block_gas_limit,
        }
    }

    pub fn gas_price_to_burn(&self) -> Option<u64> {
        match self {
            Self::Missing | Self::V1(_) | Self::V2(_) | Self::V3(_) | Self::V4(_) | Self::V5(_) => {
                None
            },
            Self::V6(config) => Some(config.gas_price_to_burn),
            Self::V7(config) => Some(config.gas_price_to_burn),
        }
    }

    pub fn persisted_auxiliary_info_version(&self) -> u8 {
        match self {
            Self::Missing
            | Self::V1(_)
            | Self::V2(_)
            | Self::V3(_)
            | Self::V4(_)
            | Self::V5(_)
            | Self::V6(_) => 0,
            Self::V7(config) => config.persisted_auxiliary_info_version,
        }
    }

    pub fn block_executor_onchain_config(&self) -> BlockExecutorConfigFromOnchain {
        BlockExecutorConfigFromOnchain::new(
            self.block_gas_limit_type(),
            self.enable_per_block_gas_limit(),
            self.gas_price_to_burn(),
        )
    }

    /// 当前使用的 transaction deduper 类型。
    pub fn transaction_deduper_type(&self) -> TransactionDeduperType {
        match self {
            // 该去重行为早于 OnChainExecutionConfig 注册，因此 Missing 必须保留旧行为。
            Self::Missing => TransactionDeduperType::TxnHashAndAuthenticatorV1,
            Self::V1(_config) => TransactionDeduperType::NoDedup,
            Self::V2(_config) => TransactionDeduperType::NoDedup,
            Self::V3(config) => config.transaction_deduper_type,
            Self::V4(config) => config.transaction_deduper_type,
            Self::V5(config) => config.transaction_deduper_type,
            Self::V6(config) => config.transaction_deduper_type,
            Self::V7(config) => config.transaction_deduper_type,
        }
    }

    /// 新网络（如 devnet、forge）使用的默认值。
    ///
    /// 这里可以启用已准备部署的功能，但它不是历史缺失配置的回退来源。
    pub fn default_for_genesis() -> Self {
        Self::V7(ExecutionConfigV7 {
            transaction_shuffler_type: TransactionShufflerType::default_for_genesis(),
            block_gas_limit_type: BlockGasLimitType::default_for_genesis(),
            enable_per_block_gas_limit: true,
            transaction_deduper_type: TransactionDeduperType::TxnHashAndAuthenticatorV1,
            gas_price_to_burn: 90,
            persisted_auxiliary_info_version: 1,
        })
    }

    /// 链上配置未初始化时的默认值。
    ///
    /// 为保证历史 replay，该值不应随当前部署偏好改变。
    pub fn default_if_missing() -> Self {
        Self::Missing
    }
}

impl BlockGasLimitType {
    pub fn default_for_genesis() -> Self {
        Self::ComplexLimitV1 {
            effective_block_gas_limit: 200000,
            execution_gas_effective_multiplier: 1,
            io_gas_effective_multiplier: 1,
            conflict_penalty_window: 9,
            use_granular_resource_group_conflicts: false,
            use_module_publishing_block_conflict: true,
            block_output_limit: Some(4 * 1024 * 1024),
            include_user_txn_size_in_block_output: true,
            add_block_limit_outcome_onchain: true,
        }
    }
}

impl OnChainConfig for OnChainExecutionConfig {
    const MODULE_IDENTIFIER: &'static str = "execution_config";
    const TYPE_IDENTIFIER: &'static str = "ExecutionConfig";

    /// Move 资源形如：
    /// ```ignore
    /// struct AptosExecutionConfig has copy, drop, store {
    ///    config: vector<u8>,
    /// }
    /// ```
    /// 因此需要两轮 BCS 反序列化：先解出外层 `vector<u8>`，再解出
    /// `OnChainExecutionConfig`。
    fn deserialize_into_config(bytes: &[u8]) -> Result<Self> {
        let raw_bytes: Vec<u8> = bcs::from_bytes(bytes)?;
        bcs::from_bytes(&raw_bytes)
            .map_err(|e| format_err!("[on-chain config] Failed to deserialize into config: {}", e))
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV1 {
    pub transaction_shuffler_type: TransactionShufflerType,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV2 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit: Option<u64>,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV3 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit: Option<u64>,
    pub transaction_deduper_type: TransactionDeduperType,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV4 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit_type: BlockGasLimitType,
    pub transaction_deduper_type: TransactionDeduperType,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV5 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit_type: BlockGasLimitType,
    pub enable_per_block_gas_limit: bool,
    pub transaction_deduper_type: TransactionDeduperType,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV6 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit_type: BlockGasLimitType,
    pub enable_per_block_gas_limit: bool,
    pub transaction_deduper_type: TransactionDeduperType,
    pub gas_price_to_burn: u64,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ExecutionConfigV7 {
    pub transaction_shuffler_type: TransactionShufflerType,
    pub block_gas_limit_type: BlockGasLimitType,
    pub enable_per_block_gas_limit: bool,
    pub transaction_deduper_type: TransactionDeduperType,
    pub gas_price_to_burn: u64,
    pub persisted_auxiliary_info_version: u8,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")] // cannot use tag = "type" as nested enums cannot work, and bcs doesn't support it
pub enum TransactionShufflerType {
    NoShuffling,
    DeprecatedSenderAwareV1(u32),
    SenderAwareV2(u32),
    DeprecatedFairness,
    UseCaseAware {
        sender_spread_factor: usize,
        platform_use_case_spread_factor: usize,
        user_use_case_spread_factor: usize,
    },
    UseCaseAndEncryptedTxnsAware {
        sender_spread_factor: usize,
        platform_use_case_spread_factor: usize,
        user_use_case_spread_factor: usize,
    },
}

impl TransactionShufflerType {
    pub fn default_for_genesis() -> Self {
        Self::UseCaseAware {
            sender_spread_factor: 32,
            platform_use_case_spread_factor: 0,
            user_use_case_spread_factor: 4,
        }
    }

    pub fn user_use_case_spread_factor(&self) -> Option<usize> {
        match self {
            Self::NoShuffling
            | Self::DeprecatedSenderAwareV1(_)
            | Self::SenderAwareV2(_)
            | Self::DeprecatedFairness => None,
            Self::UseCaseAware {
                user_use_case_spread_factor,
                ..
            }
            | Self::UseCaseAndEncryptedTxnsAware {
                user_use_case_spread_factor,
                ..
            } => Some(*user_use_case_spread_factor),
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")] // cannot use tag = "type" as nested enums cannot work, and bcs doesn't support it
pub enum TransactionDeduperType {
    NoDedup,
    TxnHashAndAuthenticatorV1,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")] // cannot use tag = "type" as nested enums cannot work, and bcs doesn't support it
pub enum BlockGasLimitType {
    NoLimit,
    Limit(u64),
    /// 同时提供两个 block 限制：
    /// 1. `effective_block_gas_limit`
    /// 2. `block_output_limit`
    ComplexLimitV1 {
        /// 有效 block gas limit 的公式：
        /// `effective_block_gas_limit <
        /// (execution_gas_effective_multiplier * execution_gas_used
        /// + io_gas_effective_multiplier * io_gas_used)
        /// * (1 + conflict_penalty_window 内的冲突数)`。
        effective_block_gas_limit: u64,
        execution_gas_effective_multiplier: u64,
        io_gas_effective_multiplier: u64,
        conflict_penalty_window: u32,

        /// 为 true 时按 resource group 内的具体 Tag 判断冲突；为 false 时，
        /// 同一 resource group 内即使 Tag 不重叠也按冲突处理。
        use_granular_resource_group_conflicts: bool,
        /// 当前 module publishing 会回退到顺序执行，即便没有读写冲突。启用后可把
        /// 这类回退计入 block conflict。
        ///
        /// 注意：当前尚不支持。
        use_module_publishing_block_conflict: bool,

        /// 对交易输出总近似大小设置 block 级字节上限。
        block_output_limit: Option<u64>,
        /// 设置后，近似 block output size 会包含用户交易本身大小，并与
        /// `block_output_limit` 比较。
        include_user_txn_size_in_block_output: bool,

        /// 设置后创建包含 `BlockEndInfo` 的 `BlockEpilogue` 交易，而不是
        /// `StateCheckpoint`。
        ///
        /// 注意：当前尚不支持。
        add_block_limit_outcome_onchain: bool,
    },
}

impl BlockGasLimitType {
    pub fn block_gas_limit(&self) -> Option<u64> {
        match self {
            Self::NoLimit => None,
            Self::Limit(limit) => Some(*limit),
            Self::ComplexLimitV1 {
                effective_block_gas_limit,
                ..
            } => Some(*effective_block_gas_limit),
        }
    }

    pub fn execution_gas_effective_multiplier(&self) -> u64 {
        match self {
            Self::NoLimit => 1,
            Self::Limit(_) => 1,
            Self::ComplexLimitV1 {
                execution_gas_effective_multiplier,
                ..
            } => *execution_gas_effective_multiplier,
        }
    }

    pub fn io_gas_effective_multiplier(&self) -> u64 {
        match self {
            Self::NoLimit => 1,
            Self::Limit(_) => 1,
            Self::ComplexLimitV1 {
                io_gas_effective_multiplier,
                ..
            } => *io_gas_effective_multiplier,
        }
    }

    pub fn block_output_limit(&self) -> Option<u64> {
        match self {
            Self::NoLimit => None,
            Self::Limit(_) => None,
            Self::ComplexLimitV1 {
                block_output_limit, ..
            } => *block_output_limit,
        }
    }

    pub fn conflict_penalty_window(&self) -> Option<u32> {
        match self {
            Self::NoLimit => None,
            Self::Limit(_) => None,
            Self::ComplexLimitV1 {
                conflict_penalty_window,
                ..
            } => {
                if *conflict_penalty_window > 1 {
                    Some(*conflict_penalty_window)
                } else {
                    None
                }
            },
        }
    }

    pub fn use_module_publishing_block_conflict(&self) -> bool {
        match self {
            Self::NoLimit => false,
            Self::Limit(_) => false,
            Self::ComplexLimitV1 {
                use_module_publishing_block_conflict,
                ..
            } => *use_module_publishing_block_conflict,
        }
    }

    pub fn include_user_txn_size_in_block_output(&self) -> bool {
        match self {
            Self::NoLimit => false,
            Self::Limit(_) => false,
            Self::ComplexLimitV1 {
                include_user_txn_size_in_block_output,
                ..
            } => *include_user_txn_size_in_block_output,
        }
    }

    pub fn add_block_limit_outcome_onchain(&self) -> bool {
        match self {
            Self::NoLimit => false,
            Self::Limit(_) => false,
            Self::ComplexLimitV1 {
                add_block_limit_outcome_onchain,
                ..
            } => *add_block_limit_outcome_onchain,
        }
    }

    pub fn use_granular_resource_group_conflicts(&self) -> bool {
        match self {
            Self::NoLimit => false,
            Self::Limit(_) => false,
            Self::ComplexLimitV1 {
                use_granular_resource_group_conflicts,
                ..
            } => *use_granular_resource_group_conflicts,
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::on_chain_config::{InMemoryOnChainConfig, OnChainConfigPayload};
    use rand::Rng;
    use std::collections::HashMap;

    #[test]
    fn test_config_yaml_serialization() {
        let config = OnChainExecutionConfig::default_for_genesis();
        let s = serde_yaml::to_string(&config).unwrap();

        serde_yaml::from_str::<OnChainExecutionConfig>(&s).unwrap();
    }

    #[test]
    fn test_config_bcs_serialization() {
        let config = OnChainExecutionConfig::default_for_genesis();
        let s = bcs::to_bytes(&config).unwrap();

        bcs::from_bytes::<OnChainExecutionConfig>(&s).unwrap();
    }

    #[test]
    fn test_config_serialization() {
        let config = OnChainExecutionConfig::V1(ExecutionConfigV1 {
            transaction_shuffler_type: TransactionShufflerType::default_for_genesis(),
        });

        let s = serde_yaml::to_string(&config).unwrap();
        let result = serde_yaml::from_str::<OnChainExecutionConfig>(&s).unwrap();
        assert_eq!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::default_for_genesis(),
        );

        // V2 test with random per-block gas limit
        let rand_gas_limit = rand::thread_rng().gen_range(0, 1000000) as u64;
        let config = OnChainExecutionConfig::V2(ExecutionConfigV2 {
            transaction_shuffler_type: TransactionShufflerType::default_for_genesis(),
            block_gas_limit: Some(rand_gas_limit),
        });

        let s = serde_yaml::to_string(&config).unwrap();
        let result = serde_yaml::from_str::<OnChainExecutionConfig>(&s).unwrap();
        assert_eq!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::default_for_genesis(),
        );
        assert_eq!(
            result.block_gas_limit_type(),
            BlockGasLimitType::Limit(rand_gas_limit)
        );

        // V2 test with no per-block gas limit
        let config = OnChainExecutionConfig::V2(ExecutionConfigV2 {
            transaction_shuffler_type: TransactionShufflerType::default_for_genesis(),
            block_gas_limit: None,
        });

        let s = serde_yaml::to_string(&config).unwrap();
        let result = serde_yaml::from_str::<OnChainExecutionConfig>(&s).unwrap();
        assert_eq!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::default_for_genesis(),
        );
        assert_eq!(result.block_gas_limit_type(), BlockGasLimitType::NoLimit);
    }

    #[test]
    fn test_config_onchain_payload() {
        let execution_config = OnChainExecutionConfig::V1(ExecutionConfigV1 {
            transaction_shuffler_type: TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                platform_use_case_spread_factor: 0,
                user_use_case_spread_factor: 0,
            },
        });

        let mut configs = HashMap::new();
        configs.insert(
            OnChainExecutionConfig::CONFIG_ID,
            // 该配置需要双层序列化，详见 deserialize_into_config。
            bcs::to_bytes(&bcs::to_bytes(&execution_config).unwrap()).unwrap(),
        );

        let payload = OnChainConfigPayload::new(1, InMemoryOnChainConfig::new(configs));

        let result: OnChainExecutionConfig = payload.get().unwrap();
        assert!(matches!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                ..
            }
        ));

        // V2 test with random per-block gas limit
        let rand_gas_limit = rand::thread_rng().gen_range(0, 1000000) as u64;
        let execution_config = OnChainExecutionConfig::V2(ExecutionConfigV2 {
            transaction_shuffler_type: TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                platform_use_case_spread_factor: 0,
                user_use_case_spread_factor: 0,
            },
            block_gas_limit: Some(rand_gas_limit),
        });

        let mut configs = HashMap::new();
        configs.insert(
            OnChainExecutionConfig::CONFIG_ID,
            // Requires double serialization, check deserialize_into_config for more details
            bcs::to_bytes(&bcs::to_bytes(&execution_config).unwrap()).unwrap(),
        );

        let payload = OnChainConfigPayload::new(1, InMemoryOnChainConfig::new(configs));

        let result: OnChainExecutionConfig = payload.get().unwrap();
        assert!(matches!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                ..
            }
        ));
        assert_eq!(
            result.block_gas_limit_type(),
            BlockGasLimitType::Limit(rand_gas_limit)
        );

        // V2 test with no per-block gas limit
        let execution_config = OnChainExecutionConfig::V2(ExecutionConfigV2 {
            transaction_shuffler_type: TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                platform_use_case_spread_factor: 0,
                user_use_case_spread_factor: 0,
            },
            block_gas_limit: None,
        });

        let mut configs = HashMap::new();
        configs.insert(
            OnChainExecutionConfig::CONFIG_ID,
            // Requires double serialization, check deserialize_into_config for more details
            bcs::to_bytes(&bcs::to_bytes(&execution_config).unwrap()).unwrap(),
        );

        let payload = OnChainConfigPayload::new(1, InMemoryOnChainConfig::new(configs));

        let result: OnChainExecutionConfig = payload.get().unwrap();
        assert!(matches!(
            result.transaction_shuffler_type(),
            TransactionShufflerType::UseCaseAware {
                sender_spread_factor: 32,
                ..
            }
        ));
        assert_eq!(result.block_gas_limit_type(), BlockGasLimitType::NoLimit);
    }
}
