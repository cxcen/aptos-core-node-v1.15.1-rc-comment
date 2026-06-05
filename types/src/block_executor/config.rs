// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Block executor 的本地配置与链上配置。
//!
//! `BlockExecutorLocalConfig` 只允许影响调度、缓存和失败处理策略；
//! `BlockExecutorConfigFromOnchain` 来自链上执行配置，必须在所有 validator 上一致，
//! 因为 block gas limit、输出大小限制和 burn price 会影响执行结果。

use crate::on_chain_config::BlockGasLimitType;
use serde::{Deserialize, Serialize};

const DEFAULT_GAS_PRICE_TO_BURN: u64 = 90;

/// 每个节点本地的 module cache 配置。
///
/// cache 可跨多个 block execution 复用，但这些参数只影响性能和内存占用，
/// 不能改变模块解析、验证或执行语义。
#[derive(Clone, Debug)]
pub struct BlockExecutorModuleCacheLocalConfig {
    /// 为 true 时，global cache 为空会预取 Aptos framework 到 module cache。
    pub prefetch_framework_code: bool,
    /// module cache 最大大小，按所有缓存模块序列化大小求和，单位字节。
    pub max_module_cache_size_in_bytes: usize,
    /// runtime environment 中 struct name re-indexing map 的最大 entry 数。
    pub max_struct_name_index_map_num_entries: usize,
    /// 可 intern 的 type 最大数量。
    pub max_interned_tys: usize,
    /// 可 intern 的 type vector 最大数量。
    pub max_interned_ty_vecs: usize,
    /// layout cache 最大 entry 数。
    pub max_layout_cache_size: usize,
    /// 可 intern 的 module ID 最大数量。
    pub max_interned_module_ids: usize,
}

impl Default for BlockExecutorModuleCacheLocalConfig {
    fn default() -> Self {
        Self {
            prefetch_framework_code: true,
            // 暂用 1GB；按 2024-11-13 的主网规模，应足够缓存全部 mainnet 模块。
            max_module_cache_size_in_bytes: 1024 * 1024 * 1024,
            max_struct_name_index_map_num_entries: 1_000_000,
            // 每个 entry 约 4 + 2 * 8 = 20 字节，可容纳约 200MB distinct types。
            max_interned_tys: 10 * 1024 * 1024,
            // type vector 使用稍小的上限。
            max_interned_ty_vecs: 4 * 1024 * 1024,
            // cached layout 最大数量。
            max_layout_cache_size: 4_000_000,
            // interned module ID 最大数量。
            max_interned_module_ids: 100_000,
        }
    }
}

/// 每个节点本地的 block executor 配置。
#[derive(Clone, Debug)]
pub struct BlockExecutorLocalConfig {
    // 启用后使用 BlockSTMv2 算法/调度器进行并行执行。
    pub blockstm_v2: bool,
    pub concurrency_level: usize,
    // 指定后并行执行出问题会回退到顺序执行；否则任一路径出错都会 panic。
    pub allow_fallback: bool,
    // 为 true 时丢弃失败 block 并继续下一个 block；要求 allow_fallback 已设置。
    pub discard_failed_blocks: bool,
    pub module_cache_config: BlockExecutorModuleCacheLocalConfig,
    pub enable_pre_write: bool,
}

impl BlockExecutorLocalConfig {
    /// 按给定并发度创建本地配置：
    /// - 允许并行执行失败时回退到顺序执行；
    /// - 不允许丢弃失败 block；
    /// - 使用默认 module cache 配置。
    pub fn default_with_concurrency_level(concurrency_level: usize) -> Self {
        Self {
            blockstm_v2: false,
            concurrency_level,
            allow_fallback: true,
            discard_failed_blocks: false,
            module_cache_config: BlockExecutorModuleCacheLocalConfig::default(),
            enable_pre_write: true,
        }
    }
}

/// 来自链上配置、要求所有节点一致的 block executor 参数。
///
/// 这些字段可改变 block gas limit、近似输出大小或 fee burn 结果，因此属于共识
/// 输入。测试 override 只能在明确的测试路径使用。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct BlockExecutorConfigFromOnchain {
    pub block_gas_limit_type: BlockGasLimitType,
    enable_per_block_gas_limit: bool,
    per_block_gas_limit: Option<u64>,
    gas_price_to_burn: Option<u64>,
}

impl BlockExecutorConfigFromOnchain {
    pub fn new(
        block_gas_limit_type: BlockGasLimitType,
        enable_per_block_gas_limit: bool,
        gas_price_to_burn: Option<u64>,
    ) -> Self {
        Self {
            block_gas_limit_type,
            enable_per_block_gas_limit,
            per_block_gas_limit: None,
            gas_price_to_burn,
        }
    }

    pub fn new_no_block_limit() -> Self {
        Self {
            block_gas_limit_type: BlockGasLimitType::NoLimit,
            enable_per_block_gas_limit: false,
            per_block_gas_limit: None,
            gas_price_to_burn: None,
        }
    }

    pub fn new_maybe_block_limit(maybe_block_gas_limit: Option<u64>) -> Self {
        Self {
            block_gas_limit_type: maybe_block_gas_limit
                .map_or(BlockGasLimitType::NoLimit, BlockGasLimitType::Limit),
            enable_per_block_gas_limit: false,
            per_block_gas_limit: None,
            gas_price_to_burn: None,
        }
    }

    pub const fn on_but_large_for_test() -> Self {
        Self {
            block_gas_limit_type:
                // 开关保持存在以覆盖代码路径，但数值足够大，不实际限制测试 block。
                BlockGasLimitType::ComplexLimitV1 {
                    effective_block_gas_limit: 1_000_000_000,
                    execution_gas_effective_multiplier: 1,
                    io_gas_effective_multiplier: 1,
                    block_output_limit: Some(1_000_000_000_000),
                    conflict_penalty_window: 8,
                    use_module_publishing_block_conflict: true,
                    include_user_txn_size_in_block_output: true,
                    add_block_limit_outcome_onchain: true,
                    use_granular_resource_group_conflicts: false,
                },
            enable_per_block_gas_limit: false,
            per_block_gas_limit: None,
            gas_price_to_burn: None,
        }
    }

    pub fn with_block_gas_limit_override(self, block_gas_limit_override: Option<u64>) -> Self {
        Self {
            block_gas_limit_type: self.block_gas_limit_type,
            enable_per_block_gas_limit: self.enable_per_block_gas_limit,
            per_block_gas_limit: block_gas_limit_override,
            gas_price_to_burn: self.gas_price_to_burn,
        }
    }

    pub fn block_gas_limit_override(&self) -> Option<u64> {
        if self.enable_per_block_gas_limit {
            self.per_block_gas_limit
        } else {
            None
        }
    }

    pub fn gas_price_to_burn(&self) -> u64 {
        self.gas_price_to_burn.unwrap_or(DEFAULT_GAS_PRICE_TO_BURN)
    }
}

/// BlockExecutor 的完整配置。
#[derive(Clone, Debug)]
pub struct BlockExecutorConfig {
    /// 每个节点本地配置。
    pub local: BlockExecutorLocalConfig,
    /// 来自链上、所有节点必须一致的配置。
    pub onchain: BlockExecutorConfigFromOnchain,
}

impl BlockExecutorConfig {
    pub fn new_no_block_limit(concurrency_level: usize) -> Self {
        Self {
            local: BlockExecutorLocalConfig::default_with_concurrency_level(concurrency_level),
            onchain: BlockExecutorConfigFromOnchain::new_no_block_limit(),
        }
    }

    pub fn new_maybe_block_limit(
        concurrency_level: usize,
        maybe_block_gas_limit: Option<u64>,
    ) -> Self {
        Self {
            local: BlockExecutorLocalConfig::default_with_concurrency_level(concurrency_level),
            onchain: BlockExecutorConfigFromOnchain::new_maybe_block_limit(maybe_block_gas_limit),
        }
    }
}
