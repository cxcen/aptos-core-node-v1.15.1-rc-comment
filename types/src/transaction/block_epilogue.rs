// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state_key::StateKey;
use aptos_crypto::HashValue;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Debug,
};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 区块收尾交易载荷。
///
/// V0 只携带持久化的区块结束信息；V1 额外携带热状态预热候选和费用分配信息。
pub enum BlockEpiloguePayload {
    V0 {
        block_id: HashValue,
        block_end_info: BlockEndInfo,
    },
    V1 {
        block_id: HashValue,
        block_end_info: BlockEndInfoExt,
        fee_distribution: FeeDistribution,
    },
}

impl BlockEpiloguePayload {
    pub fn try_as_block_end_info(&self) -> Option<&BlockEndInfo> {
        match self {
            BlockEpiloguePayload::V0 { block_end_info, .. } => Some(block_end_info),
            BlockEpiloguePayload::V1 { block_end_info, .. } => Some(&block_end_info.inner),
        }
    }

    pub fn try_get_keys_to_make_hot(&self) -> Option<&BTreeSet<StateKey>> {
        match self {
            Self::V0 { .. } => None,
            Self::V1 { block_end_info, .. } => Some(&block_end_info.to_make_hot),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 区块费用分配信息。
pub enum FeeDistribution {
    V0 {
        // 验证者索引 -> Octa 金额。
        amount: BTreeMap<u64, u64>,
    },
}

impl FeeDistribution {
    pub fn new(amount: BTreeMap<u64, u64>) -> Self {
        Self::V0 { amount }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 区块结束时的资源消耗摘要。
pub enum BlockEndInfo {
    V0 {
        /// 区块是否触达 gas 上限。
        block_gas_limit_reached: bool,
        /// 区块是否触达输出大小上限。
        block_output_limit_reached: bool,
        /// 区块消耗的总 gas units。
        block_effective_block_gas_units: u64,
        /// 区块产生的近似总输出大小。
        block_approx_output_size: u64,
    },
}

impl BlockEndInfo {
    pub fn new_empty() -> Self {
        Self::V0 {
            block_gas_limit_reached: false,
            block_output_limit_reached: false,
            block_effective_block_gas_units: 0,
            block_approx_output_size: 0,
        }
    }

    pub fn limit_reached(&self) -> bool {
        match self {
            BlockEndInfo::V0 {
                block_gas_limit_reached,
                block_output_limit_reached,
                ..
            } => *block_gas_limit_reached || *block_output_limit_reached,
        }
    }

    pub fn block_effective_gas_units(&self) -> u64 {
        match self {
            BlockEndInfo::V0 {
                block_effective_block_gas_units,
                ..
            } => *block_effective_block_gas_units,
        }
    }
}

/// 临时承载 hot_state_ops 的包装类型。
///
/// 在热状态完全确定化之前，热状态操作不会被序列化；持久化边界仍然只包含内部的
/// `BlockEndInfo`，避免把非确定性的热状态淘汰/预热信息写入共识可见输出。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TBlockEndInfoExt<Key: Debug + Ord> {
    inner: BlockEndInfo,
    to_make_hot: BTreeSet<Key>,
}

/// 使用标准 `StateKey` 的区块结束扩展信息。
pub type BlockEndInfoExt = TBlockEndInfoExt<StateKey>;

impl<Key: Debug + Ord> TBlockEndInfoExt<Key> {
    pub fn new_empty() -> Self {
        Self {
            inner: BlockEndInfo::new_empty(),
            to_make_hot: BTreeSet::new(),
        }
    }

    pub fn new(inner: BlockEndInfo, to_make_hot: BTreeSet<Key>) -> Self {
        Self { inner, to_make_hot }
    }

    pub fn to_persistent(&self) -> BlockEndInfo {
        self.inner.clone()
    }
}

impl<Key> Serialize for TBlockEndInfoExt<Key>
where
    Key: Debug + Ord,
{
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.inner.serialize(serializer)
    }
}

impl<'de, Key> Deserialize<'de> for TBlockEndInfoExt<Key>
where
    Key: Debug + Ord,
{
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let inner = BlockEndInfo::deserialize(deserializer)?;
        Ok(Self::new(inner, BTreeSet::new()))
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl<Key: Debug + Ord> Arbitrary for TBlockEndInfoExt<Key> {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        // TODO(HotState): 该类型用于数据库编解码测试，因此需要确保序列化再反序列化后
        // 可以复原原始值。
        any::<BlockEndInfo>()
            .prop_map(|inner| Self::new(inner, BTreeSet::new()))
            .boxed()
    }
}
