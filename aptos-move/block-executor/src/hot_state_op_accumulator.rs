// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::new_without_default)]

use crate::counters::HOT_STATE_OP_ACCUMULATOR_COUNTER as COUNTER;
use aptos_metrics_core::IntCounterVecHelper;
use std::{collections::BTreeSet, fmt::Debug, hash::Hash};

pub struct BlockHotStateOpAccumulator<Key> {
    /// 在整个 block 中只读不写的 key 会在 block epilogue 中被提升为 hot state；如果它已经
    /// 是 hot state 但 `hot_since_version` 太旧，也会借这个副作用刷新。提升数量受每个
    /// block 的上限约束，避免 epilogue 因读集过大而拖慢提交路径。
    to_make_hot: BTreeSet<Key>,
    /// 记录整个 block 中被写过的 key。写入发生的版本会立即让这些 key 变热或刷新
    /// `hot_since_version`，因此不需要在 epilogue 里再为它们生成额外的 HotStateOp。
    writes: hashbrown::HashSet<Key>,
    /// 限制 epilogue 一次最多补发多少 hot promotion，防止读集主导提交成本。
    max_promotions_per_block: usize,
}

impl<Key> BlockHotStateOpAccumulator<Key>
where
    Key: PartialOrd + Ord + Send + Sync + Clone + Hash + Eq + Debug,
{
    /// TODO(HotState): 改为链上配置。
    const MAX_PROMOTIONS_PER_BLOCK: usize = 1024 * 10;

    pub fn new() -> Self {
        Self::new_with_config(Self::MAX_PROMOTIONS_PER_BLOCK)
    }

    pub fn new_with_config(max_promotions_per_block: usize) -> Self {
        Self {
            to_make_hot: BTreeSet::new(),
            writes: hashbrown::HashSet::new(),
            max_promotions_per_block,
        }
    }

    pub fn add_transaction<'a>(
        &mut self,
        writes: impl Iterator<Item = &'a Key>,
        reads: impl Iterator<Item = &'a Key>,
    ) where
        Key: 'a,
    {
        for key in writes {
            if self.to_make_hot.remove(key) {
                COUNTER.inc_with(&["promotion_removed_by_write"]);
            }
            self.writes.get_or_insert_owned(key);
        }

        for key in reads {
            if self.to_make_hot.len() >= self.max_promotions_per_block {
                COUNTER.inc_with(&["max_promotions_per_block_hit"]);
                continue;
            }
            if self.writes.contains(key) {
                continue;
            }
            self.to_make_hot.insert(key.clone());
        }
    }

    pub fn get_keys_to_make_hot(&self) -> BTreeSet<Key> {
        self.to_make_hot.clone()
    }
}
