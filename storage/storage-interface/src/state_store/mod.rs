// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod hot_state;
pub mod state;
pub mod state_delta;
pub mod state_summary;
pub mod state_update_refs;
pub mod state_view;
pub mod state_with_summary;
pub mod versioned_state_value;

use anyhow::{bail, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    state_store::{hot_state::HotStateValue, state_key::StateKey, NUM_STATE_SHARDS},
    transaction::Version,
};
use std::collections::HashMap;

// state store 的内存更新结构。
//
// 这里的类型描述 hot state 在执行批次内的插入和逐出，不直接写 DB。AptosDB writer
// 在 pre-commit/commit 阶段把这些更新与 ledger/state store 版本一起落盘；pruner
// 依赖 `superseded_version` 找到被覆盖的旧 hot DB 行，因此同一 key 在批次内多次
// insert/evict 时必须保留最早被覆盖的持久化版本。

#[derive(Clone, Debug)]
pub struct HotInsertionOp {
    pub state_key: StateKey,
    pub value: HotStateValue,
    /// occupied 条目的写入版本；vacant 条目没有值版本。
    pub value_version: Option<Version>,
    /// 被本次写入覆盖的 DB 条目的 `hot_since_version`。
    /// `None` 表示首次写入 hot DB，例如创建或第一次从 cold 晋升。
    pub superseded_version: Option<Version>,
}

#[derive(Clone, Debug)]
pub struct HotEvictionOp {
    pub eviction_version: Version,
    /// 被逐出的 DB 条目的 `hot_since_version`。如果 key 从未持久化到 hot DB，则为 `None`，
    /// 例如同一批次内刚晋升又被逐出。
    pub superseded_version: Option<Version>,
}

#[derive(Clone, Debug, Default)]
pub struct HotStateShardUpdates {
    pub insertions: HashMap<HashValue, HotInsertionOp>,
    // TODO(HotState): 如果要消除 cold write，需要按 block 记录 eviction。
    pub evictions: HashMap<HashValue, HotEvictionOp>,
}

impl HotStateShardUpdates {
    /// 在 `key_hash` 上记录插入，并跨 insert/evict/reinsert 链保留最初的
    /// `superseded_version`。
    ///
    /// 如果同一 key 已经出现过插入或逐出，本次操作继承旧的 `superseded_version`，
    /// 确保 pruner 清理的是原始 DB 行，而不是批次中间态。
    pub(crate) fn insert(&mut self, key_hash: HashValue, mut op: HotInsertionOp) {
        if let Some(evicted) = self.evictions.remove(&key_hash) {
            op.superseded_version = evicted.superseded_version;
        } else if let Some(prev) = self.insertions.get(&key_hash) {
            op.superseded_version = prev.superseded_version;
        }
        self.insertions.insert(key_hash, op);
    }

    /// 在 `key_hash` 上记录逐出。
    ///
    /// 如果同一 key 先前有插入，则删除插入并把它的 `superseded_version` 转移到逐出操作。
    /// 同一个 `HotStateShardUpdates` 内重复逐出表示调用方 LRU 边界有误，因此返回错误。
    pub(crate) fn evict(&mut self, key_hash: HashValue, mut evict: HotEvictionOp) -> Result<()> {
        if self.evictions.contains_key(&key_hash) {
            bail!("Key {key_hash} cannot be evicted twice.");
        }
        if let Some(prev) = self.insertions.remove(&key_hash) {
            evict.superseded_version = prev.superseded_version;
        }
        self.evictions.insert(key_hash, evict);
        Ok(())
    }

    /// 把逻辑上更晚的 `other` 合并进当前更新集。
    ///
    /// key 冲突时保留更早的 `superseded_version`，因为 pruner 需要根据它删除最初被
    /// 本轮内存链条覆盖的 hot DB 行。
    pub fn merge(&mut self, other: HotStateShardUpdates) {
        for (key_hash, op) in other.insertions {
            self.insert(key_hash, op);
        }
        for (key_hash, mut evict) in other.evictions {
            // 语义类似 `self.evict`，但允许已有 eviction；跨批次重复逐出是合法的，
            // 因为 key 可能在两个批次之间重新变 hot。
            if let Some(existing) = self.evictions.remove(&key_hash) {
                evict.superseded_version = existing.superseded_version;
            } else if let Some(prev) = self.insertions.remove(&key_hash) {
                evict.superseded_version = prev.superseded_version;
            }
            self.evictions.insert(key_hash, evict);
        }
    }
}

/// 创建空的 `[HotStateShardUpdates; NUM_STATE_SHARDS]`。
pub fn empty_hot_state_updates() -> [HotStateShardUpdates; NUM_STATE_SHARDS] {
    std::array::from_fn(|_| HotStateShardUpdates::default())
}

#[derive(Clone, Debug)]
pub struct HotStateUpdates {
    pub for_last_checkpoint: Option<[HotStateShardUpdates; NUM_STATE_SHARDS]>,
    pub for_latest: Option<[HotStateShardUpdates; NUM_STATE_SHARDS]>,
}

impl HotStateUpdates {
    pub fn new_empty() -> Self {
        Self {
            for_last_checkpoint: None,
            for_latest: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hash(n: u8) -> HashValue {
        HashValue::new([n; HashValue::LENGTH])
    }

    fn insertion(superseded: Option<Version>, value_version: Option<Version>) -> HotInsertionOp {
        HotInsertionOp {
            state_key: StateKey::raw(b"test"),
            value: HotStateValue::new(None, value_version.unwrap_or(0)),
            value_version,
            superseded_version: superseded,
        }
    }

    fn eviction(eviction_version: Version, superseded: Option<Version>) -> HotEvictionOp {
        HotEvictionOp {
            eviction_version,
            superseded_version: superseded,
        }
    }

    #[test]
    fn insert_into_empty() {
        let mut updates = HotStateShardUpdates::default();
        updates.insert(hash(1), insertion(Some(5), Some(10)));
        assert!(updates.evictions.is_empty());
        let op = updates.insertions.get(&hash(1)).unwrap();
        assert_eq!(op.superseded_version, Some(5));
        assert_eq!(op.value_version, Some(10));
    }

    #[test]
    fn reinsert_preserves_original_superseded() {
        let mut updates = HotStateShardUpdates::default();
        updates.insert(hash(1), insertion(Some(5), Some(10)));
        updates.insert(hash(1), insertion(Some(999), Some(20)));
        let op = updates.insertions.get(&hash(1)).unwrap();
        // `superseded_version` 沿用第一次插入的版本；值采用最后一次插入的版本。
        assert_eq!(op.superseded_version, Some(5));
        assert_eq!(op.value_version, Some(20));
    }

    #[test]
    fn insert_after_eviction_inherits_superseded() {
        let mut updates = HotStateShardUpdates::default();
        updates.evict(hash(1), eviction(100, Some(5))).unwrap();
        updates.insert(hash(1), insertion(Some(999), Some(20)));
        assert!(updates.evictions.is_empty());
        let op = updates.insertions.get(&hash(1)).unwrap();
        assert_eq!(op.superseded_version, Some(5));
        assert_eq!(op.value_version, Some(20));
    }

    #[test]
    fn evict_into_empty() {
        let mut updates = HotStateShardUpdates::default();
        updates.evict(hash(1), eviction(100, Some(5))).unwrap();
        assert!(updates.insertions.is_empty());
        let ev = updates.evictions.get(&hash(1)).unwrap();
        assert_eq!(ev.eviction_version, 100);
        assert_eq!(ev.superseded_version, Some(5));
    }

    #[test]
    fn evict_after_insertion_inherits_superseded() {
        let mut updates = HotStateShardUpdates::default();
        updates.insert(hash(1), insertion(Some(5), Some(10)));
        updates.evict(hash(1), eviction(100, Some(999))).unwrap();
        assert!(updates.insertions.is_empty());
        let ev = updates.evictions.get(&hash(1)).unwrap();
        assert_eq!(ev.eviction_version, 100);
        assert_eq!(ev.superseded_version, Some(5));
    }

    #[test]
    fn evict_twice_errors() {
        let mut updates = HotStateShardUpdates::default();
        updates.evict(hash(1), eviction(100, Some(5))).unwrap();
        assert!(updates.evict(hash(1), eviction(200, Some(6))).is_err());
    }

    #[test]
    fn merge_preserves_earliest_superseded_across_double_evict() {
        // `self` 已经逐出了 k，并记录原始 DB 条目版本 5。
        let mut pending = HotStateShardUpdates::default();
        pending.evict(hash(1), eviction(100, Some(5))).unwrap();

        // `other` 通过一次插入让 k 重新变 hot（这里的 superseded 是无效值，因为 LRU 不知道
        // 原 DB 条目），并在下一个 checkpoint 再次逐出。同一个 `HotStateShardUpdates`
        // 内 insert+evict 会折叠成一次 eviction。
        let mut chunk = HotStateShardUpdates::default();
        chunk.insert(hash(1), insertion(None, Some(150)));
        chunk.evict(hash(1), eviction(200, Some(999))).unwrap();
        assert!(chunk.insertions.is_empty());

        pending.merge(chunk);

        // 最终只保留较晚 `eviction_version` 的 eviction，但原始 DB 级
        // `superseded_version` 仍保持 Some(5)，让 pruner 能清理正确条目。
        assert!(pending.insertions.is_empty());
        let ev = pending.evictions.get(&hash(1)).unwrap();
        assert_eq!(ev.eviction_version, 200);
        assert_eq!(ev.superseded_version, Some(5));
    }

    #[test]
    fn unrelated_keys_are_independent() {
        let mut updates = HotStateShardUpdates::default();
        updates.insert(hash(1), insertion(Some(5), Some(10)));
        updates.evict(hash(2), eviction(100, Some(7))).unwrap();
        updates.insert(hash(3), insertion(Some(9), Some(30)));

        assert_eq!(
            updates.insertions.get(&hash(1)).unwrap().superseded_version,
            Some(5),
        );
        assert_eq!(
            updates.evictions.get(&hash(2)).unwrap().superseded_version,
            Some(7),
        );
        assert_eq!(
            updates.insertions.get(&hash(3)).unwrap().superseded_version,
            Some(9),
        );
    }
}
