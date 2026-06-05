// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state::State;
use aptos_crypto::HashValue;
use aptos_experimental_layered_map::LayeredMap;
use aptos_types::{
    state_store::{state_key::StateKey, state_slot::StateSlot, NUM_STATE_SHARDS},
    transaction::Version,
};
use std::sync::Arc;

/// 表示内存中两个版本的状态，以及 `current` 相对 `base` 的差异。
///
/// `base` 是 `current` 的祖先状态；`current` 是在 `base` 上叠加更新后的状态。
/// `shards` 只记录自 `base` 以来变化过的 key/value，用于后续 checkpoint root
/// 计算和 state view 的 speculative 读取。它本身不是持久化边界，也不代表 commit 已完成。
#[derive(Clone, Debug)]
pub struct StateDelta {
    pub base: State,
    pub current: State,
    pub shards: Arc<[LayeredMap<HashValue, StateSlot>; NUM_STATE_SHARDS]>,
}

impl StateDelta {
    pub fn new(base: State, current: State) -> Self {
        assert!(current.is_descendant_of(&base));

        let shards = Arc::new(std::array::from_fn(|shard_id| {
            current.shards()[shard_id].view_layers_after(&base.shards()[shard_id])
        }));

        Self {
            base,
            current,
            shards,
        }
    }

    pub fn next_version(&self) -> Version {
        self.current.next_version()
    }

    pub fn base_version(&self) -> Option<Version> {
        self.base.version()
    }

    /// 读取某个 key 在 delta 中的更新。
    ///
    /// 返回 `None` 表示该 key 自 `base` 以来未被更新，调用方应继续到 hot state 或
    /// cold DB 按 `base_version` 读取。
    pub fn get_state_slot(&self, state_key: &StateKey) -> Option<StateSlot> {
        self.shards[state_key.get_shard_id()].get(state_key.crypto_hash_ref())
    }

    pub fn latest_hot_key(&self, shard_id: usize) -> Option<HashValue> {
        self.current.latest_hot_key(shard_id)
    }

    pub fn oldest_hot_key(&self, shard_id: usize) -> Option<HashValue> {
        self.current.oldest_hot_key(shard_id)
    }
}
