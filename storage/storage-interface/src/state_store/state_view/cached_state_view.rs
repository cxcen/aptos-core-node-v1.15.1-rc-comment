// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::{COUNTER, TIMER},
    state_store::{
        state::State,
        state_delta::StateDelta,
        state_update_refs::{BatchedStateUpdateRefs, StateUpdateRefs},
        state_view::{
            db_state_view::DbStateView,
            hot_state_view::{EmptyHotState, HotStateView},
        },
    },
    DbReader,
};
use anyhow::Result;
use aptos_metrics_core::{IntCounterVecHelper, TimerHelper};
use aptos_types::{
    state_store::{
        state_key::StateKey,
        state_slot::{StateSlot, StateSlotKind},
        state_storage_usage::StateStorageUsage,
        StateViewId, StateViewResult, TStateView, NUM_STATE_SHARDS,
    },
    transaction::Version,
};
use core::fmt;
use dashmap::{mapref::entry::Entry, DashMap};
use once_cell::sync::Lazy;
use parking_lot::RwLock;
use rayon::prelude::*;
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
    sync::Arc,
};

pub type StateCacheShard = DashMap<StateKey, StateSlot>;

static IO_POOL: Lazy<rayon::ThreadPool> = Lazy::new(|| {
    rayon::ThreadPoolBuilder::new()
        .num_threads(32)
        .thread_name(|index| format!("kv_reader_{}", index))
        .build()
        .unwrap()
});

#[derive(Debug)]
pub struct ShardedStateCache {
    next_version: Version,
    pub shards: [StateCacheShard; NUM_STATE_SHARDS],
}

impl ShardedStateCache {
    pub fn new_empty(version: Option<Version>) -> Self {
        Self {
            next_version: version.map_or(0, |v| v + 1),
            shards: Default::default(),
        }
    }

    fn shard(&self, shard_id: usize) -> &StateCacheShard {
        &self.shards[shard_id]
    }

    pub fn get_cloned(&self, state_key: &StateKey) -> Option<StateSlot> {
        self.shard(state_key.get_shard_id())
            .get(state_key)
            .map(|r| r.clone())
    }

    pub fn next_version(&self) -> Version {
        self.next_version
    }

    pub fn try_insert(&self, state_key: &StateKey, slot: &StateSlot) {
        let shard_id = state_key.get_shard_id();

        match self.shard(shard_id).entry(state_key.clone()) {
            Entry::Occupied(_) => {},
            Entry::Vacant(entry) => {
                entry.insert(slot.clone());
            },
        };
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrimingPolicy {
    /// 为 write set 中的所有 key 预热缓存。
    All,
    /// 只为准备做 hot state promotion 的 key 预热缓存。
    MakeHotOnly,
}

/// 带读缓存的状态视图，由持久化状态和内存 speculative delta 共同组成。
///
/// 读取顺序是 speculative delta、hot state、cold DB。cold DB 读取固定在
/// `self.speculative.base_version()`，因此不会被后续 commit 或 pruner 进度推进悄悄改写。
/// 读取到的 slot 会记入 `memorized`，用于后续 usage 计算和 `LedgerState::update`。
/// TODO(aldenhu): 这个类型更接近 MemorizingStateUpdateView。
pub struct CachedStateView {
    /// 用于日志和调试，标识该 view 服务的调用场景。
    id: StateViewId,

    /// 叠加在已知持久化状态之上的内存状态差异。
    speculative: StateDelta,

    /// 已持久化 hot state；当 key 不在 speculative delta 中时尝试读取。
    hot: Arc<dyn HotStateView>,

    /// 已持久化 cold state；当 key 既不在 speculative delta 也不在 hot state 中时读取。
    /// DB 读取固定使用 `self.speculative.base_version()`。
    cold: Arc<dyn DbReader>,

    /// 该 state view 生命周期内读过的状态值及其更新版本。
    memorized: ShardedStateCache,
}

impl Debug for CachedStateView {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        write!(f, "{:?}", self.id)
    }
}

impl CachedStateView {
    /// 构造带持久化 DB 视图和内存 speculative state 的 [`CachedStateView`]。
    ///
    /// 持久化视图是 `state` 前面的最新持久化状态；内存 delta 则覆盖该持久化基线之后
    /// 尚未 commit 的更新。
    pub fn new(id: StateViewId, reader: Arc<dyn DbReader>, state: State) -> StateViewResult<Self> {
        let (hot_state, persisted_state) = reader.get_persisted_state()?;
        Ok(Self::new_impl(
            id,
            reader,
            hot_state,
            persisted_state,
            state,
        ))
    }

    pub fn new_impl(
        id: StateViewId,
        reader: Arc<dyn DbReader>,
        hot_state: Arc<dyn HotStateView>,
        persisted_state: State,
        state: State,
    ) -> Self {
        Self::new_with_config(id, reader, hot_state, persisted_state, state)
    }

    pub fn new_with_config(
        id: StateViewId,
        reader: Arc<dyn DbReader>,
        hot_state: Arc<dyn HotStateView>,
        persisted_state: State,
        state: State,
    ) -> Self {
        let version = state.version();

        Self {
            id,
            speculative: state.into_delta(persisted_state),
            hot: hot_state,
            cold: reader,
            memorized: ShardedStateCache::new_empty(version),
        }
    }

    pub fn new_dummy(state: &State) -> Self {
        struct DummyDbReader;
        impl DbReader for DummyDbReader {}

        Self::new_impl(
            StateViewId::Miscellaneous,
            Arc::new(DummyDbReader),
            Arc::new(EmptyHotState),
            state.clone(),
            state.clone(),
        )
    }

    pub fn prime_cache(&self, updates: &StateUpdateRefs, policy: PrimingPolicy) -> Result<()> {
        let _timer = TIMER.timer_with(&["prime_state_cache"]);

        IO_POOL.install(|| {
            if let Some(updates) = updates.for_last_checkpoint_batched() {
                self.prime_cache_for_batched_updates(updates, policy)?;
            }
            if let Some(updates) = updates.for_latest_batched() {
                self.prime_cache_for_batched_updates(updates, policy)?;
            }
            Ok(())
        })
    }

    fn prime_cache_for_batched_updates(
        &self,
        updates: &BatchedStateUpdateRefs,
        policy: PrimingPolicy,
    ) -> Result<()> {
        updates.shards.par_iter().try_for_each(|shard| {
            self.prime_cache_for_keys(
                shard
                    .iter()
                    .filter_map(|(k, u)| match policy {
                        PrimingPolicy::MakeHotOnly if u.state_op.is_value_write_op() => None,
                        _ => Some(k),
                    })
                    .cloned(),
            )
        })
    }

    fn prime_cache_for_keys<'a, T: IntoIterator<Item = &'a StateKey> + Send>(
        &self,
        keys: T,
    ) -> Result<()> {
        rayon::scope(|s| {
            keys.into_iter().for_each(|key| {
                s.spawn(move |_| {
                    self.get_state_value(key).expect("Must succeed.");
                })
            });
        });
        Ok(())
    }

    /// 消费 `Self` 并返回所有记忆化读集合。
    ///
    /// 调用方通常在完成执行或 state update 后取出该缓存，确保后续 usage/root hash
    /// 计算基于同一批读取，而不是再次访问可能已被 pruner 推进的历史 DB 版本。
    pub fn into_memorized_reads(self) -> ShardedStateCache {
        self.memorized
    }

    fn base_version(&self) -> Option<Version> {
        self.speculative.base_version()
    }

    fn get_unmemorized(&self, state_key: &StateKey) -> Result<StateSlot> {
        COUNTER.inc_with(&["sv_unmemorized"]);

        let ret = if let Some(slot) = self.speculative.get_state_slot(state_key) {
            COUNTER.inc_with(&["sv_hit_speculative"]);
            slot
        } else if let Some(slot) = self.hot.get_state_slot(state_key.crypto_hash_ref()) {
            COUNTER.inc_with(&["sv_hit_hot"]);
            slot
        } else if let Some(base_version) = self.base_version() {
            COUNTER.inc_with(&["sv_cold"]);
            StateSlot::from_db_get(
                state_key.clone(),
                self.cold
                    .get_state_value_with_version_by_version(state_key, base_version)?,
            )
        } else {
            StateSlot::new(state_key.clone(), StateSlotKind::ColdVacant)
        };

        Ok(ret)
    }

    pub fn next_version(&self) -> Version {
        self.speculative.next_version()
    }

    pub fn current_state(&self) -> &State {
        &self.speculative.current
    }

    pub fn persisted_state(&self) -> &State {
        &self.speculative.base
    }

    pub fn persisted_hot_state(&self) -> Arc<dyn HotStateView> {
        Arc::clone(&self.hot)
    }

    pub fn memorized_reads(&self) -> &ShardedStateCache {
        &self.memorized
    }
}

impl TStateView for CachedStateView {
    type Key = StateKey;

    fn id(&self) -> StateViewId {
        self.id
    }

    fn get_state_slot(&self, state_key: &StateKey) -> StateViewResult<StateSlot> {
        let _timer = TIMER.timer_with(&["get_state_value"]);
        COUNTER.inc_with(&["sv_total_get"]);

        // 先检查请求 key 是否已经被本 view 记忆化，保证同一 view 生命周期内读一致。
        if let Some(slot) = self.memorized.get_cloned(state_key) {
            COUNTER.inc_with(&["sv_memorized"]);
            return Ok(slot);
        }

        // TODO(aldenhu): 减少并发 miss 时的重复读取。
        let slot = self.get_unmemorized(state_key)?;
        self.memorized.try_insert(state_key, &slot);
        Ok(slot)
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(self.speculative.current.usage())
    }

    fn next_version(&self) -> Version {
        self.speculative.next_version()
    }
}

pub struct CachedDbStateView {
    db_state_view: DbStateView,
    state_cache: RwLock<HashMap<StateKey, StateSlot>>,
}

impl From<DbStateView> for CachedDbStateView {
    fn from(db_state_view: DbStateView) -> Self {
        Self {
            db_state_view,
            state_cache: RwLock::new(HashMap::new()),
        }
    }
}

impl TStateView for CachedDbStateView {
    type Key = StateKey;

    fn id(&self) -> StateViewId {
        self.db_state_view.id()
    }

    fn get_state_slot(&self, state_key: &Self::Key) -> StateViewResult<StateSlot> {
        // 先查本地 cache，避免同一个 `DbStateView` 重复访问 DB。
        if let Some(val_opt) = self.state_cache.read().get(state_key) {
            // slot 可能表示 vacant，说明该值在指定版本已经从 DB 视角被删除。
            return Ok(val_opt.clone());
        }
        let state_slot = self.db_state_view.get_state_slot(state_key)?;
        // cache 仍为空时写入；若其他线程抢先写入，则复用已有值。
        let mut cache = self.state_cache.write();
        let new_value = cache.entry(state_key.clone()).or_insert_with(|| state_slot);
        Ok(new_value.clone())
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.db_state_view.get_usage()
    }

    fn next_version(&self) -> Version {
        self.db_state_view.next_version()
    }
}
