// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::TIMER,
    state_store::{
        hot_state::HotStateLRU,
        state_delta::StateDelta,
        state_update_refs::{BatchedStateUpdateRefs, PerVersionStateUpdateRefs, StateUpdateRefs},
        state_view::{
            cached_state_view::{
                CachedStateView, PrimingPolicy, ShardedStateCache, StateCacheShard,
            },
            hot_state_view::HotStateView,
        },
        versioned_state_value::StateUpdateRef,
        HotEvictionOp, HotInsertionOp, HotStateShardUpdates, HotStateUpdates,
    },
    DbReader,
};
use anyhow::{bail, Result};
use aptos_config::config::HotStateConfig;
use aptos_crypto::HashValue;
use aptos_experimental_layered_map::{LayeredMap, MapLayer};
use aptos_logger::warn;
use aptos_metrics_core::TimerHelper;
use aptos_types::{
    state_store::{
        hot_state::HotStateValue, state_key::StateKey, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, StateViewId, NUM_STATE_SHARDS,
    },
    transaction::Version,
};
use arr_macro::arr;
use derive_more::Deref;
use itertools::Itertools;
use rayon::prelude::*;
use std::{collections::HashMap, num::NonZeroUsize, sync::Arc};

#[derive(Clone, Debug, Default)]
pub struct HotStateMetadata {
    latest: Option<HashValue>,
    oldest: Option<HashValue>,
    num_items: usize,
    total_value_bytes: usize,
}

impl HotStateMetadata {
    pub fn new(
        latest: Option<HashValue>,
        oldest: Option<HashValue>,
        num_items: usize,
        total_value_bytes: usize,
    ) -> Self {
        Self {
            latest,
            oldest,
            num_items,
            total_value_bytes,
        }
    }
}

/// 某个账本版本上的区块链状态。
///
/// 该状态既可能来自已持久化的 DB，也可能是执行流水线中的 speculative 状态。
/// `next_version` 表示“下一笔交易应写入的版本”，所以实际最新版本是
/// `next_version - 1`。pre-commit 阶段可以先构造 speculative state，但只有
/// commit 之后，ledger DB、state store 和 root hash 才共同成为对外可读的持久版本。
#[derive(Clone, Debug)]
pub struct State {
    /// 下一笔交易版本；为 0 时表示 genesis 前的空状态。
    next_version: Version,
    /// 当前状态相对祖先层叠加的更新。
    ///
    /// 该结构不能直接按“自某版本以来的更新”迭代；如果要列出差异或创建后继状态，
    /// 必须先用某个 `base_version` 对应的 `State` 构造 `StateDelta`。
    shards: Arc<[MapLayer<HashValue, StateSlot>; NUM_STATE_SHARDS]>,
    hot_state_metadata: [HotStateMetadata; NUM_STATE_SHARDS],
    /// 当前状态的总存储用量，必须与 `next_version` 对应的状态内容一致。
    usage: StateStorageUsage,
    hot_state_config: HotStateConfig,
}

impl State {
    pub fn new_with_updates(
        version: Option<Version>,
        shards: Arc<[MapLayer<HashValue, StateSlot>; NUM_STATE_SHARDS]>,
        hot_state_metadata: [HotStateMetadata; NUM_STATE_SHARDS],
        usage: StateStorageUsage,
        hot_state_config: HotStateConfig,
    ) -> Self {
        Self {
            next_version: version.map_or(0, |v| v + 1),
            shards,
            hot_state_metadata,
            usage,
            hot_state_config,
        }
    }

    pub fn new_at_version(
        version: Option<Version>,
        usage: StateStorageUsage,
        hot_state_config: HotStateConfig,
    ) -> Self {
        Self::new_at_version_with_hot_state_metadata(
            version,
            usage,
            hot_state_config,
            arr![HotStateMetadata::default(); 16],
        )
    }

    pub fn new_at_version_with_hot_state_metadata(
        version: Option<Version>,
        usage: StateStorageUsage,
        hot_state_config: HotStateConfig,
        hot_state_metadata: [HotStateMetadata; NUM_STATE_SHARDS],
    ) -> Self {
        Self::new_with_updates(
            version,
            Arc::new(arr![MapLayer::new_family("state"); 16]),
            hot_state_metadata,
            usage,
            hot_state_config,
        )
    }

    pub fn new_empty(hot_state_config: HotStateConfig) -> Self {
        Self::new_at_version(None, StateStorageUsage::zero(), hot_state_config)
    }

    pub fn next_version(&self) -> Version {
        self.next_version
    }

    pub fn version(&self) -> Option<Version> {
        self.next_version.checked_sub(1)
    }

    pub fn usage(&self) -> StateStorageUsage {
        self.usage
    }

    pub fn shards(&self) -> &[MapLayer<HashValue, StateSlot>; NUM_STATE_SHARDS] {
        &self.shards
    }

    pub fn make_delta(&self, base: &State) -> StateDelta {
        let _timer = TIMER.timer_with(&["state__make_delta"]);
        self.clone().into_delta(base.clone())
    }

    pub fn into_delta(self, base: State) -> StateDelta {
        StateDelta::new(base, self)
    }

    pub fn is_the_same(&self, rhs: &Self) -> bool {
        Arc::ptr_eq(&self.shards, &rhs.shards)
    }

    pub fn is_descendant_of(&self, rhs: &State) -> bool {
        self.shards[0].is_descendant_of(&rhs.shards[0])
    }

    /// 判断 `self` 是否可以作为 `StateDelta` 的旧基线，而 `current` 作为较新的状态。
    ///
    /// 这保护了内存层叠图的祖先关系；如果两者不在同一 LayeredMap 链路上，delta
    /// 就无法可靠表示版本间差异。
    pub fn can_be_delta_base_of(&self, current: &State) -> bool {
        self.shards
            .iter()
            .zip(current.shards.iter())
            .all(|(base_shard, top_shard)| top_shard.can_view_after(base_shard))
    }

    pub fn latest_hot_key(&self, shard_id: usize) -> Option<HashValue> {
        self.hot_state_metadata[shard_id].latest
    }

    pub fn oldest_hot_key(&self, shard_id: usize) -> Option<HashValue> {
        self.hot_state_metadata[shard_id].oldest
    }

    pub fn num_hot_items(&self, shard_id: usize) -> usize {
        self.hot_state_metadata[shard_id].num_items
    }

    pub fn hot_value_bytes(&self, shard_id: usize) -> usize {
        self.hot_state_metadata[shard_id].total_value_bytes
    }

    fn update(
        &self,
        persisted_hot_state: Arc<dyn HotStateView>,
        persisted: &State,
        batched_updates: &BatchedStateUpdateRefs,
        per_version_updates: &PerVersionStateUpdateRefs,
        all_checkpoint_versions: &[Version],
        state_cache: &ShardedStateCache,
    ) -> Result<(Self, [HotStateShardUpdates; NUM_STATE_SHARDS])> {
        let _timer = TIMER.timer_with(&["state__update"]);

        // 1. 更新批次必须从 `self.next_version()` 开始，保证版本连续。
        assert_eq!(self.next_version(), batched_updates.first_version);
        assert_eq!(self.next_version(), per_version_updates.first_version);
        // 2. 读缓存版本必须不早于 `persisted`。否则计算 usage 时可能漏掉
        //    cache 版本到 persisted 版本之间已经存在的旧值。
        if persisted.next_version() > state_cache.next_version() {
            let msg = format!(
                "Persisted version ({}) is ahead of cache version ({}), possibly due to a fork.",
                persisted.next_version(),
                state_cache.next_version(),
            );
            warn!("{}", msg);
            bail!("{}", msg);
        }
        // 3. `self` 必须不早于 cache；后续逻辑默认 `self` 是叠加在 cache 之上的状态。
        assert!(self.next_version() >= state_cache.next_version());

        let overlay = self.make_delta(persisted);
        let (((shards, new_metadata), usage_delta_per_shard), hot_state_updates): (
            ((Vec<_>, Vec<_>), Vec<_>),
            Vec<_>,
        ) = (
            state_cache.shards.as_slice(),
            overlay.shards.as_slice(),
            self.hot_state_metadata.as_slice(),
            batched_updates.shards.as_slice(),
            per_version_updates.shards.as_slice(),
        )
            .into_par_iter()
            .map(
                |(cache, overlay, hot_metadata, batched_updates, per_version)| {
                    let mut lru = HotStateLRU::new(
                        NonZeroUsize::new(self.hot_state_config.max_items_per_shard).unwrap(),
                        Arc::clone(&persisted_hot_state),
                        overlay,
                        hot_metadata.latest,
                        hot_metadata.oldest,
                        hot_metadata.num_items,
                        hot_metadata.total_value_bytes,
                    );
                    let mut all_updates = per_version.iter();
                    let mut shard_updates = HotStateShardUpdates::default();
                    for ckpt_version in all_checkpoint_versions {
                        for (key, update) in
                            all_updates.take_while_ref(|(_k, u)| u.version <= *ckpt_version)
                        {
                            let key_hash = *key.crypto_hash_ref();
                            if let Some(op) = Self::apply_one_update(
                                &mut lru,
                                overlay,
                                cache,
                                key,
                                update,
                                self.hot_state_config.refresh_interval_versions,
                            ) {
                                shard_updates.insert(key_hash, op);
                            }
                        }
                        // 只在 checkpoint 处逐出。这样 hot state DB 的历史边界与可证明的
                        // checkpoint 版本对齐，避免块中间版本被 pruner 提前破坏。
                        for (key_hash, slot) in lru.maybe_evict() {
                            assert!(slot.is_hot());
                            shard_updates
                                .evict(key_hash, HotEvictionOp {
                                    eviction_version: *ckpt_version,
                                    superseded_version: Some(slot.expect_hot_since_version()),
                                })
                                .expect("LRU eviction must succeed.");
                        }
                    }
                    for (key, update) in all_updates {
                        let key_hash = *key.crypto_hash_ref();
                        if let Some(op) = Self::apply_one_update(
                            &mut lru,
                            overlay,
                            cache,
                            key,
                            update,
                            self.hot_state_config.refresh_interval_versions,
                        ) {
                            shard_updates.insert(key_hash, op);
                        }
                    }

                    let (new_items, new_head, new_tail, new_num_items, new_total_value_bytes) =
                        lru.into_updates();
                    let new_items = new_items.into_iter().collect_vec();

                    // TODO(aldenhu): 改接口，直接接收 ref 迭代器，避免收集中间 Vec。
                    let new_layer = overlay.new_layer(&new_items);
                    let new_metadata = HotStateMetadata {
                        latest: new_head,
                        oldest: new_tail,
                        num_items: new_num_items,
                        total_value_bytes: new_total_value_bytes,
                    };
                    let new_usage = Self::usage_delta_for_shard(cache, overlay, batched_updates);
                    (((new_layer, new_metadata), new_usage), shard_updates)
                },
            )
            .unzip();
        let shards = Arc::new(shards.try_into().expect("Known to be 16 shards."));
        let new_metadata = new_metadata.try_into().expect("Known to be 16 shards.");
        let usage = self.update_usage(usage_delta_per_shard);
        let hot_state_updates = hot_state_updates
            .try_into()
            .expect("Known to be 16 shards.");

        // TODO(HotState): 如有需要，从链上配置提取并传入新的 hot state config。
        Ok((
            State::new_with_updates(
                batched_updates.last_version(),
                shards,
                new_metadata,
                usage,
                self.hot_state_config,
            ),
            hot_state_updates,
        ))
    }

    /// 把单个状态更新应用到 hot LRU。
    ///
    /// 如果操作是 `MakeHot` 且现有 hot 条目还没到刷新间隔，返回 `None`，表示不需要产生
    /// hot DB 写入；值写入、删除或首次晋升都会返回 `HotInsertionOp`。
    fn apply_one_update(
        lru: &mut HotStateLRU,
        overlay: &LayeredMap<HashValue, StateSlot>,
        read_cache: &StateCacheShard,
        key: &StateKey,
        update: &StateUpdateRef,
        refresh_interval: Version,
    ) -> Option<HotInsertionOp> {
        let key_hash = *key.crypto_hash_ref();
        if let Some(state_value_opt) = update.state_op.as_state_value_opt() {
            let superseded_version =
                lru.insert(key, update.to_result_slot((*key).clone()).unwrap());
            return Some(HotInsertionOp {
                state_key: (*key).clone(),
                value: HotStateValue::new(state_value_opt.cloned(), update.version),
                value_version: state_value_opt.map(|_| update.version),
                superseded_version,
            });
        }

        if let Some(mut slot) = lru.get_slot(&key_hash) {
            let mut refreshed = true;
            let slot_to_insert = if slot.is_hot() {
                if slot.expect_hot_since_version() + refresh_interval <= update.version {
                    slot.refresh(update.version);
                } else {
                    refreshed = false;
                }
                slot
            } else {
                slot.to_hot(update.version)
            };
            if refreshed {
                let value_version = slot_to_insert.value_version_opt();
                let value = HotStateValue::clone_from_slot(&slot_to_insert);
                let superseded_version = lru.insert(key, slot_to_insert);
                Some(HotInsertionOp {
                    state_key: (*key).clone(),
                    value,
                    value_version,
                    superseded_version,
                })
            } else {
                None
            }
        } else {
            let slot = Self::expect_old_slot(overlay, read_cache, key);
            assert!(slot.is_cold());
            let value_version = slot.value_version_opt();
            let slot = slot.to_hot(update.version);
            let value = HotStateValue::clone_from_slot(&slot);
            let superseded_version = lru.insert(key, slot);
            Some(HotInsertionOp {
                state_key: (*key).clone(),
                value,
                value_version,
                superseded_version,
            })
        }
    }

    fn update_usage(&self, usage_delta_per_shard: Vec<(i64, i64)>) -> StateStorageUsage {
        assert_eq!(usage_delta_per_shard.len(), NUM_STATE_SHARDS);

        let (items_delta, bytes_delta) = usage_delta_per_shard
            .into_iter()
            .fold((0, 0), |(i1, b1), (i2, b2)| (i1 + i2, b1 + b2));
        StateStorageUsage::new(
            (self.usage().items() as i64 + items_delta) as usize,
            (self.usage().bytes() as i64 + bytes_delta) as usize,
        )
    }

    fn usage_delta_for_shard<'kv>(
        cache: &StateCacheShard,
        overlay: &LayeredMap<HashValue, StateSlot>,
        updates: &HashMap<&'kv StateKey, StateUpdateRef<'kv>>,
    ) -> (i64, i64) {
        let mut items_delta: i64 = 0;
        let mut bytes_delta: i64 = 0;
        for (k, v) in updates {
            let state_value_opt = match v.state_op.as_state_value_opt() {
                Some(value_opt) => value_opt,
                None => continue,
            };

            let key_size = k.size();
            if let Some(value) = state_value_opt {
                items_delta += 1;
                bytes_delta += (key_size + value.size()) as i64;
            }

            // 所有被更新的 state item 都必须已经被读入并记录到 state cache；否则无法知道
            // 旧值大小，usage delta 会算错，进而破坏 state summary 与 ledger 版本一致性。
            let old_slot = Self::expect_old_slot(overlay, cache, k);
            if old_slot.is_occupied() {
                items_delta -= 1;
                bytes_delta -= (key_size + old_slot.size()) as i64;
            }
        }
        (items_delta, bytes_delta)
    }

    fn expect_old_slot(
        overlay: &LayeredMap<HashValue, StateSlot>,
        cache: &StateCacheShard,
        key: &StateKey,
    ) -> StateSlot {
        if let Some(slot) = overlay.get(key.crypto_hash_ref()) {
            return slot;
        }

        // TODO(aldenhu): 避免因 DashMap API 克隆 state value。
        cache
            .get(key)
            .unwrap_or_else(|| panic!("Key {:?} must exist in the cache.", key))
            .value()
            .clone()
    }
}

/// 某个账本版本上的 latest state，以及该版本之前或正好在该版本的最近 checkpoint state。
///
/// latest 可用于块中间版本继续执行；last_checkpoint 对应可证明的 state root。二者必须在
/// 同一状态链上，否则 commit 后 ledger version 与 state root 无法建立一致关系。
#[derive(Clone, Debug, Deref)]
pub struct LedgerState {
    last_checkpoint: State,
    #[deref]
    latest: State,
}

impl LedgerState {
    pub fn new(latest: State, last_checkpoint: State) -> Self {
        assert!(latest.is_descendant_of(&last_checkpoint));

        Self {
            latest,
            last_checkpoint,
        }
    }

    pub fn new_empty(hot_state_config: HotStateConfig) -> Self {
        let state = State::new_empty(hot_state_config);
        Self::new(state.clone(), state)
    }

    pub fn latest(&self) -> &State {
        &self.latest
    }

    pub fn last_checkpoint(&self) -> &State {
        &self.last_checkpoint
    }

    pub fn is_checkpoint(&self) -> bool {
        self.latest.is_the_same(&self.last_checkpoint)
    }

    /// 使用执行阶段已经记录的读集合来更新 ledger state。
    ///
    /// 执行流水线到这里时，读集合已经覆盖所有会影响 usage 和 hot/cold 转换的 key；
    /// 因此无需再次访问 DB。该路径用于 pre-commit 后的内存状态推进，真正对外可见仍取决于
    /// 后续 commit 是否把 ledger DB、state store 和 root hash 一起落盘。
    pub fn update_with_memorized_reads(
        &self,
        persisted_hot_view: Arc<dyn HotStateView>,
        persisted_snapshot: &State,
        updates: &StateUpdateRefs,
        reads: &ShardedStateCache,
    ) -> Result<(LedgerState, HotStateUpdates)> {
        let _timer = TIMER.timer_with(&["ledger_state__update"]);

        let mut all_hot_state_updates = HotStateUpdates::new_empty();
        let last_checkpoint = if let Some(batched) = updates.for_last_checkpoint_batched() {
            let per_version = updates
                .for_last_checkpoint_per_version()
                .expect("Both per-version and batched updates should exist.");
            let (new_ckpt, hot_state_updates) = self.latest().update(
                Arc::clone(&persisted_hot_view),
                persisted_snapshot,
                batched,
                per_version,
                updates.all_checkpoint_versions(),
                reads,
            )?;
            all_hot_state_updates.for_last_checkpoint = Some(hot_state_updates);
            new_ckpt
        } else {
            self.last_checkpoint.clone()
        };

        let base_of_latest = if updates.for_last_checkpoint_batched().is_none() {
            self.latest()
        } else {
            &last_checkpoint
        };
        let latest = if let Some(batched) = updates.for_latest_batched() {
            let per_version = updates
                .for_latest_per_version()
                .expect("Both per-version and batched updates should exist.");
            let (new_latest, hot_state_updates) = base_of_latest.update(
                persisted_hot_view,
                persisted_snapshot,
                batched,
                per_version,
                &[],
                reads,
            )?;
            all_hot_state_updates.for_latest = Some(hot_state_updates);
            new_latest
        } else {
            base_of_latest.clone()
        };

        Ok((
            LedgerState::new(latest, last_checkpoint),
            all_hot_state_updates,
        ))
    }

    /// 从 `DbReader` 在 `persisted_snapshot` 的版本读取被更新 key 的旧值。
    ///
    /// 该路径用于调用方没有现成读集合时补齐 cache。读取版本必须与 persisted snapshot
    /// 对齐；如果请求的历史版本已经被 pruner 清理，reader 会把错误传回，调用方不能用
    /// 较新版本的值替代旧值。
    pub fn update_with_db_reader(
        &self,
        persisted_snapshot: &State,
        hot_state: Arc<dyn HotStateView>,
        updates: &StateUpdateRefs,
        reader: Arc<dyn DbReader>,
    ) -> Result<(LedgerState, ShardedStateCache, HotStateUpdates)> {
        let state_view = CachedStateView::new_impl(
            StateViewId::Miscellaneous,
            reader,
            Arc::clone(&hot_state),
            persisted_snapshot.clone(),
            self.latest().clone(),
        );
        state_view.prime_cache(updates, PrimingPolicy::All)?;

        let (updated, hot_state_updates) = self.update_with_memorized_reads(
            hot_state,
            persisted_snapshot,
            updates,
            state_view.memorized_reads(),
        )?;
        let state_reads = state_view.into_memorized_reads();
        Ok((updated, state_reads, hot_state_updates))
    }

    pub fn is_the_same(&self, other: &Self) -> bool {
        self.latest.is_the_same(&other.latest)
            && self.last_checkpoint.is_the_same(&other.last_checkpoint)
    }
}
