// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state_view::hot_state_view::HotStateView;
use aptos_crypto::HashValue;
use aptos_experimental_layered_map::LayeredMap;
use aptos_types::{
    state_store::{hot_state::THotStateSlot, state_key::StateKey, state_slot::StateSlot},
    transaction::Version,
};
use std::{collections::HashMap, num::NonZeroUsize, sync::Arc};

pub(crate) struct HotStateLRU<'a> {
    /// 该分片 hot cache 允许保留的最大条目数。
    capacity: NonZeroUsize,
    /// 已持久化的完整 hot state 视图；虽然底层能覆盖所有分片，本结构一次只处理一个分片。
    committed: Arc<dyn HotStateView>,
    /// 之前 speculative execution 叠加出来、尚未成为本轮 pending 的条目。
    overlay: &'a LayeredMap<HashValue, StateSlot>,
    /// 当前执行批次新增或改写的条目，最终会写入新的 `MapLayer`。
    pending: HashMap<HashValue, StateSlot>,
    /// 指向最新使用的条目；为空时 hot LRU 没有条目。
    head: Option<HashValue>,
    /// 指向最久未使用的条目；evict 从这里开始。
    tail: Option<HashValue>,
    /// 当前分片 hot 条目总数。
    num_items: usize,
    /// 当前分片所有 hot 条目的 `StateSlot::size()` 总和。
    total_value_bytes: usize,
}

impl<'a> HotStateLRU<'a> {
    pub fn new(
        capacity: NonZeroUsize,
        committed: Arc<dyn HotStateView>,
        overlay: &'a LayeredMap<HashValue, StateSlot>,
        head: Option<HashValue>,
        tail: Option<HashValue>,
        num_items: usize,
        total_value_bytes: usize,
    ) -> Self {
        Self {
            capacity,
            committed,
            overlay,
            pending: HashMap::new(),
            head,
            tail,
            num_items,
            total_value_bytes,
        }
    }

    /// 把 hot slot 插入为最新条目。
    ///
    /// 如果替换了已有 hot 条目，返回旧条目的 `hot_since_version`，供 hot state pruner
    /// 识别被覆盖的持久化版本；如果是新晋升或新创建条目则返回 `None`。
    pub fn insert(&mut self, key: &StateKey, mut slot: StateSlot) -> Option<Version> {
        assert!(
            slot.is_hot(),
            "Should not insert cold slots into hot state."
        );
        assert!(
            slot.state_key().is_none_or(|sk| key == sk),
            "Map key and embedded state_key must match."
        );
        // 确保 `state_key` 已填充。从 hot state DB 载入的 slot 只带 key hash，不带完整 key；
        // 此处仍拿得到调用方传入的 key，因此在进入 LRU 链前补齐。
        if slot.state_key().is_none() {
            slot.set_state_key(key.clone());
        }
        let key_hash = *key.crypto_hash_ref();
        let old_slot = self.delete(&key_hash);
        match &old_slot {
            Some(old) => self.total_value_bytes -= old.size(),
            None => self.num_items += 1,
        }
        self.total_value_bytes += slot.size();
        self.insert_as_head(key_hash, slot);
        old_slot.map(|s| s.expect_hot_since_version())
    }

    fn insert_as_head(&mut self, key_hash: HashValue, mut slot: StateSlot) {
        match self.head.take() {
            Some(head) => {
                let mut old_head_slot = self.expect_hot_slot(&head);
                old_head_slot.set_prev(Some(key_hash));
                slot.set_prev(None);
                slot.set_next(Some(head));
                self.pending.insert(head, old_head_slot);
                self.pending.insert(key_hash, slot);
                self.head = Some(key_hash);
            },
            None => {
                slot.set_prev(None);
                slot.set_next(None);
                self.pending.insert(key_hash, slot);
                self.head = Some(key_hash);
                self.tail = Some(key_hash);
            },
        }
    }

    /// 按 LRU 到更新的顺序返回被逐出的条目。
    ///
    /// 逐出的 slot 会在 `pending` 中转成 cold，以便本轮 state update 和后续 commit 能
    /// 同时看到“链上仍有值”和“hot DB 中该条目应被删除”的状态。
    pub fn maybe_evict(&mut self) -> Vec<(HashValue, StateSlot)> {
        let mut current = match self.tail {
            Some(tail) => tail,
            None => {
                assert_eq!(self.num_items, 0);
                return Vec::new();
            },
        };

        let mut evicted = Vec::new();
        while self.num_items > self.capacity.get() {
            let slot = self
                .delete(&current)
                .expect("There must be entries to evict when current size is above capacity.");
            let prev_key_hash = *slot
                .prev()
                .expect("There must be at least one newer entry (num_items > capacity >= 1).");
            self.total_value_bytes -= slot.size();
            evicted.push((current, slot.clone()));
            self.pending.insert(current, slot.to_cold());
            current = prev_key_hash;
            self.num_items -= 1;
        }
        evicted
    }

    /// 从 LRU 链中删除一个 hot 条目。
    ///
    /// 如果 key 不存在，或存在但已经是 cold slot，则返回 `None`。这样可以忽略同一批次中
    /// 已经被逐出后留在 `pending`/`overlay` 的冷条目。
    fn delete(&mut self, key_hash: &HashValue) -> Option<StateSlot> {
        // 读取目标 slot。`self.pending` 和 `self.overlay` 可能包含冷 slot，例如刚被逐出的
        // 条目；这些条目不再属于 hot LRU 链，必须忽略。
        let old_slot = match self.get_slot(key_hash) {
            Some(slot) if slot.is_hot() => slot,
            _ => return None,
        };

        match old_slot.prev() {
            Some(prev_key_hash) => {
                let mut prev_slot = self.expect_hot_slot(prev_key_hash);
                prev_slot.set_next(old_slot.next().copied());
                self.pending.insert(*prev_key_hash, prev_slot);
            },
            None => {
                // 没有更新的条目，说明当前 key 是 head。
                self.head = old_slot.next().copied();
            },
        }

        match old_slot.next() {
            Some(next_key_hash) => {
                let mut next_slot = self.expect_hot_slot(next_key_hash);
                next_slot.set_prev(old_slot.prev().copied());
                self.pending.insert(*next_key_hash, next_slot);
            },
            None => {
                // 没有更旧的条目，说明当前 key 是 tail。
                self.tail = old_slot.prev().copied();
            },
        }

        Some(old_slot)
    }

    pub(crate) fn get_slot(&self, key_hash: &HashValue) -> Option<StateSlot> {
        if let Some(slot) = self.pending.get(key_hash) {
            return Some(slot.clone());
        }

        if let Some(slot) = self.overlay.get(key_hash) {
            return Some(slot);
        }

        self.committed.get_state_slot(key_hash)
    }

    fn expect_hot_slot(&self, key_hash: &HashValue) -> StateSlot {
        let slot = self
            .get_slot(key_hash)
            .expect("Given key is expected to exist.");
        assert!(slot.is_hot(), "Given key is expected to be hot.");
        slot
    }

    pub fn into_updates(
        self,
    ) -> (
        HashMap<HashValue, StateSlot>,
        Option<HashValue>,
        Option<HashValue>,
        usize,
        usize,
    ) {
        (
            self.pending,
            self.head,
            self.tail,
            self.num_items,
            self.total_value_bytes,
        )
    }

    #[cfg(test)]
    fn iter(&self) -> Iter<'_, '_> {
        Iter {
            current_key: self.head,
            lru: self,
        }
    }

    #[cfg(test)]
    fn validate(&self) {
        self.validate_impl(self.head, |slot| slot.next().copied());
        self.validate_impl(self.tail, |slot| slot.prev().copied());
    }

    #[cfg(test)]
    fn validate_impl(
        &self,
        start: Option<HashValue>,
        func: impl Fn(&StateSlot) -> Option<HashValue>,
    ) {
        let mut current = start;
        let mut num_visited = 0;
        let mut total_value_bytes = 0;
        while let Some(key_hash) = current {
            let slot = self.expect_hot_slot(&key_hash);
            num_visited += 1;
            total_value_bytes += slot.size();
            current = func(&slot);
        }
        assert_eq!(num_visited, self.num_items);
        assert_eq!(total_value_bytes, self.total_value_bytes);
    }
}

#[cfg(test)]
struct Iter<'a, 'b> {
    current_key: Option<HashValue>,
    lru: &'a HotStateLRU<'b>,
}

#[cfg(test)]
impl Iterator for Iter<'_, '_> {
    type Item = (HashValue, StateSlot);

    fn next(&mut self) -> Option<(HashValue, StateSlot)> {
        let key_hash = self.current_key.take()?;
        let slot = self.lru.expect_hot_slot(&key_hash);
        self.current_key = slot.next().copied();
        Some((key_hash, slot))
    }
}

#[cfg(test)]
mod tests {
    use super::HotStateLRU;
    use crate::state_store::state_view::hot_state_view::HotStateView;
    use aptos_crypto::HashValue;
    use aptos_experimental_layered_map::{LayeredMap, MapLayer};
    use aptos_types::{
        state_store::{
            hot_state::LRUEntry,
            state_key::StateKey,
            state_slot::{StateSlot, StateSlotKind},
            state_value::StateValue,
        },
        transaction::Version,
    };
    use lru::LruCache;
    use proptest::{
        collection::{hash_set, vec},
        prelude::*,
        sample,
        strategy::Strategy,
    };
    use std::{
        collections::HashMap,
        num::NonZeroUsize,
        sync::{Arc, Mutex},
    };

    #[derive(Debug)]
    struct HotState {
        inner: HashMap<HashValue, StateSlot>,
        head: Option<HashValue>,
        tail: Option<HashValue>,
    }

    impl HotStateView for Mutex<HotState> {
        fn get_state_slot(&self, key_hash: &HashValue) -> Option<StateSlot> {
            self.lock().unwrap().inner.get(key_hash).cloned()
        }
    }

    struct LRUTest {
        hot_state: Arc<Mutex<HotState>>,
        _base_layer: MapLayer<HashValue, StateSlot>,
        _top_layer: MapLayer<HashValue, StateSlot>,
        overlay: LayeredMap<HashValue, StateSlot>,
    }

    impl LRUTest {
        fn new_empty() -> Self {
            let hot_state = Arc::new(Mutex::new(HotState {
                inner: HashMap::new(),
                head: None,
                tail: None,
            }));
            let base_layer = MapLayer::new_family("test");
            let top_layer = base_layer.clone();
            let overlay = base_layer.view_layers_after(&top_layer);

            Self {
                hot_state,
                _base_layer: base_layer,
                _top_layer: top_layer,
                overlay,
            }
        }

        fn commit_updates(
            &self,
            updates: HashMap<HashValue, StateSlot>,
            head: Option<HashValue>,
            tail: Option<HashValue>,
            num_items: usize,
        ) {
            // 测试关注 LRU 链语义，不区分数据来自 committed state 还是 overlay，因此直接把
            // 更新合并进 committed state，并保持 overlay 为空。
            let mut locked = self.hot_state.lock().unwrap();
            for (key_hash, slot) in updates {
                if slot.is_hot() {
                    locked.inner.insert(key_hash, slot);
                } else {
                    locked.inner.remove(&key_hash);
                }
            }
            locked.head = head;
            locked.tail = tail;
            assert_eq!(locked.inner.len(), num_items);
        }
    }

    fn arb_hot_slot_kind() -> impl Strategy<Value = StateSlotKind> {
        (any::<Version>(), any::<StateValue>()).prop_flat_map(|(version, value)| {
            prop_oneof![
                4 => Just(StateSlotKind::HotOccupied {
                    value_version: version,
                    value,
                    hot_since_version: version,
                    lru_info: LRUEntry::uninitialized(),
                }),
                1 => Just(StateSlotKind::HotVacant {
                    hot_since_version: version,
                    lru_info: LRUEntry::uninitialized(),
                }),
            ]
        })
    }

    fn assert_lru_equal(actual: &HotStateLRU, expected: &LruCache<HashValue, StateSlot>) {
        assert_eq!(
            actual
                .iter()
                .map(|(key_hash, slot)| {
                    assert!(slot.is_hot());
                    (key_hash, slot.into_state_value_opt())
                })
                .collect::<Vec<_>>(),
            expected
                .iter()
                .map(|(key_hash, slot)| {
                    assert!(slot.is_hot());
                    (*key_hash, slot.clone().into_state_value_opt())
                })
                .collect::<Vec<_>>(),
        );
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(20))]

        #[test]
        fn test_empty_overlay(
            blocks in (hash_set(any::<StateKey>(), 1..50), 1..10usize)
                .prop_flat_map(|(keys, num_blocks)| {
                    let pool: Vec<_> = keys.into_iter().collect();
                    let mut blocks = Vec::new();
                    for _i in 0..num_blocks {
                        let block = vec((sample::select(pool.clone()), arb_hot_slot_kind()), 1..100);
                        blocks.push(block);
                    }
                    blocks
                }),
            capacity in (1..10usize).prop_map(|n| NonZeroUsize::new(n).unwrap()),
        ) {
            let test_obj = LRUTest::new_empty();
            let mut head = None;
            let mut tail = None;
            let mut num_items = 0;
            let mut total_value_bytes = 0;
            // 使用无界 cache 模拟块内临时超限；真实逻辑只会在 checkpoint 处统一逐出。
            let mut naive_lru = LruCache::unbounded();

            for updates in blocks {
                let mut lru = HotStateLRU::new(
                    capacity,
                    Arc::clone(&test_obj.hot_state) as Arc<dyn HotStateView>,
                    &test_obj.overlay,
                    head,
                    tail,
                    num_items,
                    total_value_bytes,
                );
                lru.validate();

                for (key, kind) in updates {
                    let key_hash = *key.crypto_hash_ref();
                    let slot = StateSlot::new(key.clone(), kind);
                    lru.insert(&key, slot.clone());
                    naive_lru.put(key_hash, slot);
                    lru.validate();
                    assert_lru_equal(&lru, &naive_lru);
                }

                let actual_evicted = lru.maybe_evict();
                let mut expected_evicted = Vec::new();
                while naive_lru.len() > capacity.get() {
                    expected_evicted.push(naive_lru.pop_lru().unwrap());
                }
                itertools::zip_eq(actual_evicted, expected_evicted).for_each(|(actual, expected)| {
                    assert_eq!(actual.0, expected.0);
                    assert_eq!(actual.1.into_state_value_opt(), expected.1.into_state_value_opt());
                });
                lru.validate();
                assert_lru_equal(&lru, &naive_lru);

                let (updates, new_head, new_tail, new_num_items, new_total_value_bytes) =
                    lru.into_updates();

                assert_eq!(new_head, naive_lru.peek_mru().map(|(k, _)| *k));
                assert_eq!(new_tail, naive_lru.peek_lru().map(|(k, _)| *k));
                assert_eq!(new_num_items, naive_lru.len());
                assert_eq!(
                    new_total_value_bytes,
                    naive_lru.iter().map(|(_, s)| s.size()).sum::<usize>(),
                );

                test_obj.commit_updates(updates, new_head, new_tail, new_num_items);
                head = new_head;
                tail = new_tail;
                num_items = new_num_items;
                total_value_bytes = new_total_value_bytes;
            }
        }
    }
}
