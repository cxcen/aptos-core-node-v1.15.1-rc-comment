// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::metrics::{
    COUNTER, GAUGE, HOT_STATE_SHARD_GAUGE, OTHER_TIMERS_SECONDS, SHARD_NAME_BY_ID,
};
use anyhow::{ensure, Result};
use aptos_config::config::HotStateConfig;
use aptos_crypto::HashValue;
use aptos_infallible::Mutex;
use aptos_logger::prelude::*;
use aptos_metrics_core::{IntCounterVecHelper, IntGaugeVecHelper, TimerHelper};
use aptos_storage_interface::state_store::{
    state::State, state_delta::StateDelta, state_view::hot_state_view::HotStateView,
};
use aptos_types::{
    state_store::{hot_state::THotStateSlot, state_slot::StateSlot, NUM_STATE_SHARDS},
    transaction::Version,
};
#[cfg(test)]
use arr_macro::arr;
use dashmap::{mapref::one::Ref, DashMap};
#[cfg(test)]
use std::collections::BTreeMap;
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        mpsc::{Receiver, RecvTimeoutError, Sender, SyncSender},
        Arc, Weak,
    },
    time::{Duration, Instant},
};

const MAX_HOT_STATE_COMMIT_BACKLOG: usize = 10;
const DEFERRED_MERGE_RETRY_INTERVAL: Duration = Duration::from_millis(10);
const FORCE_MERGE_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
struct Shard<K, V>
where
    K: Eq + std::hash::Hash,
{
    inner: DashMap<K, V>,
}

impl<K, V> Shard<K, V>
where
    K: Clone + Eq + std::hash::Hash,
    V: Clone,
{
    #[cfg(test)]
    fn new(max_items: usize) -> Self {
        Self {
            inner: DashMap::with_capacity(max_items),
        }
    }

    fn from_dashmap(map: DashMap<K, V>) -> Self {
        Self { inner: map }
    }

    fn get(&self, key: &K) -> Option<Ref<'_, K, V>> {
        self.inner.get(key)
    }

    fn insert(&self, key: K, value: V) -> Option<V> {
        self.inner.insert(key, value)
    }

    fn remove(&self, key: &K) -> Option<(K, V)> {
        self.inner.remove(key)
    }

    fn len(&self) -> usize {
        self.inner.len()
    }

    #[cfg(test)]
    fn iter(&self) -> impl Iterator<Item = (K, V)> + use<'_, K, V> {
        self.inner
            .iter()
            .map(|entry| (entry.key().clone(), entry.value().clone()))
    }
}

#[derive(Debug)]
struct HotStateBase<K = HashValue, V = StateSlot>
where
    K: Eq + std::hash::Hash,
{
    shards: [Shard<K, V>; NUM_STATE_SHARDS],
}

impl<K, V> HotStateBase<K, V>
where
    K: Clone + Eq + std::hash::Hash,
    V: Clone,
{
    #[cfg(test)]
    fn new_empty(max_items_per_shard: usize) -> Self {
        Self {
            shards: arr![Shard::new(max_items_per_shard); 16],
        }
    }

    fn from_loaded(shards: [DashMap<K, V>; NUM_STATE_SHARDS]) -> Self {
        Self {
            shards: shards.map(Shard::from_dashmap),
        }
    }

    fn get_from_shard(&self, shard_id: usize, key: &K) -> Option<Ref<'_, K, V>> {
        self.shards[shard_id].get(key)
    }

    fn len(&self) -> usize {
        self.shards.iter().map(|s| s.len()).sum()
    }
}

/// 组合式 `HotStateView`：先查 delta，再回退到底层 DashMap。
///
/// delta 覆盖底层 DashMap 当前反映的 `merged_state` 到最新 committed state 之间的差异。这提供
/// RCU 风格语义：新 committed state 可通过 delta overlay 立即发布给 reader，而 DashMap 物理变更
/// 会推迟到所有旧 reader 释放视图之后。
struct LayeredHotStateView {
    /// 为 `Some` 时在 base 之上叠加这些变更；为 `None` 时 base 已经是最新状态。
    delta: Option<StateDelta>,
    base: Arc<HotStateBase>,
}

impl HotStateView for LayeredHotStateView {
    fn get_state_slot(&self, key_hash: &HashValue) -> Option<StateSlot> {
        let shard_id = usize::from(key_hash.nibble(0));
        if let Some(delta) = &self.delta {
            if let Some(slot) = delta.shards[shard_id].get(key_hash) {
                // delta 表示该 key 已变更。hot 时返回该值；cold/evicted 时返回 None，不能继续回退到
                // base，因为 committed state 已明确驱逐该 key。
                return if slot.is_hot() { Some(slot) } else { None };
            }
        }
        // key 不在 delta 中表示未变化，直接读取 base DashMap。
        self.base
            .get_from_shard(shard_id, key_hash)
            .map(|v| v.clone())
    }
}

enum CommitMsg {
    Commit(State),
    /// 由 `hack_reset` 发送，用于同步重置 Committer 的 `merged_state` 和 `old_views`。
    /// 调用方会阻塞等待 `ack`，直到 Committer 完成 reset。
    HackReset {
        state: State,
        ack: Sender<()>,
    },
}

/// 把 committed `State` 与和它一致的 `HotStateView` 绑定在一起。
struct CommittedSnapshot {
    state: State,
    view: Arc<LayeredHotStateView>,
}

pub struct HotState {
    base: Arc<HotStateBase>,
    committed: Arc<Mutex<CommittedSnapshot>>,
    commit_tx: SyncSender<CommitMsg>,
    /// 每次 DashMap merge 成功后由 Committer 更新。测试用它在检查 DashMap 前等待 merge 完成；
    /// 生产路径不读取该值。
    #[cfg(test)]
    merged_version: Arc<AtomicU64>,
}

impl HotState {
    pub fn new(state: State, config: HotStateConfig) -> Self {
        let empty_shards =
            std::array::from_fn(|_| DashMap::with_capacity(config.max_items_per_shard));
        Self::new_from_loaded(state, empty_shards)
    }

    pub fn new_from_loaded(
        state: State,
        loaded_shards: [DashMap<HashValue, StateSlot>; NUM_STATE_SHARDS],
    ) -> Self {
        let base = Arc::new(HotStateBase::from_loaded(loaded_shards));
        let view = Arc::new(LayeredHotStateView {
            delta: None,
            base: Arc::clone(&base),
        });
        let committed = Arc::new(Mutex::new(CommittedSnapshot {
            state: state.clone(),
            view,
        }));
        let merged_version = Arc::new(AtomicU64::new(state.next_version()));
        let commit_tx = Committer::spawn(
            Arc::clone(&base),
            Arc::clone(&committed),
            state,
            Arc::clone(&merged_version),
        );

        Self {
            base,
            committed,
            commit_tx,
            #[cfg(test)]
            merged_version,
        }
    }

    pub(crate) fn hack_reset(&self, state: State) {
        {
            let mut committed = self.committed.lock();
            committed.state = state.clone();
            // 重置为仅包含 base 的视图（无 delta）。`hack_reset` 只在没有飞行中的 commit 时调用，
            // 因此从 reader 视角看 DashMap 与 committed state 是同步的。
            committed.view = Arc::new(LayeredHotStateView {
                delta: None,
                base: Arc::clone(&self.base),
            });
        }
        // 同步重置 Committer 的 `merged_state` 和 `old_views`，并等待处理完成，保证不会残留旧
        // Committer 状态。
        let (ack_tx, ack_rx) = std::sync::mpsc::channel();
        self.commit_tx
            .send(CommitMsg::HackReset { state, ack: ack_tx })
            .expect("Failed to send reset to hot state committer.");
        ack_rx
            .recv()
            .expect("Failed to receive reset ack from hot state committer.");
    }

    pub fn get_committed(&self) -> (Arc<dyn HotStateView>, State) {
        let committed = self.committed.lock();
        (
            Arc::clone(&committed.view) as Arc<dyn HotStateView>,
            committed.state.clone(),
        )
    }

    pub fn enqueue_commit(&self, to_commit: State) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["hot_state_enqueue_commit"]);

        self.commit_tx
            .send(CommitMsg::Commit(to_commit))
            .expect("Failed to queue for hot state commit.")
    }

    /// 等待 DashMap 至少 merge 到给定 next version。
    #[cfg(test)]
    pub fn wait_for_merge(&self, next_version: Version) {
        while self.merged_version.load(Ordering::Acquire) < next_version {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    #[cfg(test)]
    pub fn get_all_entries(&self, shard_id: usize) -> BTreeMap<HashValue, StateSlot> {
        self.base.shards[shard_id].iter().collect()
    }
}

/// 把 committed state 合并到底层 DashMap 的后台线程。
///
/// ```text
///   merged_state ──[delta overlay]──> committed.state <── to_commit (incoming)
///        |                                  |
///   base DashMaps                     reader 可见状态
///   (physical store)                  (通过 LayeredHotStateView)
/// ```
///
/// Committer 跟踪三个 `State` 引用：
///
/// - **`merged_state`**：base DashMap 当前实际反映的状态。
/// - **`committed.state`**：已经发布给 reader 的最新状态，可能领先于 `merged_state`。reader 通过
///   `LayeredHotStateView` 看到叠加在 DashMap 上的 `StateDelta(merged_state -> committed)`。
/// - **incoming `to_commit`**：从通道收到的下一个待发布状态。
///
/// 每收到一个新状态，Committer 会构造新的 `LayeredHotStateView`，原子替换到 `committed` 中，并用
/// `Weak` 跟踪旧视图。只有当 **所有** 旧视图都被释放后，Committer 才能推进 `merged_state`
/// （把 delta 应用到底层 DashMap）：每个旧视图的 delta 都假设 DashMap 等于当时的
/// `merged_state`，delta 之外的 key 会直接回退读取 DashMap。如果旧视图仍存活时推进 DashMap，
/// 这些回退读取会被污染。
///
/// 稳态下（无 fork、reader 很快释放），`old_views` 会立即清空，merge 基本内联完成；fork 或负载下，
/// merge 会被延迟，Committer 通过 `recv_timeout` 周期性重试。
struct Committer {
    base: Arc<HotStateBase>,
    committed: Arc<Mutex<CommittedSnapshot>>,
    rx: Receiver<CommitMsg>,
    total_value_bytes: [usize; NUM_STATE_SHARDS],
    /// 指向最新 hot entry；为空时为 `None`。
    heads: [Option<HashValue>; NUM_STATE_SHARDS],
    /// 指向最旧 hot entry；为空时为 `None`。
    tails: [Option<HashValue>; NUM_STATE_SHARDS],

    /// base DashMap 当前实际反映的状态；merge 被延迟时可能落后于 `committed.state`。
    merged_state: State,

    /// 所有已发布旧视图的弱引用。只有每个旧视图都被释放（`strong_count == 0`）后才允许 merge。
    old_views: Vec<Weak<LayeredHotStateView>>,

    /// 与 `HotState` 共享；每次 DashMap merge 成功后更新。
    merged_version: Arc<AtomicU64>,
}

impl Committer {
    fn spawn(
        base: Arc<HotStateBase>,
        committed: Arc<Mutex<CommittedSnapshot>>,
        initial_state: State,
        merged_version: Arc<AtomicU64>,
    ) -> SyncSender<CommitMsg> {
        let (tx, rx) = std::sync::mpsc::sync_channel(MAX_HOT_STATE_COMMIT_BACKLOG);
        std::thread::Builder::new()
            .name("hotstate-commit".to_string())
            .spawn(move || Self::new(base, committed, rx, initial_state, merged_version).run())
            .expect("Failed to spawn hot state committer thread");

        tx
    }

    fn new(
        base: Arc<HotStateBase>,
        committed: Arc<Mutex<CommittedSnapshot>>,
        rx: Receiver<CommitMsg>,
        initial_state: State,
        merged_version: Arc<AtomicU64>,
    ) -> Self {
        let heads = std::array::from_fn(|i| initial_state.latest_hot_key(i));
        let tails = std::array::from_fn(|i| initial_state.oldest_hot_key(i));
        let total_value_bytes = std::array::from_fn(|i| initial_state.hot_value_bytes(i));

        Self {
            base,
            committed,
            rx,
            total_value_bytes,
            heads,
            tails,
            merged_state: initial_state,
            old_views: Vec::new(),
            merged_version,
        }
    }

    fn run(&mut self) {
        info!("HotState committer thread started.");

        while let Some(to_commit) = self.next_to_commit() {
            self.try_merge(); // 先合并已延迟的 delta，缩小下一次 delta。

            // 如果 DashMap 已经反映该状态则跳过；正常情况下很少发生。
            if self.merged_state.is_the_same(&to_commit) {
                warn!(
                    incoming_version = to_commit.next_version(),
                    "Incoming state already merged.",
                );
                continue;
            }

            // 如果 `merged_state` 对 `to_commit` 来说过旧（merge 延迟期间 persisted snapshot 已推进），
            // 等待旧视图释放，让 `try_merge` 先推进 `merged_state`。
            let wait_start = Instant::now();
            while !self.merged_state.can_be_delta_base_of(&to_commit) {
                if !self.try_merge() {
                    std::thread::sleep(DEFERRED_MERGE_RETRY_INTERVAL);
                    if wait_start.elapsed() >= FORCE_MERGE_TIMEOUT {
                        error!(
                            wait_secs = wait_start.elapsed().as_secs(),
                            old_views = self.old_views.len(),
                            merged_version = self.merged_state.next_version(),
                            commit_version = to_commit.next_version(),
                            "Hot-state merge blocked too long, force-clearing old views.",
                        );
                        // 注意：这会强制推进 base DashMap，仍持有旧视图的 reader 之后可能读到不一致
                        // 数据。但为了避免背压无限累积，超时后必须继续前进。
                        self.old_views.clear();
                        COUNTER.inc_with(&["hot_state_force_merge_clear"]);
                    }
                }
            }

            // 构造分层视图：在 base DashMap 上叠加 delta(merged_state -> to_commit)。
            let delta = to_commit.make_delta(&self.merged_state);
            let new_view = Arc::new(LayeredHotStateView {
                delta: Some(delta),
                base: Arc::clone(&self.base),
            });

            // 原子发布新 view + state，并跟踪旧 view 以决定是否延迟 merge。
            {
                let mut committed = self.committed.lock();
                Self::swap_view(&mut self.old_views, &mut committed, new_view);
                committed.state = to_commit;
            }

            self.try_merge();
        }

        self.try_merge(); // 退出前尽量 flush 仍延迟的 merge。
        info!("HotState committer quitting.");
    }

    /// 处理 `HackReset` 消息：把 `merged_state` / `old_views` 与调用方状态同步并发送 ack。
    ///
    /// `HackReset` 是 `hack_reset` 使用的特殊通道消息，只能在没有飞行中 commit 时发送，因此它必须
    /// 是通道里唯一的消息；`next_to_commit` 会在调用前断言这一点。
    ///
    // TODO(HotState): 后续需要统一 `DashMap` 与 `State` 中的 LRU metadata；二者都来自 `load_hot_state_kvs`，但到达
    // 这里的路径不同：DashMap 通过 `PersistedState` 构造时的 `new_from_loaded`，`State` 通过
    // `hack_reset`。下面的断言用于防止二者失配；后续可考虑用单一路径同时传入二者，让一致性由结构保证。
    fn handle_reset(&mut self, state: State, ack: Sender<()>) {
        for i in 0..NUM_STATE_SHARDS {
            let head = state.latest_hot_key(i);
            let tail = state.oldest_hot_key(i);
            assert_eq!(
                self.base.shards[i].len(),
                state.num_hot_items(i),
                "Shard {i}: DashMap/metadata item count mismatch on reset.",
            );
            match (head, tail) {
                (None, None) => assert_eq!(
                    self.base.shards[i].len(),
                    0,
                    "Shard {i}: head and tail are None but DashMap is not empty.",
                ),
                (Some(h), Some(t)) => {
                    let head_entry = self.base.shards[i]
                        .get(&h)
                        .unwrap_or_else(|| panic!("Shard {i}: head not in DashMap."));
                    assert!(
                        head_entry.prev().is_none(),
                        "Shard {i}: head has a prev pointer."
                    );
                    let tail_entry = self.base.shards[i]
                        .get(&t)
                        .unwrap_or_else(|| panic!("Shard {i}: tail not in DashMap."));
                    assert!(
                        tail_entry.next().is_none(),
                        "Shard {i}: tail has a next pointer."
                    );
                },
                _ => panic!("Shard {i}: head and tail must both be None or both be Some."),
            }
            self.heads[i] = head;
            self.tails[i] = tail;
            self.total_value_bytes[i] = state.hot_value_bytes(i);
        }
        self.merged_state = state;
        self.merged_version
            .store(self.merged_state.next_version(), Ordering::Release);
        self.old_views.clear();
        let _ = ack.send(());
    }

    fn next_to_commit(&mut self) -> Option<State> {
        // 阻塞等待第一个 Commit；超时时重试 merge。HackReset 消息会内联处理，它只应在没有
        // 飞行中 commit 时发送，因此处理后断言通道为空。
        let first = loop {
            match self.rx.recv_timeout(DEFERRED_MERGE_RETRY_INTERVAL) {
                Ok(CommitMsg::Commit(state)) => break state,
                Ok(CommitMsg::HackReset { state, ack }) => {
                    assert!(
                        self.rx.try_recv().is_err(),
                        "HackReset must be the only message in the channel — \
                         hack_reset is only valid when no commits are in flight."
                    );
                    self.handle_reset(state, ack);
                },
                Err(RecvTimeoutError::Timeout) => {
                    self.try_merge();
                },
                Err(RecvTimeoutError::Disconnected) => return None,
            }
        };

        // drain backlog；只有最新 Commit 需要保留。这里不允许出现 HackReset。
        let mut ret = first;
        let mut n_backlog = 0;
        while let Ok(msg) = self.rx.try_recv() {
            match msg {
                CommitMsg::Commit(state) => {
                    n_backlog += 1;
                    ret = state;
                },
                CommitMsg::HackReset { .. } => {
                    unreachable!(
                        "HackReset must not appear alongside Commit messages — \
                         hack_reset is only valid when no commits are in flight."
                    );
                },
            }
        }

        GAUGE.set_with(&["hot_state_commit_backlog"], n_backlog);
        Some(ret)
    }

    /// 用 `new_view` 替换 `committed.view`，并通过 `Weak` 跟踪旧 view。
    ///
    /// 只要仍有 reader 持有旧 view，`try_merge` 就必须延迟 DashMap 物理变更。
    fn swap_view(
        old_views: &mut Vec<Weak<LayeredHotStateView>>,
        committed: &mut CommittedSnapshot,
        new_view: Arc<LayeredHotStateView>,
    ) {
        let old_view = std::mem::replace(&mut committed.view, new_view);
        old_views.push(Arc::downgrade(&old_view));
    }

    /// 通过把 delta 应用到 base DashMap，推进 `merged_state` 追上 `committed.state`。
    ///
    /// 该操作只能在所有旧 view 都释放后执行。merge 后会把 `committed.view` 替换成干净的无 delta
    /// 视图。已经 clone 旧 delta view 的 reader 不受影响：delta 会遮蔽已变化的 key，未变化的 key
    /// 在 delta 目标状态与更新后的 DashMap 中一致。
    ///
    /// 如果仍被旧 view 阻塞则返回 `false`，否则返回 `true`。
    fn try_merge(&mut self) -> bool {
        self.old_views.retain(|v| v.strong_count() > 0);
        if !self.old_views.is_empty() {
            self.update_deferred_merge_gauges(self.committed.lock().state.next_version());
            return false;
        }

        let target = self.committed.lock().state.clone();
        if self.merged_state.is_the_same(&target) {
            self.update_deferred_merge_gauges(self.merged_state.next_version());
            return true;
        }

        self.apply_delta_to_base(&target);
        self.merged_state = target;
        self.merged_version
            .store(self.merged_state.next_version(), Ordering::Release);
        info!(
            next_version = self.merged_state.next_version(),
            "Advanced merged_state.",
        );

        // DashMap 已更新到最新后，发布干净的无 delta 视图，让后续 reader 直接命中 DashMap，避免
        // delta 查询开销。
        let clean_view = Arc::new(LayeredHotStateView {
            delta: None,
            base: Arc::clone(&self.base),
        });
        Self::swap_view(&mut self.old_views, &mut self.committed.lock(), clean_view);
        self.update_deferred_merge_gauges(self.merged_state.next_version());

        true
    }

    fn update_deferred_merge_gauges(&self, committed_version: Version) {
        GAUGE.set_with(
            &["hot_state_deferred_merge_old_views"],
            self.old_views.len() as i64,
        );
        GAUGE.set_with(
            &["hot_state_deferred_merge_version_lag"],
            (committed_version - self.merged_state.next_version()) as i64,
        );
    }

    /// 把 `merged_state` 到 `target` 的 delta 应用到底层 DashMap。
    fn apply_delta_to_base(&mut self, target: &State) {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["hot_state_commit"]);

        let mut n_insert = 0;
        let mut n_update = 0;
        let mut n_evict = 0;

        let delta = target.make_delta(&self.merged_state);
        for shard_id in 0..NUM_STATE_SHARDS {
            for (key_hash, slot) in delta.shards[shard_id].iter() {
                if slot.is_hot() {
                    if self.base.shards[shard_id].insert(key_hash, slot).is_some() {
                        n_update += 1;
                    } else {
                        n_insert += 1;
                    }
                } else if self.base.shards[shard_id].remove(&key_hash).is_some() {
                    n_evict += 1;
                }
            }
            self.total_value_bytes[shard_id] = target.hot_value_bytes(shard_id);
            self.heads[shard_id] = target.latest_hot_key(shard_id);
            self.tails[shard_id] = target.oldest_hot_key(shard_id);
            assert_eq!(
                self.base.shards[shard_id].len(),
                target.num_hot_items(shard_id)
            );

            debug_assert!(self.validate_lru(shard_id).is_ok());
        }

        let total_items = self.base.len();
        COUNTER.inc_with_by(&["hot_state_insert"], n_insert);
        COUNTER.inc_with_by(&["hot_state_update"], n_update);
        COUNTER.inc_with_by(&["hot_state_evict"], n_evict);
        GAUGE.set_with(&["hot_state_items"], total_items as i64);
        GAUGE.set_with(
            &["hot_state_key_bytes"],
            (total_items * HashValue::LENGTH) as i64,
        );
        GAUGE.set_with(
            &["hot_state_value_bytes"],
            self.total_value_bytes.iter().sum::<usize>() as i64,
        );

        self.report_age_metrics();
    }

    /// 上报每个 shard 的 MRU/LRU `hot_since_version`，以及跨 shard 的 LRU 最大/最小值。
    fn report_age_metrics(&self) {
        let mut global_min_lru: Option<Version> = None;
        let mut global_max_lru: Option<Version> = None;

        for (shard_id, shard_label) in SHARD_NAME_BY_ID.iter().enumerate() {
            let mru_version = self.heads[shard_id].as_ref().map(|k| {
                self.base.shards[shard_id]
                    .get(k)
                    .expect("head must exist in base")
                    .expect_hot_since_version()
            });
            let lru_version = self.tails[shard_id].as_ref().map(|k| {
                self.base.shards[shard_id]
                    .get(k)
                    .expect("tail must exist in base")
                    .expect_hot_since_version()
            });

            if let Some(v) = mru_version {
                HOT_STATE_SHARD_GAUGE
                    .with_label_values(&[*shard_label, "mru_hot_since_version"])
                    .set(v as i64);
            }
            if let Some(v) = lru_version {
                HOT_STATE_SHARD_GAUGE
                    .with_label_values(&[*shard_label, "lru_hot_since_version"])
                    .set(v as i64);
                global_min_lru = Some(global_min_lru.map_or(v, |cur| cur.min(v)));
                global_max_lru = Some(global_max_lru.map_or(v, |cur| cur.max(v)));
            }
        }

        if let (Some(max_lru), Some(min_lru)) = (global_max_lru, global_min_lru) {
            GAUGE.set_with(&["hot_state_max_lru_hot_since_version"], max_lru as i64);
            GAUGE.set_with(&["hot_state_min_lru_hot_since_version"], min_lru as i64);
        }
    }

    /// 遍历整个 map，检查 LRU 指针链是否正确连接。
    fn validate_lru(&self, shard_id: usize) -> Result<()> {
        let head = &self.heads[shard_id];
        let tail = &self.tails[shard_id];
        ensure!(head.is_some() == tail.is_some());
        let shard = &self.base.shards[shard_id];

        {
            let mut num_visited = 0;
            let mut current = *head;
            let mut total_value_bytes = 0;
            while let Some(key_hash) = current {
                let entry = shard.get(&key_hash).expect("Must exist.");
                num_visited += 1;
                ensure!(num_visited <= shard.len());
                ensure!(entry.is_hot());
                current = entry.next().copied();
                total_value_bytes += entry.size();
            }
            ensure!(num_visited == shard.len());
            ensure!(total_value_bytes == self.total_value_bytes[shard_id]);
        }

        {
            let mut num_visited = 0;
            let mut current = *tail;
            let mut total_value_bytes = 0;
            while let Some(key_hash) = current {
                let entry = shard.get(&key_hash).expect("Must exist.");
                num_visited += 1;
                ensure!(num_visited <= shard.len());
                ensure!(entry.is_hot());
                current = entry.prev().copied();
                total_value_bytes += entry.size();
            }
            ensure!(num_visited == shard.len());
            ensure!(total_value_bytes == self.total_value_bytes[shard_id]);
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_config::config::HotStateConfig;
    use aptos_experimental_layered_map::MapLayer;
    use aptos_storage_interface::state_store::{state::State, state_delta::StateDelta};
    use aptos_types::state_store::{
        hot_state::LRUEntry,
        state_key::StateKey,
        state_slot::{StateSlot, StateSlotKind},
        state_storage_usage::StateStorageUsage,
        state_value::StateValue,
    };

    const TEST_CONFIG: HotStateConfig = HotStateConfig {
        max_items_per_shard: 100,
        refresh_interval_versions: 100,
        delete_on_restart: false,
        compute_root_hash: true,
        persist_hotness_in_write_set: true,
    };

    fn make_hot_slot(key: &StateKey, version: Version, value: &[u8]) -> StateSlot {
        StateSlot::new(key.clone(), StateSlotKind::HotOccupied {
            value_version: version,
            value: StateValue::new_legacy(value.to_vec().into()),
            hot_since_version: version,
            lru_info: LRUEntry::uninitialized(),
        })
    }

    fn make_hot_vacant(key: &StateKey, version: Version) -> StateSlot {
        StateSlot::new(key.clone(), StateSlotKind::HotVacant {
            hot_since_version: version,
            lru_info: LRUEntry::uninitialized(),
        })
    }

    /// 为测试 `LayeredHotStateView` 构造 `StateDelta`。
    /// delta 的 shard 只包含传入 entries。
    fn make_test_delta(entries: &[(StateKey, StateSlot)]) -> StateDelta {
        let mut shard_entries: [Vec<(HashValue, StateSlot)>; NUM_STATE_SHARDS] =
            std::array::from_fn(|_| Vec::new());
        for (key, slot) in entries {
            shard_entries[key.get_shard_id()].push((*key.crypto_hash_ref(), slot.clone()));
        }

        let empty = State::new_empty(TEST_CONFIG);
        let shards = std::array::from_fn(|shard_id| {
            let base = &empty.shards()[shard_id];
            let child = base
                .view_layers_after(base)
                .new_layer(&shard_entries[shard_id]);
            child.view_layers_after(base)
        });

        StateDelta {
            base: empty.clone(),
            current: empty,
            shards: Arc::new(shards),
        }
    }

    /// 构造给定版本下 `parent` 的空后继 `State`。
    ///
    /// `root` 必须是原始祖先；生成子层时它作为 base layer，使 `make_delta(root)` 对所有后继都有效。
    fn build_empty_descendant(root: &State, parent: &State, version: Version) -> State {
        let shards: [MapLayer<HashValue, StateSlot>; NUM_STATE_SHARDS] =
            std::array::from_fn(|shard_id| {
                parent.shards()[shard_id]
                    .view_layers_after(&root.shards()[shard_id])
                    .new_layer(&[])
            });
        State::new_with_updates(
            Some(version),
            Arc::new(shards),
            Default::default(),
            StateStorageUsage::zero(),
            TEST_CONFIG,
        )
    }

    // ===== LayeredHotStateView 测试 =====

    #[test]
    fn test_layered_view_no_delta() {
        let base = Arc::new(HotStateBase::new_empty(100));
        let key = StateKey::raw(b"key_a");
        let shard_id = key.get_shard_id();
        let slot = make_hot_slot(&key, 1, b"value_a");
        base.shards[shard_id].insert(*key.crypto_hash_ref(), slot.clone());

        let view = LayeredHotStateView {
            delta: None,
            base: Arc::clone(&base),
        };

        // key 在 base 中，返回 base value。
        let result = view.get_state_slot(key.crypto_hash_ref());
        assert!(result.is_some());
        assert_eq!(
            result.unwrap().as_state_value_opt(),
            slot.as_state_value_opt()
        );

        // key 不在 base 中，返回 None。
        let missing = StateKey::raw(b"missing");
        assert!(view.get_state_slot(missing.crypto_hash_ref()).is_none());
    }

    #[test]
    fn test_layered_view_with_delta() {
        let base = Arc::new(HotStateBase::new_empty(100));

        // key_base_only：在 base DashMap 中，不在 delta 中。
        let key_base_only = StateKey::raw(b"base_only");
        let slot_base = make_hot_slot(&key_base_only, 1, b"base_value");
        base.shards[key_base_only.get_shard_id()]
            .insert(*key_base_only.crypto_hash_ref(), slot_base.clone());

        // key_updated：同时在 base DashMap 和 delta 中，且 delta 为 hot，delta 优先。
        let key_updated = StateKey::raw(b"updated");
        let slot_old = make_hot_slot(&key_updated, 1, b"old_value");
        let slot_new = make_hot_slot(&key_updated, 2, b"new_value");
        base.shards[key_updated.get_shard_id()].insert(*key_updated.crypto_hash_ref(), slot_old);

        // key_evicted：同时在 base DashMap 和 delta 中，且 delta 为 cold，返回 None。
        let key_evicted = StateKey::raw(b"evicted");
        let slot_was_hot = make_hot_slot(&key_evicted, 1, b"was_hot");
        base.shards[key_evicted.get_shard_id()]
            .insert(*key_evicted.crypto_hash_ref(), slot_was_hot);

        // key_new：不在 base 中，在 delta 中且为 hot，返回 delta value。
        let key_new = StateKey::raw(b"new_key");
        let slot_new_key = make_hot_slot(&key_new, 2, b"brand_new");

        // key_missing：既不在 base 中，也不在 delta 中，返回 None。
        let key_missing = StateKey::raw(b"missing");

        let delta = make_test_delta(&[
            (key_updated.clone(), slot_new.clone()),
            (
                key_evicted.clone(),
                StateSlot::new(key_evicted.clone(), StateSlotKind::ColdVacant),
            ),
            (key_new.clone(), slot_new_key.clone()),
        ]);

        let view = LayeredHotStateView {
            delta: Some(delta),
            base,
        };

        // key 只在 base 中，回退读取 base。
        let result = view.get_state_slot(key_base_only.crypto_hash_ref());
        assert!(result.is_some());
        assert_eq!(
            result.unwrap().as_state_value_opt(),
            slot_base.as_state_value_opt()
        );

        // key 在 delta 中被更新，返回 delta value。
        let result = view.get_state_slot(key_updated.crypto_hash_ref());
        assert!(result.is_some());
        assert_eq!(
            result.unwrap().as_state_value_opt(),
            slot_new.as_state_value_opt()
        );

        // key 在 delta 中被驱逐，即使 base 中存在也返回 None。
        assert!(view.get_state_slot(key_evicted.crypto_hash_ref()).is_none());

        // 新 key 在 delta 中，返回 delta value。
        let result = view.get_state_slot(key_new.crypto_hash_ref());
        assert!(result.is_some());
        assert_eq!(
            result.unwrap().as_state_value_opt(),
            slot_new_key.as_state_value_opt()
        );

        // key 既不在 delta 也不在 base 中，返回 None。
        assert!(view.get_state_slot(key_missing.crypto_hash_ref()).is_none());
    }

    #[test]
    fn test_layered_view_hot_vacant_in_delta() {
        // delta 中的 HotVacant 满足 `is_hot()`，因此返回 Some(HotVacant)。
        let base = Arc::new(HotStateBase::new_empty(100));
        let key = StateKey::raw(b"hot_vacant");
        let slot = make_hot_vacant(&key, 5);

        let delta = make_test_delta(&[(key.clone(), slot)]);
        let view = LayeredHotStateView {
            delta: Some(delta),
            base,
        };

        let result = view.get_state_slot(key.crypto_hash_ref());
        assert!(result.is_some());
        assert!(result.unwrap().is_hot());
    }

    // ===== 延迟 merge 测试 =====

    /// 测试辅助函数：等待 `get_committed()` 返回至少指定版本的 state。
    fn wait_for_committed_version(hot_state: &HotState, target_next_version: Version) {
        loop {
            let (_, committed) = hot_state.get_committed();
            if committed.next_version() >= target_next_version {
                break;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    #[test]
    fn test_deferred_merge_basic() {
        let state0 = State::new_empty(TEST_CONFIG);
        let hot_state = HotState::new(state0.clone(), TEST_CONFIG);

        let state1 = build_empty_descendant(&state0, &state0, 0);
        hot_state.enqueue_commit(state1);
        hot_state.wait_for_merge(1);

        let (_, committed) = hot_state.get_committed();
        assert_eq!(committed.next_version(), 1);
    }

    #[test]
    fn test_deferred_merge_with_lingering_reader() {
        let state0 = State::new_empty(TEST_CONFIG);
        let hot_state = HotState::new(state0.clone(), TEST_CONFIG);

        // 获取一个 view；该 reader 持有初始 view 的强引用。
        let (held_view, _) = hot_state.get_committed();

        // 连续入队两个 commit。
        let state1 = build_empty_descendant(&state0, &state0, 0);
        let state2 = build_empty_descendant(&state0, &state1, 1);
        hot_state.enqueue_commit(state1);
        hot_state.enqueue_commit(state2);

        // 等待 Committer 处理 commit，即完成 view swap。
        wait_for_committed_version(&hot_state, 2);

        // 给 Committer 时间尝试 `try_merge`；由于仍持有旧 view，应当失败。
        std::thread::sleep(Duration::from_millis(100));

        // 此时不应完成 merge。
        assert!(hot_state.merged_version.load(Ordering::Acquire) < 2);

        // 释放旧 view。
        drop(held_view);

        // 旧 view 释放后 merge 应继续推进。
        hot_state.wait_for_merge(2);
        assert_eq!(hot_state.merged_version.load(Ordering::Acquire), 2);
    }

    /// 回归测试：`try_merge()` 必须跟踪被 clean view 替换掉的 delta view。
    ///
    /// 如果不跟踪，持有该 delta view 的 reader 会对 Committer 不可见；后续 merge 可能把 DashMap
    /// 推进到该 view 的目标状态之后，污染 delta 未覆盖 key 的回退读取。
    ///
    /// 时间线（state 为空，因此 delta 是 no-op，但跟踪仍然重要）：
    ///
    /// ```text
    ///   r0 持有 V0_clean ──► 阻塞 S1 merge
    ///   S1 committed       ──► 发布 V1_delta
    ///   r1 获取 V1_delta
    ///   drop(r0)           ──► S1 merge 推进，try_merge 用 V1_clean 替换 V1_delta
    ///   S2 committed       ──► 发布 V2_delta
    ///   assert: S2 merge 被 r1 阻塞（必须跟踪 V1_delta）
    /// ```
    #[test]
    fn test_try_merge_tracks_replaced_view() {
        let state0 = State::new_empty(TEST_CONFIG);
        let hot_state = HotState::new(state0.clone(), TEST_CONFIG);

        // 持有初始 view（V0_clean）。这会在 S1 commit 时阻塞 merge，让 V1_delta 在
        // committed.view 中保留足够久以便测试获取。
        let (r0_view, _) = hot_state.get_committed();

        // commit S1。Committer 发布 V1_delta 并跟踪 Weak(V0_clean)；由于 r0_view 持有
        // V0_clean，merge 被延迟。
        let state1 = build_empty_descendant(&state0, &state0, 0);
        hot_state.enqueue_commit(state1.clone());
        wait_for_committed_version(&hot_state, 1);

        // 获取 V1_delta，也就是当前 committed.view 中的 delta view。
        let (r1_view, r1_state) = hot_state.get_committed();
        assert_eq!(r1_state.next_version(), 1);

        // 释放 r0_view，解除 S1 merge 阻塞。Committer 的 `try_merge()` 会：
        //   1. 把 delta S0->S1 应用到 DashMap（空 state 下为 no-op）
        //   2. 通过 `swap_view` 用干净的 V1_clean 替换 V1_delta
        //   3. `swap_view` 把 Weak(V1_delta) 放入 old_views
        drop(r0_view);
        hot_state.wait_for_merge(1);

        // commit S2。Committer 发布 V2_delta 并跟踪 Weak(V1_clean)。
        let state2 = build_empty_descendant(&state0, &state1, 1);
        hot_state.enqueue_commit(state2);
        wait_for_committed_version(&hot_state, 2);

        // 给 Committer 时间尝试对 S2 执行 `try_merge`。V1_delta 被 old_views 跟踪且 r1_view
        // 仍持有它，因此必须延迟 merge。
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            hot_state.merged_version.load(Ordering::Acquire) < 2,
            "DashMaps must not advance past S1 while a reader holds V1_delta"
        );

        // 释放 r1_view；此后 S2 merge 应继续推进。
        drop(r1_view);
        hot_state.wait_for_merge(2);
        assert_eq!(hot_state.merged_version.load(Ordering::Acquire), 2);
    }

    /// 回归测试：当 `merged_state` 落后于传入 `to_commit` 的 `base_layer` 时，committer 不能崩溃。
    ///
    /// 生产环境中，`State::update()` 会用 `base_layer = persisted_snapshot.layer()` 生成新的
    /// `MapLayer` shard。当旧 reader 阻止 `try_merge()` 推进 `merged_state`，同时
    /// `persisted_snapshot` 已经前进时，committer 的 `merged_state` 可能处在比
    /// `to_commit.base_layer` 更低的 layer。修复逻辑要求 committer 先等待 merge，再构造 delta。
    ///
    /// 时间线：
    /// ```text
    ///   r0 持有 V0_clean ──► 阻塞所有 merge（merged_state 停在 S0）
    ///   S1 committed (base_layer=0) ──► delta(S0->S1) 正常
    ///   S2 committed (base_layer=1) ──► 没有修复时 delta(S0->S2) 会崩溃
    ///   drop(r0) ──► 先推进 S1 merge，再正常处理 delta(S1->S2)
    /// ```
    #[test]
    fn test_commit_with_advanced_base_layer() {
        let state0 = State::new_empty(TEST_CONFIG);
        let hot_state = HotState::new(state0.clone(), TEST_CONFIG);

        // 持有 view 来阻塞所有 merge，使 merged_state 停在 S0。
        let (held_view, _) = hot_state.get_committed();

        // S1：用 root=S0 生成，因此 base_layer = S0.layer = 0，与位于 S0 的 merged_state 兼容。
        let state1 = build_empty_descendant(&state0, &state0, 0);
        hot_state.enqueue_commit(state1.clone());
        wait_for_committed_version(&hot_state, 1);

        // S2：用 root=S1 生成，模拟 persisted_snapshot 推进到 S1。这会得到
        // base_layer = S1.layer = 1，与仍在 S0（layer 0）的 merged_state 不兼容；没有修复时会 panic。
        let state2 = build_empty_descendant(&state1, &state1, 1);
        hot_state.enqueue_commit(state2);

        // 给 committer 时间取到 S2 并遇到不兼容的 merged_state；没有修复时这里会 panic。
        std::thread::sleep(Duration::from_millis(100));

        // 释放持有的 view，让 committer 先 merge S0->S1，再处理 S2。
        drop(held_view);

        hot_state.wait_for_merge(2);
        let (_, committed) = hot_state.get_committed();
        assert_eq!(committed.next_version(), 2);
    }

    #[test]
    fn test_rapid_commits_with_lingering_reader() {
        let state0 = State::new_empty(TEST_CONFIG);
        let hot_state = HotState::new(state0.clone(), TEST_CONFIG);

        // 获取一个 view。
        let (held_view, _) = hot_state.get_committed();

        // 快速入队多个 commit。
        let mut parent = state0.clone();
        for v in 0..5 {
            let child = build_empty_descendant(&state0, &parent, v);
            hot_state.enqueue_commit(child.clone());
            parent = child;
        }

        // 等待 committed version 推进到最后一个入队状态。
        wait_for_committed_version(&hot_state, 5);

        // 即使 merge 被延迟，`get_committed()` 也应返回最新 state。
        let (_, committed) = hot_state.get_committed();
        assert_eq!(committed.next_version(), 5);

        // 旧 view 仍被持有，因此 merge 被延迟。
        std::thread::sleep(Duration::from_millis(100));
        assert!(hot_state.merged_version.load(Ordering::Acquire) < 5);

        // 释放旧 view 后，merge 应继续推进。
        drop(held_view);
        hot_state.wait_for_merge(5);
        assert_eq!(hot_state.merged_version.load(Ordering::Acquire), 5);
    }
}
