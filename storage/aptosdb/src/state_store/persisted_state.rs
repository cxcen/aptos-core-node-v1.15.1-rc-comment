// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{metrics::OTHER_TIMERS_SECONDS, state_store::hot_state::HotState};
use aptos_config::config::HotStateConfig;
use aptos_crypto::HashValue;
use aptos_infallible::Mutex;
use aptos_metrics_core::TimerHelper;
use aptos_scratchpad::SUBTREE_DROPPER;
use aptos_storage_interface::state_store::{
    state::State, state_summary::StateSummary, state_view::hot_state_view::HotStateView,
    state_with_summary::StateWithSummary,
};
use aptos_types::state_store::{state_slot::StateSlot, NUM_STATE_SHARDS};
use dashmap::DashMap;
use std::sync::Arc;

#[derive(Clone)]
pub struct PersistedState {
    hot_state: Arc<HotState>,
    summary: Arc<Mutex<StateSummary>>,
}

impl PersistedState {
    const MAX_PENDING_DROPS: usize = 8;

    pub fn new_empty(config: HotStateConfig) -> Self {
        let state = State::new_empty(config);
        let hot_state = Arc::new(HotState::new(state, config));
        let summary = Arc::new(Mutex::new(StateSummary::new_empty(config)));
        Self { hot_state, summary }
    }

    pub fn new_from_loaded(
        state: State,
        config: HotStateConfig,
        loaded_shards: [DashMap<HashValue, StateSlot>; NUM_STATE_SHARDS],
    ) -> Self {
        let hot_state = Arc::new(HotState::new_from_loaded(state, loaded_shards));
        let summary = Arc::new(Mutex::new(StateSummary::new_empty(config)));
        Self { hot_state, summary }
    }

    pub fn get_state_summary(&self) -> StateSummary {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["get_persisted_state_summary"]);

        // 背压放在读取侧，也就是执行侧。这样可以降低大量区块同时持有同一个旧 base SMT，
        // 导致后台 drop backlog 持续堆积的概率。
        SUBTREE_DROPPER.wait_for_backlog_drop(Self::MAX_PENDING_DROPS);

        self.summary.lock().clone()
    }

    #[cfg(test)]
    pub fn get_hot_state(&self) -> Arc<HotState> {
        Arc::clone(&self.hot_state)
    }

    pub fn get_state(&self) -> (Arc<dyn HotStateView>, State) {
        self.hot_state.get_committed()
    }

    pub fn set(&self, persisted: StateWithSummary) {
        let (state, summary) = persisted.into_inner();

        // 注意：必须先更新 summary，再提交 hot state。否则执行流水线可能基于较新的
        // persisted state 版本 v2 生成状态，但仍看到旧 summary 版本 v1。后续把更晚的
        // snapshot v3 与 persisted snapshot v1 的差异提交到 JMT 时，状态链只保留到 v2，
        // 无法再计算 v1 -> v3 的差异，代码会 panic。
        *self.summary.lock() = summary;

        self.hot_state.enqueue_commit(state);
    }

    // 注意：只能在没有排队中的异步 commit 时使用，否则会绕过正常的 persisted/hot state 顺序。
    pub fn hack_reset(&self, state_with_summary: StateWithSummary) {
        let (state, summary) = state_with_summary.into_inner();
        *self.summary.lock() = summary;
        self.hot_state.hack_reset(state);
    }
}
