// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::{PRUNER_BATCH_SIZE, PRUNER_VERSIONS, PRUNER_WINDOW},
    pruner::{
        pruner_manager::PrunerManager, pruner_utils, pruner_worker::PrunerWorker,
        state_kv_pruner::StateKvPruner,
    },
    state_kv_db::StateKvDb,
};
use aptos_config::config::LedgerPrunerConfig;
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use std::sync::{atomic::Ordering, Arc};

/// `StateKvPruner` 的 manager。
///
/// 该 manager 与 ledger pruner 使用相同的窗口和批次策略，但目标数据是 state kv stale value。
/// 它只推进目标和最小可读版本，实际删除由后台 `PrunerWorker` 执行。
pub(crate) struct StateKvPrunerManager {
    /// state kv 数据库句柄，用于读取/写入 pruner progress。
    state_kv_db: Arc<StateKvDb>,
    /// 指标和日志使用的 pruner 名称，区分 hot/cold state kv。
    name: &'static str,
    /// state value 保留版本窗口。
    prune_window: Version,
    /// 后台 worker；为 `None` 表示配置未启用 state kv pruner。
    pruner_worker: Option<PrunerWorker>,
    /// 唤醒 state kv pruner 的理想版本批次大小。
    pruning_batch_size: usize,
    /// state kv 数据当前最小可读版本。
    ///
    /// 使用 `SeqCst` 让提交线程、读路径和测试以统一顺序观察边界推进；真实数据删除由 RocksDB
    /// batch 成功和持久化 progress 保证。
    min_readable_version: AtomicVersion,
}

impl PrunerManager for StateKvPrunerManager {
    type Pruner = StateKvPruner;

    fn is_pruner_enabled(&self) -> bool {
        self.pruner_worker.is_some()
    }

    fn get_prune_window(&self) -> Version {
        self.prune_window
    }

    fn get_min_readable_version(&self) -> Version {
        self.min_readable_version.load(Ordering::SeqCst)
    }

    /// 根据最新提交版本决定是否唤醒 state kv pruner。
    ///
    /// 只有积累了至少一个配置批次的待裁剪版本，且仍满足保留窗口时，才更新 worker 目标。
    fn maybe_set_pruner_target_db_version(&self, latest_version: Version) {
        let min_readable_version = self.get_min_readable_version();
        // 只有待裁剪版本数达到配置批次后才唤醒 state kv pruner，避免每个提交版本都触发后台任务。
        if self.is_pruner_enabled()
            && latest_version
                >= min_readable_version + self.pruning_batch_size as u64 + self.prune_window
        {
            self.set_pruner_target_db_version(latest_version);
        }
    }

    fn save_min_readable_version(&self, min_readable_version: Version) -> Result<()> {
        // fast sync/finalize 路径直接播种最小可读版本，不等待后台删除；重启后 state kv pruner
        // 会把持久化 progress 当作新的起点。
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&[self.name, "min_readable"])
            .set(min_readable_version as i64);

        self.state_kv_db.write_pruner_progress(min_readable_version)
    }

    #[cfg(test)]
    fn is_pruning_pending(&self) -> bool {
        self.pruner_worker
            .as_ref()
            .is_some_and(|w| w.is_pruning_pending())
    }

    #[cfg(test)]
    fn set_worker_target_version(&self, target_version: Version) {
        self.pruner_worker
            .as_ref()
            .unwrap()
            .set_target_db_version(target_version);
    }
}

impl StateKvPrunerManager {
    pub fn new(state_kv_db: Arc<StateKvDb>, state_kv_pruner_config: LedgerPrunerConfig) -> Self {
        let name = if state_kv_db.is_hot() {
            "hot_state_kv_pruner"
        } else {
            "state_kv_pruner"
        };

        let pruner_worker = if state_kv_pruner_config.enable {
            Some(Self::init_pruner(
                Arc::clone(&state_kv_db),
                state_kv_pruner_config,
            ))
        } else {
            None
        };

        let min_readable_version =
            pruner_utils::get_state_kv_pruner_progress(&state_kv_db).expect("Must succeed.");

        PRUNER_VERSIONS
            .with_label_values(&[name, "min_readable"])
            .set(min_readable_version as i64);

        Self {
            state_kv_db,
            name,
            prune_window: state_kv_pruner_config.prune_window,
            pruner_worker,
            pruning_batch_size: state_kv_pruner_config.batch_size,
            min_readable_version: AtomicVersion::new(min_readable_version),
        }
    }

    fn init_pruner(
        state_kv_db: Arc<StateKvDb>,
        state_kv_pruner_config: LedgerPrunerConfig,
    ) -> PrunerWorker {
        let is_hot = state_kv_db.is_hot();
        let pruner =
            Arc::new(StateKvPruner::new(state_kv_db).expect("Failed to create state kv pruner."));

        PRUNER_WINDOW
            .with_label_values(&[pruner.name])
            .set(state_kv_pruner_config.prune_window as i64);

        PRUNER_BATCH_SIZE
            .with_label_values(&[pruner.name])
            .set(state_kv_pruner_config.batch_size as i64);

        let worker_name = if is_hot { "hot_state_kv" } else { "state_kv" };
        PrunerWorker::new(pruner, state_kv_pruner_config.batch_size, worker_name)
    }

    fn set_pruner_target_db_version(&self, latest_version: Version) {
        assert!(self.pruner_worker.is_some());
        let min_readable_version = latest_version.saturating_sub(self.prune_window);
        // 读路径会先看到新的最小可读边界，worker 随后异步删除 stale value。这样不会把已经决定
        // 裁剪的历史版本继续暴露给状态读取或 proof 生成。
        self.min_readable_version
            .store(min_readable_version, Ordering::SeqCst);

        PRUNER_VERSIONS
            .with_label_values(&[self.name, "min_readable"])
            .set(min_readable_version as i64);

        self.pruner_worker
            .as_ref()
            .unwrap()
            .set_target_db_version(min_readable_version);
    }
}
