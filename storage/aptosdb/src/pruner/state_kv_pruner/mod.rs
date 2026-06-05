// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod state_kv_metadata_pruner;
pub(crate) mod state_kv_pruner_manager;
mod state_kv_shard_pruner;

use crate::{
    metrics::{OTHER_TIMERS_SECONDS, PRUNER_VERSIONS},
    pruner::{
        db_pruner::DBPruner,
        state_kv_pruner::{
            state_kv_metadata_pruner::StateKvMetadataPruner,
            state_kv_shard_pruner::StateKvShardPruner,
        },
    },
    state_kv_db::StateKvDb,
};
use anyhow::anyhow;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_logger::info;
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use rayon::prelude::*;
use std::{
    cmp::min,
    sync::{atomic::Ordering, Arc},
};

/// state kv 数据裁剪器。
///
/// 该 pruner 删除 stale state value 索引指向的旧状态值。metadata pruner 负责记录整体 progress，
/// shard pruner 负责各 RocksDB 分片内的实际删除；所有分片追平同一目标后，整体 progress 才推进。
pub(crate) struct StateKvPruner {
    /// pruner 需要追到的目标版本。
    ///
    /// manager 和 worker 并发访问该原子值；`SeqCst` 让目标推进与 progress 观察保持统一顺序，
    /// 便于关闭和测试等待判断，不用于同步 RocksDB 内部写入。
    target_version: AtomicVersion,
    /// 已完成裁剪的整体 progress。
    ///
    /// 只有 metadata 和全部 shard 删除成功后才推进；`SeqCst` 仅协调线程间可见顺序。
    progress: AtomicVersion,
    /// 指标和日志使用的 pruner 名称，区分 hot/cold state kv。
    name: &'static str,

    /// 记录 state kv pruner progress 的 metadata pruner。
    metadata_pruner: StateKvMetadataPruner,
    /// 每个 state kv shard 对应的实际数据删除器。
    shard_pruners: Vec<StateKvShardPruner>,
}

impl DBPruner for StateKvPruner {
    fn name(&self) -> &'static str {
        self.name
    }

    fn prune(&self, max_versions: usize) -> Result<Version> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&[&format!("{}__prune", self.name)]);

        let mut progress = self.progress();
        let target_version = self.target_version();

        while progress < target_version {
            let current_batch_target_version =
                min(progress + max_versions as Version, target_version);

            info!(
                progress = progress,
                target_version = current_batch_target_version,
                name = self.name,
                "Pruning state kv data."
            );
            self.metadata_pruner.prune(current_batch_target_version)?;

            THREAD_MANAGER.get_background_pool().install(|| {
                self.shard_pruners.par_iter().try_for_each(|shard_pruner| {
                    shard_pruner
                        .prune(progress, current_batch_target_version)
                        .map_err(|err| {
                            anyhow!(
                                "Failed to prune state kv shard {}: {err}",
                                shard_pruner.shard_id(),
                            )
                        })
                })
            })?;

            progress = current_batch_target_version;
            self.record_progress(progress);
            info!(
                progress = progress,
                name = self.name,
                "Pruning state kv data is done."
            );
        }

        Ok(target_version)
    }

    fn progress(&self) -> Version {
        self.progress.load(Ordering::SeqCst)
    }

    fn set_target_version(&self, target_version: Version) {
        self.target_version.store(target_version, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&[self.name, "target"])
            .set(target_version as i64);
    }

    fn target_version(&self) -> Version {
        self.target_version.load(Ordering::SeqCst)
    }

    fn record_progress(&self, progress: Version) {
        self.progress.store(progress, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&[self.name, "progress"])
            .set(progress as i64);
    }
}

impl StateKvPruner {
    pub fn new(state_kv_db: Arc<StateKvDb>) -> Result<Self> {
        let name = if state_kv_db.is_hot() {
            "hot_state_kv_pruner"
        } else {
            "state_kv_pruner"
        };
        info!(name = name, "Initializing...");

        let metadata_pruner = StateKvMetadataPruner::new(Arc::clone(&state_kv_db));

        let metadata_progress = metadata_pruner.progress()?;

        info!(
            metadata_progress = metadata_progress,
            name = name,
            "Created state kv metadata pruner, start catching up all shards."
        );

        let num_shards = state_kv_db.num_shards();
        let mut shard_pruners = Vec::with_capacity(num_shards);
        for shard_id in 0..num_shards {
            shard_pruners.push(StateKvShardPruner::new(
                shard_id,
                state_kv_db.db_shard_arc(shard_id),
                metadata_progress,
                state_kv_db.is_hot(),
            )?);
        }

        let pruner = StateKvPruner {
            target_version: AtomicVersion::new(metadata_progress),
            progress: AtomicVersion::new(metadata_progress),
            name,
            metadata_pruner,
            shard_pruners,
        };

        info!(
            name = pruner.name(),
            progress = metadata_progress,
            "Initialized."
        );

        Ok(pruner)
    }
}
