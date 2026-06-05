// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub(in crate::pruner) mod generics;
pub(crate) mod leaked_stale_node_cleaner;
mod state_merkle_metadata_pruner;
pub(crate) mod state_merkle_pruner_manager;
mod state_merkle_shard_pruner;
#[cfg(test)]
mod test;

use crate::{
    metrics::{OTHER_TIMERS_SECONDS, PRUNER_VERSIONS},
    pruner::{
        db_pruner::DBPruner,
        state_merkle_pruner::{
            generics::StaleNodeIndexSchemaTrait,
            state_merkle_metadata_pruner::StateMerkleMetadataPruner,
            state_merkle_shard_pruner::StateMerkleShardPruner,
        },
    },
    state_merkle_db::StateMerkleDb,
};
use anyhow::anyhow;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_jellyfish_merkle::{node_type::NodeKey, StaleNodeIndex};
use aptos_logger::info;
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::{schema::KeyCodec, ReadOptions, DB};
use aptos_storage_interface::Result;
use aptos_types::transaction::{AtomicVersion, Version};
use rayon::prelude::*;
use std::{
    marker::PhantomData,
    sync::{atomic::Ordering, Arc},
};

/// 状态 Merkle 树裁剪器。
///
/// 该 pruner 通过 stale node index 删除过期 Jellyfish Merkle 节点。metadata pruner 负责扫描
/// metadata DB 中的 stale index 并记录整体 progress，分片 pruner 负责各 shard 中的实际节点删除。
/// 只有 metadata 和所有 shard 在同一目标范围内成功后，整体 progress 才会推进。
pub struct StateMerklePruner<S> {
    /// pruner 需要追到的目标版本。
    ///
    /// manager 更新、worker 读取和测试等待会并发访问；`SeqCst` 让目标与 progress 的观察保持
    /// 单一顺序，便于关闭和恢复判断，不负责 RocksDB 写入的正确性同步。
    target_version: AtomicVersion,
    /// 整体 progress，仅当某个版本范围在 metadata 和全部 shard 上完成后更新。
    ///
    /// `SeqCst` 用于线程间观察顺序；持久化进度仍由 metadata pruner 写入数据库来保证重启恢复。
    progress: AtomicVersion,

    /// 负责 metadata DB 中 stale index 和 pruner progress 的裁剪器。
    metadata_pruner: StateMerkleMetadataPruner<S>,
    // 仅在启用分片时非空；未分片布局的状态树节点全部在 metadata DB 路径处理。
    shard_pruners: Vec<StateMerkleShardPruner<S>>,

    _phantom: PhantomData<S>,
}

impl<S: StaleNodeIndexSchemaTrait> DBPruner for StateMerklePruner<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    fn name(&self) -> &'static str {
        S::name()
    }

    fn prune(&self, batch_size: usize) -> Result<Version> {
        // TODO(grao): 为不同 state merkle pruner 拆分指标，并使用 pruner name 作为 label。
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["state_merkle_pruner__prune"]);
        let mut progress = self.progress();
        let target_version = self.target_version();

        if progress >= target_version {
            return Ok(progress);
        }

        info!(
            name = S::name(),
            current_progress = progress,
            target_version = target_version,
            "Start pruning..."
        );

        while progress < target_version {
            if let Some(target_version_for_this_round) = self
                .metadata_pruner
                .maybe_prune_single_version(progress, target_version)?
            {
                self.prune_shards(progress, target_version_for_this_round, batch_size)?;
                progress = target_version_for_this_round;
                info!(name = S::name(), progress = progress);
                self.record_progress(target_version_for_this_round);
            } else {
                self.prune_shards(progress, target_version, batch_size)?;
                self.record_progress(target_version);
                break;
            }
        }

        info!(name = S::name(), progress = target_version, "Done pruning.");

        Ok(target_version)
    }

    fn progress(&self) -> Version {
        self.progress.load(Ordering::SeqCst)
    }

    fn set_target_version(&self, target_version: Version) {
        self.target_version.store(target_version, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&[S::name(), "target"])
            .set(target_version as i64);
    }

    fn target_version(&self) -> Version {
        self.target_version.load(Ordering::SeqCst)
    }

    fn record_progress(&self, progress: Version) {
        self.progress.store(progress, Ordering::SeqCst);
        PRUNER_VERSIONS
            .with_label_values(&[S::name(), "progress"])
            .set(progress as i64);
    }
}

impl<S: StaleNodeIndexSchemaTrait> StateMerklePruner<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    pub fn new(state_merkle_db: Arc<StateMerkleDb>) -> Result<Self> {
        info!(name = S::name(), "Initializing...");

        let metadata_pruner = StateMerkleMetadataPruner::new(state_merkle_db.metadata_db_arc());
        let metadata_progress = metadata_pruner.progress()?;

        info!(
            metadata_progress = metadata_progress,
            "Created {} metadata pruner, start catching up all shards.",
            S::name(),
        );

        let num_shards = state_merkle_db.num_shards();
        let mut shard_pruners = Vec::with_capacity(num_shards);
        for shard_id in 0..num_shards {
            shard_pruners.push(StateMerkleShardPruner::new(
                shard_id,
                state_merkle_db.db_shard_arc(shard_id),
                metadata_progress,
            )?);
        }

        let pruner = StateMerklePruner {
            target_version: AtomicVersion::new(metadata_progress),
            progress: AtomicVersion::new(metadata_progress),
            metadata_pruner,
            shard_pruners,
            _phantom: std::marker::PhantomData,
        };

        info!(
            name = pruner.name(),
            progress = metadata_progress,
            "Initialized."
        );

        Ok(pruner)
    }

    fn prune_shards(
        &self,
        current_progress: Version,
        target_version: Version,
        batch_size: usize,
    ) -> Result<()> {
        THREAD_MANAGER
            .get_background_pool()
            .install(|| {
                self.shard_pruners.par_iter().try_for_each(|shard_pruner| {
                    shard_pruner
                        .prune(current_progress, target_version, batch_size)
                        .map_err(|err| {
                            anyhow!(
                                "Failed to prune state merkle shard {}: {err}",
                                shard_pruner.shard_id(),
                            )
                        })
                })
            })
            .map_err(Into::into)
    }

    pub(in crate::pruner::state_merkle_pruner) fn get_stale_node_indices(
        state_merkle_db_shard: &DB,
        start_version: Version,
        target_version: Version,
        limit: usize,
    ) -> Result<(Vec<StaleNodeIndex>, Option<Version>)> {
        let mut indices = Vec::new();
        let mut read_opts = ReadOptions::default();
        read_opts.fill_cache(false);
        let mut iter = state_merkle_db_shard.iter_with_opts::<S>(read_opts)?;
        iter.seek(&StaleNodeIndex {
            stale_since_version: start_version,
            node_key: NodeKey::new_empty_path(0),
        })?;

        let mut next_version = None;
        while indices.len() < limit {
            if let Some((index, _)) = iter.next().transpose()? {
                next_version = Some(index.stale_since_version);
                if index.stale_since_version <= target_version {
                    indices.push(index);
                    continue;
                }
            }
            break;
        }

        Ok((indices, next_version))
    }
}
