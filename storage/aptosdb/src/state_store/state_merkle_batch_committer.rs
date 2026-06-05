// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件定义后台运行的 state merkle 批次落盘线程。
//!
//! 上游 `StateSnapshotCommitter` 已经完成 root hash 计算和批次构造；本线程按 hot state JMT、
//! cold/global JMT 的顺序写入 RocksDB，随后推进 pruner 目标并发布 `PersistedState`。发布顺序必须
//! 落在磁盘提交之后，否则 reader 可能看到尚未持久化的 root hash。

use crate::{
    metrics::{LATEST_SNAPSHOT_VERSION, OTHER_TIMERS_SECONDS},
    pruner::PrunerManager,
    schema::jellyfish_merkle_node::JellyfishMerkleNodeSchema,
    state_merkle_db::StateMerkleDb,
    state_store::{buffered_state::CommitMessage, persisted_state::PersistedState, StateDb},
};
use anyhow::{anyhow, ensure, Result};
use aptos_jellyfish_merkle::node_type::NodeKey;
use aptos_logger::{info, trace};
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::batch::RawBatch;
use aptos_storage_interface::state_store::{state::State, state_with_summary::StateWithSummary};
use aptos_types::transaction::Version;
use std::sync::{mpsc::Receiver, Arc};

pub(crate) struct StateMerkleCommit {
    /// 与本次 JMT 批次对应的 state snapshot，root hash 必须和批次落盘后的树根一致。
    pub snapshot: StateWithSummary,
    /// hot state JMT 的可选批次；未启用 hot state 时为空。
    pub hot_batch: Option<StateMerkleBatch>,
    /// global/cold state JMT 批次。
    pub cold_batch: StateMerkleBatch,
}

pub(crate) struct StateMerkleBatch {
    /// 顶层 JMT 节点所在 DB 的 raw batch。
    pub top_levels_batch: RawBatch,
    /// 各 shard JMT 节点所在 DB 的 raw batch，顺序与 shard id 对齐。
    pub batches_for_shards: Vec<RawBatch>,
}

pub(crate) struct StateMerkleBatchCommitter {
    state_db: Arc<StateDb>,
    state_merkle_batch_receiver: Receiver<CommitMessage<StateMerkleCommit>>,
    persisted_state: PersistedState,
}

impl StateMerkleBatchCommitter {
    pub fn new(
        state_db: Arc<StateDb>,
        state_merkle_batch_receiver: Receiver<CommitMessage<StateMerkleCommit>>,
        persisted_state: PersistedState,
    ) -> Self {
        Self {
            state_db,
            state_merkle_batch_receiver,
            persisted_state,
        }
    }

    pub fn run(self) {
        while let Ok(msg) = self.state_merkle_batch_receiver.recv() {
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["batch_committer_work"]);
            match msg {
                CommitMessage::Data(StateMerkleCommit {
                    snapshot,
                    hot_batch,
                    cold_batch,
                }) => {
                    let base_version = self.persisted_state.get_state_summary().version();
                    let current_version = snapshot
                        .version()
                        .expect("Current version should not be None");

                    // 先提交 hot JMT，再提交 global/cold JMT。二者都成功后才能推进 snapshot 指标、
                    // pruner 目标和内存 `PersistedState`，保持磁盘 root hash 与 reader 可见状态一致。
                    let _timer =
                        OTHER_TIMERS_SECONDS.timer_with(&["commit_jellyfish_merkle_nodes"]);
                    if let Some(hot_state_merkle_batch) = hot_batch {
                        self.commit(
                            self.state_db
                                .hot_state_merkle_db
                                .as_ref()
                                .expect("Hot state merkle db must exist."),
                            current_version,
                            hot_state_merkle_batch,
                        )
                        .expect("Hot state merkle nodes commit failed.");
                    }
                    self.commit(&self.state_db.state_merkle_db, current_version, cold_batch)
                        .expect("State merkle nodes commit failed.");

                    info!(
                        version = current_version,
                        base_version = base_version,
                        root_hash = snapshot.summary().root_hash(),
                        hot_root_hash = snapshot.summary().hot_root_hash(),
                        "State snapshot committed."
                    );
                    LATEST_SNAPSHOT_VERSION.set(current_version as i64);
                    // 只有 hot/cold JMT 都完成落盘后才推进 state merkle pruner。否则 stale node 可能
                    // 指向仍被旧 snapshot/proof 依赖的节点，重启后也无法通过完整 root 证明该裁剪边界。
                    if let Some(pruner) = &self.state_db.state_pruner.hot_state_merkle_pruner {
                        pruner.maybe_set_pruner_target_db_version(current_version);
                    }
                    if let Some(pruner) = &self.state_db.state_pruner.hot_epoch_snapshot_pruner {
                        pruner.maybe_set_pruner_target_db_version(current_version);
                    }
                    self.state_db
                        .state_pruner
                        .state_merkle_pruner
                        .maybe_set_pruner_target_db_version(current_version);
                    self.state_db
                        .state_pruner
                        .epoch_snapshot_pruner
                        .maybe_set_pruner_target_db_version(current_version);

                    self.check_usage_consistency(&snapshot).unwrap();

                    snapshot
                        .summary()
                        .global_state_summary
                        .log_generation("buffered_state_commit");
                    self.persisted_state.set(snapshot);
                },
                CommitMessage::Sync(finish_sender) => finish_sender.send(()).unwrap(),
                CommitMessage::Exit => {
                    break;
                },
            }
        }
        trace!("State merkle batch committing thread exit.")
    }

    fn commit(
        &self,
        db: &StateMerkleDb,
        current_version: Version,
        state_merkle_batch: StateMerkleBatch,
    ) -> Result<()> {
        let StateMerkleBatch {
            top_levels_batch,
            batches_for_shards,
        } = state_merkle_batch;
        db.commit(current_version, top_levels_batch, batches_for_shards)?;
        if let Some(lru_cache) = db.lru_cache() {
            // 新版本刚提交后，`VersionedNodeCache` 中超过窗口的版本可以降级到 LRU；这样保留近期
            // 批次的完整 map，同时给较旧路径查询留缓存命中机会。
            db.version_caches()
                .iter()
                .for_each(|(_, cache)| cache.maybe_evict_version(lru_cache));
        }
        Ok(())
    }

    fn check_usage_consistency(&self, state: &State) -> Result<()> {
        let version = state
            .version()
            .ok_or_else(|| anyhow!("Committing without version."))?;

        let usage_from_ledger_db = self.state_db.ledger_db.metadata_db().get_usage(version)?;
        let leaf_count_from_jmt = self
            .state_db
            .state_merkle_db
            .metadata_db()
            .get::<JellyfishMerkleNodeSchema>(&NodeKey::new_empty_path(version))?
            .ok_or_else(|| anyhow!("Root node missing at version {}", version))?
            .leaf_count();

        ensure!(
            usage_from_ledger_db.items() == leaf_count_from_jmt,
            "State item count inconsistent, {} from ledger db and {} from state tree.",
            usage_from_ledger_db.items(),
            leaf_count_from_jmt,
        );

        let usage_from_in_mem_state = state.usage();
        if !usage_from_in_mem_state.is_untracked() {
            ensure!(
                usage_from_in_mem_state == usage_from_ledger_db,
                "State storage usage info inconsistent. from smt: {:?}, from ledger_db: {:?}",
                usage_from_in_mem_state,
                usage_from_ledger_db,
            );
        }

        Ok(())
    }
}
