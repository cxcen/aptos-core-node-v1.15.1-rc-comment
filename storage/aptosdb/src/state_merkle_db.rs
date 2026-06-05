// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    db_options::gen_state_merkle_cfds,
    lru_node_cache::LruNodeCache,
    metrics::{NODE_CACHE_SECONDS, OTHER_TIMERS_SECONDS},
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        jellyfish_merkle_node::JellyfishMerkleNodeSchema,
        stale_node_index::StaleNodeIndexSchema,
        stale_node_index_cross_epoch::StaleNodeIndexCrossEpochSchema,
    },
    utils::truncation_helper::{get_state_merkle_commit_progress, truncate_state_merkle_db_shards},
    versioned_node_cache::VersionedNodeCache,
};
use aptos_config::config::{RocksdbConfig, StorageDirPaths};
use aptos_crypto::HashValue;
use aptos_experimental_runtimes::thread_manager::THREAD_MANAGER;
use aptos_jellyfish_merkle::{
    node_type::NodeKey, JellyfishMerkleTree, TreeReader, TreeUpdateBatch, TreeWriter,
};
use aptos_logger::prelude::*;
use aptos_metrics_core::TimerHelper;
use aptos_rocksdb_options::gen_rocksdb_options;
use aptos_schemadb::{
    batch::{IntoRawBatch, RawBatch, SchemaBatch, WriteBatch},
    Cache, Env, DB,
};
#[cfg(test)]
use aptos_scratchpad::get_state_shard_id;
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::{
    nibble::{nibble_path::NibblePath, ROOT_NIBBLE_HEIGHT},
    proof::{SparseMerkleProofExt, SparseMerkleRangeProof},
    state_store::{state_key::StateKey, NUM_STATE_SHARDS},
    transaction::Version,
};
use rayon::prelude::*;
use std::{
    collections::HashMap,
    num::NonZeroUsize,
    path::{Path, PathBuf},
    sync::Arc,
    time::Instant,
};

fn db_folder_name(is_hot: bool) -> &'static str {
    if is_hot {
        "hot_state_merkle_db"
    } else {
        "state_merkle_db"
    }
}

fn metadata_db_name(is_hot: bool) -> &'static str {
    if is_hot {
        "hot_state_merkle_metadata_db"
    } else {
        "state_merkle_metadata_db"
    }
}

pub(crate) type LeafNode = aptos_jellyfish_merkle::node_type::LeafNode<StateKey>;
pub(crate) type Node = aptos_jellyfish_merkle::node_type::Node<StateKey>;
type NodeBatch = aptos_jellyfish_merkle::NodeBatch<StateKey>;

/// state merkle JMT 的物理存储封装。
///
/// 顶层节点和 metadata 存在 `state_merkle_metadata_db`，较低层节点按 state shard 分散到
/// `state_merkle_db_shards`。提交时 shard 数据可并行写入，但 top level metadata 必须在最后写入，
/// 这样重启恢复可以通过 progress metadata 判断哪些版本完整可用。
#[derive(Debug)]
pub struct StateMerkleDb {
    // 保存 metadata 和非分片的顶层 JMT 节点。
    state_merkle_metadata_db: Arc<DB>,
    // 保存分片后的 JMT 节点；每个 shard 独立 RocksDB，便于并行写入和裁剪。
    state_merkle_db_shards: [Arc<DB>; NUM_STATE_SHARDS],
    // `shard_id -> cache`；`None` 代表顶层非分片节点缓存。
    version_caches: HashMap<Option<usize>, VersionedNodeCache>,
    // `None` 表示未启用 LRU node cache。
    lru_cache: Option<LruNodeCache>,
    is_hot: bool,
}

impl StateMerkleDb {
    pub(crate) fn is_hot(&self) -> bool {
        self.is_hot
    }

    fn db_tag(&self) -> &'static str {
        if self.is_hot {
            "hot"
        } else {
            "cold"
        }
    }

    pub(crate) fn new(
        db_paths: &StorageDirPaths,
        state_merkle_db_config: RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        // TODO(grao): 当前用 0 同时禁用 version cache 和 LRU cache，这个约定不够清晰，需要重访。
        max_nodes_per_lru_cache_shard: usize,
        is_hot: bool,
        delete_on_restart: bool,
    ) -> Result<Self> {
        assert!(
            !delete_on_restart || is_hot,
            "Only hot state can be cleared on restart"
        );

        let mut version_caches = HashMap::with_capacity(NUM_STATE_SHARDS + 1);
        version_caches.insert(None, VersionedNodeCache::new());
        for i in 0..NUM_STATE_SHARDS {
            version_caches.insert(Some(i), VersionedNodeCache::new());
        }
        let lru_cache = NonZeroUsize::new(max_nodes_per_lru_cache_shard).map(LruNodeCache::new);

        Self::open(
            db_paths,
            state_merkle_db_config,
            env,
            block_cache,
            readonly,
            version_caches,
            lru_cache,
            is_hot,
            delete_on_restart,
        )
    }

    pub(crate) fn commit(
        &self,
        version: Version,
        top_levels_batch: impl IntoRawBatch,
        batches_for_shards: Vec<impl IntoRawBatch + Send>,
    ) -> Result<()> {
        ensure!(
            batches_for_shards.len() == NUM_STATE_SHARDS,
            "Shard count mismatch."
        );
        // 先并行写 shard，再写顶层 root/progress。这样重启时如果只看到 shard 的部分节点，
        // `get_state_snapshot_version_before` 不会把缺少顶层 root 的版本当成完整 snapshot。
        THREAD_MANAGER.get_io_pool().install(|| {
            batches_for_shards
                .into_par_iter()
                .enumerate()
                .for_each(|(shard_id, batch)| {
                    self.db_shard(shard_id)
                        .write_schemas(batch)
                        .unwrap_or_else(|err| {
                            panic!("Failed to commit state merkle shard {shard_id}: {err}")
                        });
                })
        });

        self.commit_top_levels(version, top_levels_batch)
    }

    /// 写入 JMT node 数据，但不写入任何 commit progress metadata。
    ///
    /// 仅供 fast-sync / state snapshot restore 期间的 `TreeWriter::write_node_batch` 使用。此时
    /// 调用方写入的是只包含 JMT node 的原始 `NodeBatch`，恢复进度由外部 restore 框架记录，
    /// 不应混入 `StateMerkleCommitProgress` / `StateMerkleShardCommitProgress`。
    ///
    /// 与并行写 shard 的 [`Self::commit`] 不同，本函数按 shard 0 到 shard N-1 顺序写入。
    /// JMT restore 按 key hash 从左到右处理，每次 `write_node_batch` 覆盖连续 shard 范围；
    /// 顺序写入保证崩溃时已完整提交的 shard 构成前缀，恢复时可直接确定一致的续传点。
    pub(crate) fn commit_no_progress(
        &self,
        top_level_batch: SchemaBatch,
        batches_for_shards: Vec<SchemaBatch>,
    ) -> Result<()> {
        ensure!(
            batches_for_shards.len() == NUM_STATE_SHARDS,
            "Shard count mismatch."
        );
        let mut batches = batches_for_shards.into_iter();
        for shard_id in 0..NUM_STATE_SHARDS {
            let state_merkle_batch = batches.next().unwrap();
            self.state_merkle_db_shards[shard_id].write_schemas(state_merkle_batch)?;
        }

        self.state_merkle_metadata_db.write_schemas(top_level_batch)
    }

    pub(crate) fn create_checkpoint(
        db_root_path: impl AsRef<Path>,
        cp_root_path: impl AsRef<Path>,
        is_hot: bool,
    ) -> Result<()> {
        // TODO(grao): 支持 checkpoint 路径覆盖，而不是直接从 root path 推导。
        let state_merkle_db = Self::new(
            &StorageDirPaths::from_path(db_root_path),
            RocksdbConfig::default(),
            /*env=*/ None,
            /*block_cache=*/ None,
            /*readonly=*/ false,
            /*max_nodes_per_lru_cache_shard=*/ 0,
            is_hot,
            /* delete_on_restart = */ false,
        )?;
        let cp_state_merkle_db_path = cp_root_path.as_ref().join(db_folder_name(is_hot));

        info!("Creating state_merkle_db checkpoint at: {cp_state_merkle_db_path:?}");

        std::fs::remove_dir_all(&cp_state_merkle_db_path).unwrap_or(());
        std::fs::create_dir_all(&cp_state_merkle_db_path).unwrap_or(());

        state_merkle_db
            .metadata_db()
            .create_checkpoint(Self::metadata_db_path(cp_root_path.as_ref(), is_hot))?;

        for shard_id in 0..NUM_STATE_SHARDS {
            state_merkle_db
                .db_shard(shard_id)
                .create_checkpoint(Self::db_shard_path(cp_root_path.as_ref(), shard_id, is_hot))?;
        }

        Ok(())
    }

    pub(crate) fn metadata_db(&self) -> &DB {
        &self.state_merkle_metadata_db
    }

    pub(crate) fn metadata_db_arc(&self) -> Arc<DB> {
        Arc::clone(&self.state_merkle_metadata_db)
    }

    pub(crate) fn db_shard(&self, shard_id: usize) -> &DB {
        &self.state_merkle_db_shards[shard_id]
    }

    pub(crate) fn db_shard_arc(&self, shard_id: usize) -> Arc<DB> {
        Arc::clone(&self.state_merkle_db_shards[shard_id])
    }

    pub(crate) fn db(&self, shard_id: Option<usize>) -> &DB {
        if let Some(shard_id) = shard_id {
            self.db_shard(shard_id)
        } else {
            self.metadata_db()
        }
    }

    pub(crate) fn commit_top_levels(
        &self,
        version: Version,
        batch: impl IntoRawBatch,
    ) -> Result<()> {
        // 顶层 batch 通常包含 root node 和 StateMerkleCommitProgress；它是该 snapshot 版本可读的
        // 最后落盘标记，必须在所有 shard batch 成功后写入。
        info!(version = version, "Committing StateMerkleDb.");
        self.state_merkle_metadata_db.write_schemas(batch)
    }

    pub fn get_with_proof_ext(
        &self,
        key: &HashValue,
        version: Version,
        root_depth: usize,
    ) -> Result<(
        Option<(HashValue, (StateKey, Version))>,
        SparseMerkleProofExt,
    )> {
        JellyfishMerkleTree::new(self).get_with_proof_ext(key, version, root_depth)
    }

    pub fn get_range_proof(
        &self,
        rightmost_key: HashValue,
        version: Version,
    ) -> Result<SparseMerkleRangeProof> {
        JellyfishMerkleTree::new(self).get_range_proof(rightmost_key, version)
    }

    pub fn get_root_hash(&self, version: Version) -> Result<HashValue> {
        JellyfishMerkleTree::new(self).get_root_hash(version)
    }

    pub fn get_leaf_count(&self, version: Version) -> Result<usize> {
        JellyfishMerkleTree::new(self).get_leaf_count(version)
    }

    pub fn batch_put_value_set_for_shard(
        &self,
        shard_id: usize,
        value_set: Vec<(HashValue, Option<&(HashValue, StateKey)>)>,
        node_hashes: Option<&HashMap<NibblePath, HashValue>>,
        persisted_version: Option<Version>,
        version: Version,
    ) -> Result<(Node, TreeUpdateBatch<StateKey>)> {
        JellyfishMerkleTree::new(self).batch_put_value_set_for_shard(
            shard_id as u8,
            value_set,
            node_hashes,
            persisted_version,
            version,
        )
    }

    pub fn get_state_snapshot_version_before(
        &self,
        next_version: Version,
    ) -> Result<Option<Version>> {
        if next_version > 0 {
            let max_possible_version = next_version - 1;
            let mut iter = self.metadata_db().rev_iter::<JellyfishMerkleNodeSchema>()?;
            iter.seek_for_prev(&NodeKey::new_empty_path(max_possible_version))?;
            if let Some((key, _node)) = iter.next().transpose()? {
                let version = key.version();
                if self
                    .metadata_db()
                    .get::<JellyfishMerkleNodeSchema>(&NodeKey::new_empty_path(version))?
                    .is_some()
                {
                    return Ok(Some(version));
                }
                // state merkle commit 被拆成多个 batch，可能已经看到某版本节点但 root 尚未提交。
                // 此时必须继续向前找上一个完整 root，避免把部分提交版本当作 snapshot。
                return self.get_state_snapshot_version_before(version);
            }
        }
        // genesis 之前没有可用版本。
        Ok(None)
    }

    pub(crate) fn create_jmt_commit_batch_for_shard(
        &self,
        version: Version,
        shard_id: Option<usize>,
        tree_update_batch: &TreeUpdateBatch<StateKey>,
        previous_epoch_ending_version: Option<Version>,
    ) -> Result<RawBatch> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&[&format!(
            "{}__create_jmt_commit_batch_for_shard",
            self.db_tag()
        )]);

        let mut batch = self.db(shard_id).new_native_batch();

        let node_batch = tree_update_batch
            .node_batch
            .iter()
            .flatten()
            .collect::<Vec<_>>();
        node_batch.iter().try_for_each(|(node_key, node)| {
            ensure!(node_key.get_shard_id() == shard_id, "shard_id mismatch");
            batch.put::<JellyfishMerkleNodeSchema>(node_key, node)
        })?;

        let stale_node_index_batch = tree_update_batch
            .stale_node_index_batch
            .iter()
            .flatten()
            .collect::<Vec<_>>();
        stale_node_index_batch.iter().try_for_each(|row| {
            ensure!(row.node_key.get_shard_id() == shard_id, "shard_id mismatch");
            if previous_epoch_ending_version.is_some()
                && row.node_key.version() <= previous_epoch_ending_version.unwrap()
            {
                batch.put::<StaleNodeIndexCrossEpochSchema>(row, &())
            } else {
                // 普通 stale node 由 state merkle pruner 按窗口处理。
                batch.put::<StaleNodeIndexSchema>(row, &())
            }
        })?;

        Self::put_progress(Some(version), shard_id, &mut batch)?;

        batch.into_raw_batch(self.db(shard_id))
    }

    pub(crate) fn put_progress(
        version: Option<Version>,
        shard_id: Option<usize>,
        batch: &mut impl WriteBatch,
    ) -> Result<()> {
        let key = if let Some(shard_id) = shard_id {
            DbMetadataKey::StateMerkleShardCommitProgress(shard_id)
        } else {
            DbMetadataKey::StateMerkleCommitProgress
        };

        if let Some(version) = version {
            batch.put::<DbMetadataSchema>(&key, &DbMetadataValue::Version(version))
        } else {
            batch.delete::<DbMetadataSchema>(&key)
        }
    }

    // 测试辅助：接受所有 shard 的 KV 更新，再拆分成 shard batch。
    #[cfg(test)]
    pub fn merklize_value_set(
        &self,
        value_set: Vec<(HashValue, Option<&(HashValue, StateKey)>)>,
        version: Version,
        base_version: Option<Version>,
        previous_epoch_ending_version: Option<Version>,
    ) -> Result<(RawBatch, Vec<RawBatch>, HashValue)> {
        let mut sharded_value_set: Vec<Vec<(HashValue, Option<&(HashValue, StateKey)>)>> =
            Vec::new();
        sharded_value_set.resize(NUM_STATE_SHARDS, Default::default());
        value_set.into_iter().for_each(|(k, v)| {
            sharded_value_set[get_state_shard_id(&k) as usize].push((k, v));
        });

        let (shard_root_nodes, sharded_batches) = (0..16)
            .map(|shard_id| {
                self.merklize_value_set_for_shard(
                    shard_id,
                    sharded_value_set[shard_id].clone(),
                    /*node_hashes=*/ None,
                    version,
                    base_version,
                    base_version,
                    previous_epoch_ending_version,
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
            .into_iter()
            .unzip();

        let (root_hash, _leaf_count, top_levels_batch) = self.calculate_top_levels(
            shard_root_nodes,
            version,
            base_version,
            previous_epoch_ending_version,
        )?;

        Ok((top_levels_batch, sharded_batches, root_hash))
    }

    /// 计算单个 shard 内 JMT 节点的 DB 更新。
    ///
    /// 当前实现假定总 shard 数为 16；调用方必须传入与该 shard 对应的 value set。
    pub fn merklize_value_set_for_shard(
        &self,
        shard_id: usize,
        value_set: Vec<(HashValue, Option<&(HashValue, StateKey)>)>,
        node_hashes: Option<&HashMap<NibblePath, HashValue>>,
        version: Version,
        base_version: Option<Version>,
        shard_persisted_version: Option<Version>,
        previous_epoch_ending_version: Option<Version>,
    ) -> Result<(Node, RawBatch)> {
        if let Some(shard_persisted_version) = shard_persisted_version {
            assert!(shard_persisted_version <= base_version.expect("Must have base version."));
        }

        let (shard_root_node, tree_update_batch) = {
            let _timer =
                OTHER_TIMERS_SECONDS.timer_with(&[&format!("{}__jmt_update", self.db_tag())]);

            self.batch_put_value_set_for_shard(
                shard_id,
                value_set,
                node_hashes,
                shard_persisted_version,
                version,
            )
        }?;

        if self.cache_enabled() {
            self.version_caches
                .get(&Some(shard_id))
                .unwrap()
                .add_version(
                    version,
                    tree_update_batch
                        .node_batch
                        .iter()
                        .flatten()
                        .cloned()
                        .collect(),
                );
        }

        let batch = self.create_jmt_commit_batch_for_shard(
            version,
            Some(shard_id),
            &tree_update_batch,
            previous_epoch_ending_version,
        )?;

        Ok((shard_root_node, batch))
    }

    /// 计算非分片顶层 JMT 节点的 DB 更新。
    ///
    /// 当前实现假定底层有 16 个 shard root；这些 root 会组合成最终全局 state root。
    pub fn calculate_top_levels(
        &self,
        shard_root_nodes: Vec<Node>,
        version: Version,
        base_version: Option<Version>,
        previous_epoch_ending_version: Option<Version>,
    ) -> Result<(HashValue, usize, RawBatch)> {
        assert!(shard_root_nodes.len() == 16);

        let (root_hash, leaf_count, tree_update_batch) = JellyfishMerkleTree::new(self)
            .put_top_levels_nodes(shard_root_nodes, base_version, version)?;

        if self.cache_enabled() {
            self.version_caches.get(&None).unwrap().add_version(
                version,
                tree_update_batch
                    .node_batch
                    .iter()
                    .flatten()
                    .cloned()
                    .collect(),
            );
        }

        let batch = self.create_jmt_commit_batch_for_shard(
            version,
            None,
            &tree_update_batch,
            previous_epoch_ending_version,
        )?;

        Ok((root_hash, leaf_count, batch.into_raw_batch(self.db(None))?))
    }

    pub(crate) fn get_shard_persisted_versions(
        &self,
        root_persisted_version: Option<Version>,
    ) -> Result<[Option<Version>; NUM_STATE_SHARDS]> {
        JellyfishMerkleTree::new(self).get_shard_persisted_versions(root_persisted_version)
    }

    pub(crate) fn cache_enabled(&self) -> bool {
        self.lru_cache.is_some()
    }

    pub(crate) fn version_caches(&self) -> &HashMap<Option<usize>, VersionedNodeCache> {
        &self.version_caches
    }

    pub(crate) fn lru_cache(&self) -> Option<&LruNodeCache> {
        self.lru_cache.as_ref()
    }

    pub(crate) fn write_pruner_progress(
        &self,
        progress_key: &DbMetadataKey,
        version: Version,
    ) -> Result<()> {
        self.state_merkle_metadata_db
            .put::<DbMetadataSchema>(progress_key, &DbMetadataValue::Version(version))
    }

    pub(crate) fn num_shards(&self) -> usize {
        NUM_STATE_SHARDS
    }

    fn db_by_key(&self, node_key: &NodeKey) -> &DB {
        if let Some(shard_id) = node_key.get_shard_id() {
            self.db_shard(shard_id)
        } else {
            self.metadata_db()
        }
    }

    fn open(
        db_paths: &StorageDirPaths,
        state_merkle_db_config: RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        version_caches: HashMap<Option<usize>, VersionedNodeCache>,
        lru_cache: Option<LruNodeCache>,
        is_hot: bool,
        delete_on_restart: bool,
    ) -> Result<Self> {
        let state_merkle_metadata_db_path = Self::metadata_db_path(
            if is_hot {
                db_paths.hot_state_merkle_db_metadata_root_path()
            } else {
                db_paths.state_merkle_db_metadata_root_path()
            },
            is_hot,
        );

        let state_merkle_metadata_db = Arc::new(Self::open_db(
            state_merkle_metadata_db_path.clone(),
            metadata_db_name(is_hot),
            &state_merkle_db_config,
            env,
            block_cache,
            readonly,
            delete_on_restart,
        )?);

        info!(
            state_merkle_metadata_db_path = state_merkle_metadata_db_path,
            "Opened state merkle metadata db!"
        );

        let state_merkle_db_shards = (0..NUM_STATE_SHARDS)
            .into_par_iter()
            .map(|shard_id| {
                let shard_root_path = if is_hot {
                    db_paths.hot_state_merkle_db_shard_root_path(shard_id)
                } else {
                    db_paths.state_merkle_db_shard_root_path(shard_id)
                };
                let db = Self::open_shard(
                    shard_root_path,
                    shard_id,
                    &state_merkle_db_config,
                    env,
                    block_cache,
                    readonly,
                    is_hot,
                    delete_on_restart,
                )
                .unwrap_or_else(|e| {
                    panic!("Failed to open state merkle db shard {shard_id}: {e:?}.")
                });
                Arc::new(db)
            })
            .collect::<Vec<_>>()
            .try_into()
            .unwrap();

        let state_merkle_db = Self {
            state_merkle_metadata_db,
            state_merkle_db_shards,
            version_caches,
            lru_cache,
            is_hot,
        };

        if !readonly {
            if let Some(overall_state_merkle_commit_progress) =
                get_state_merkle_commit_progress(&state_merkle_db)?
            {
                // 以顶层 StateMerkleCommitProgress 为完整 snapshot 边界，清理各 shard 中可能已经写入、
                // 但顶层 root 尚未确认的更晚节点和 stale index。
                truncate_state_merkle_db_shards(
                    &state_merkle_db,
                    overall_state_merkle_commit_progress,
                )?;
            }
        }

        Ok(state_merkle_db)
    }

    fn open_shard<P: AsRef<Path>>(
        db_root_path: P,
        shard_id: usize,
        state_merkle_db_config: &RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        is_hot: bool,
        delete_on_restart: bool,
    ) -> Result<DB> {
        let db_name = if is_hot {
            format!("hot_state_merkle_db_shard_{}", shard_id)
        } else {
            format!("state_merkle_db_shard_{}", shard_id)
        };
        Self::open_db(
            Self::db_shard_path(db_root_path, shard_id, is_hot),
            &db_name,
            state_merkle_db_config,
            env,
            block_cache,
            readonly,
            delete_on_restart,
        )
    }

    fn open_db(
        path: PathBuf,
        name: &str,
        state_merkle_db_config: &RocksdbConfig,
        env: Option<&Env>,
        block_cache: Option<&Cache>,
        readonly: bool,
        delete_on_restart: bool,
    ) -> Result<DB> {
        if delete_on_restart {
            ensure!(!readonly, "Should not reset DB in read-only mode.");
            info!("delete_on_restart is true. Removing {path:?} entirely.");
            std::fs::remove_dir_all(&path).unwrap_or(());
        }

        Ok(if readonly {
            DB::open_cf_readonly(
                gen_rocksdb_options(state_merkle_db_config, env, true),
                path,
                name,
                gen_state_merkle_cfds(state_merkle_db_config, block_cache),
            )?
        } else {
            DB::open_cf(
                gen_rocksdb_options(state_merkle_db_config, env, false),
                path,
                name,
                gen_state_merkle_cfds(state_merkle_db_config, block_cache),
            )?
        })
    }

    fn db_shard_path<P: AsRef<Path>>(db_root_path: P, shard_id: usize, is_hot: bool) -> PathBuf {
        let shard_sub_path = format!("shard_{}", shard_id);
        db_root_path
            .as_ref()
            .join(db_folder_name(is_hot))
            .join(Path::new(&shard_sub_path))
    }

    fn metadata_db_path<P: AsRef<Path>>(db_root_path: P, is_hot: bool) -> PathBuf {
        db_root_path
            .as_ref()
            .join(db_folder_name(is_hot))
            .join("metadata")
    }

    /// 通过扫描整个 DB 查找最右侧 leaf。
    #[cfg(test)]
    pub fn get_rightmost_leaf_naive(
        &self,
        version: Version,
    ) -> Result<Option<(NodeKey, LeafNode)>> {
        let mut ret = None;

        // 朴素地扫描所有 shard，仅用于测试校验优化实现。
        let shards = 0..self.num_shards();
        let start_num_of_nibbles = 1;
        for shard_id in shards.rev() {
            let shard_db = self.state_merkle_db_shards[shard_id].clone();
            let mut shard_iter = shard_db.iter::<JellyfishMerkleNodeSchema>()?;
            // shard DB 只包含 nibble 数大于等于 1 的节点。
            shard_iter.seek(&(version, start_num_of_nibbles)).unwrap();

            while let Some((node_key, node)) = shard_iter.next().transpose()? {
                if let Node::Leaf(leaf_node) = node {
                    if node_key.version() != version {
                        break;
                    }
                    match ret {
                        None => ret = Some((node_key, leaf_node)),
                        Some(ref other) => {
                            if leaf_node.account_key() > other.1.account_key() {
                                ret = Some((node_key, leaf_node));
                            }
                        },
                    }
                }
            }
        }

        Ok(ret)
    }

    fn get_rightmost_leaf_in_single_shard(
        &self,
        version: Version,
        shard_id: usize,
    ) -> Result<Option<(NodeKey, LeafNode)>> {
        assert!(
            shard_id < NUM_STATE_SHARDS,
            "Invalid shard_id: {}",
            shard_id
        );
        let shard_db = self.state_merkle_db_shards[shard_id].clone();
        // DB 中 key/value 编码如下：
        //
        // | <-------------- key --------------> | <- value -> |
        // | version | num_nibbles | nibble_path |    node     |
        //
        // 在固定 version 下，每个 `num_nibbles` 对应一段相同长度的 nibble path。若最右 leaf `R`
        // 位于该段中，它必然是该段末尾；否则假设 `R` 在中间，并把段末尾节点记为 `X`：
        // 1. 若 `X` 是 leaf，则 `X.account_key() > R.account_key()`，因为 nibble path 是账户 key
        //    前缀，因此 `R` 不可能是最右 leaf。
        // 2. 若 `X` 是 internal node，则它在 `R` 右侧，其所有子节点账户 key 都大于 `R.account_key()`，
        //    因此 `R` 同样不是最右 leaf。
        //
        // `num_nibbles` 只在 `0..=ROOT_NIBBLE_HEIGHT` 范围内，因此只需检查每段末尾节点，
        // 再从这些候选中选出账户 key 最大的 leaf。
        let mut ret = None;

        for num_nibbles in 0..=ROOT_NIBBLE_HEIGHT {
            let mut iter = shard_db.iter::<JellyfishMerkleNodeSchema>()?;
            // 除 root 外 nibble path 总是非空；若用空 nibble path 作为 seek key，迭代器会落到
            // 前一个范围的末尾，因此这里用下一个 nibble 长度构造 seek 边界。
            let seek_key = (version, (num_nibbles + 1) as u8);
            iter.seek_for_prev(&seek_key)?;

            if let Some((node_key, node)) = iter.next().transpose()? {
                if node_key.version() != version {
                    continue;
                }
                if let Node::Leaf(leaf_node) = node {
                    match ret {
                        None => ret = Some((node_key, leaf_node)),
                        Some(ref other) => {
                            if leaf_node.account_key() > other.1.account_key() {
                                ret = Some((node_key, leaf_node));
                            }
                        },
                    }
                }
            }
        }
        Ok(ret)
    }
}

impl TreeReader<StateKey> for StateMerkleDb {
    fn get_node_option(&self, node_key: &NodeKey, tag: &str) -> Result<Option<Node>> {
        let start_time = Instant::now();
        if !self.cache_enabled() {
            let node_opt = self
                .db_by_key(node_key)
                .get::<JellyfishMerkleNodeSchema>(node_key)?;
            NODE_CACHE_SECONDS.observe_with(
                &[tag, "cache_disabled", self.db_tag()],
                start_time.elapsed().as_secs_f64(),
            );
            return Ok(node_opt);
        }
        if let Some(node_cache) = self
            .version_caches
            .get(&node_key.get_shard_id())
            .unwrap()
            .get_version(node_key.version())
        {
            let node = node_cache.get(node_key).cloned();
            NODE_CACHE_SECONDS.observe_with(
                &[tag, "versioned_cache_hit", self.db_tag()],
                start_time.elapsed().as_secs_f64(),
            );
            return Ok(node);
        }

        if let Some(lru_cache) = &self.lru_cache {
            if let Some(node) = lru_cache.get(node_key) {
                NODE_CACHE_SECONDS.observe_with(
                    &[tag, "lru_cache_hit", self.db_tag()],
                    start_time.elapsed().as_secs_f64(),
                );
                return Ok(Some(node));
            }
        }

        let node_opt = self
            .db_by_key(node_key)
            .get::<JellyfishMerkleNodeSchema>(node_key)?;
        if let Some(lru_cache) = &self.lru_cache {
            if let Some(node) = &node_opt {
                lru_cache.put(node_key.clone(), node.clone());
            }
        }
        NODE_CACHE_SECONDS.observe_with(
            &[tag, "cache_miss", self.db_tag()],
            start_time.elapsed().as_secs_f64(),
        );
        Ok(node_opt)
    }

    fn get_rightmost_leaf(&self, version: Version) -> Result<Option<(NodeKey, LeafNode)>> {
        let ret = None;
        let shards = 0..NUM_STATE_SHARDS;

        // 从右向左扫描 shard，找到的第一个 leaf 就是全局最右 leaf。
        for shard_id in shards.rev() {
            if let Some((node_key, leaf_node)) =
                self.get_rightmost_leaf_in_single_shard(version, shard_id)?
            {
                return Ok(Some((node_key, leaf_node)));
            }
        }

        Ok(ret)
    }
}

impl TreeWriter<StateKey> for StateMerkleDb {
    fn write_node_batch(&self, node_batch: &NodeBatch) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS
            .timer_with(&[&format!("{}__tree_writer_write_batch", self.db_tag())]);
        // 从原始 `NodeBatch` 拆分出 top-level batch 与各 shard batch。
        let mut top_level_batch = SchemaBatch::new();
        let mut jmt_shard_batches: Vec<SchemaBatch> = Vec::with_capacity(NUM_STATE_SHARDS);
        jmt_shard_batches.resize_with(NUM_STATE_SHARDS, SchemaBatch::new);
        node_batch.iter().try_for_each(|(node_key, node)| {
            if let Some(shard_id) = node_key.get_shard_id() {
                jmt_shard_batches[shard_id].put::<JellyfishMerkleNodeSchema>(node_key, node)
            } else {
                top_level_batch.put::<JellyfishMerkleNodeSchema>(node_key, node)
            }
        })?;
        self.commit_no_progress(top_level_batch, jmt_shard_batches)
    }
}
