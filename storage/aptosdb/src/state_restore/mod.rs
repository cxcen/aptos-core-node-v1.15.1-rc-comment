// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::metrics::OTHER_TIMERS_SECONDS;
use anyhow::anyhow;
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_db_indexer_schemas::metadata::StateSnapshotProgress;
use aptos_infallible::Mutex;
use aptos_jellyfish_merkle::{restore::JellyfishMerkleRestore, Key, TreeReader, TreeWriter, Value};
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::{Result, StateSnapshotReceiver};
use aptos_types::{
    proof::SparseMerkleRangeProof, state_store::state_storage_usage::StateStorageUsage,
    transaction::Version,
};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, hash::Hash, str::FromStr, sync::Arc};

#[cfg(test)]
mod restore_test;

/// 与其他 batch 原子写入 DB 的 Key-Value 批次。
pub type StateValueBatch<K, V> = HashMap<(K, Version), V>;

pub trait StateValueWriter<K, V>: Send + Sync {
    /// 把一个 state KV 批次写入存储，并同时记录恢复进度。
    ///
    /// `progress` 必须在同一个写批次中推进，恢复中断后才能从最后一个已持久化 key hash 之后继续。
    fn write_kv_batch(
        &self,
        version: Version,
        kv_batch: &StateValueBatch<K, Option<V>>,
        progress: StateSnapshotProgress,
    ) -> Result<()>;

    /// 标记指定 snapshot version 的 KV 恢复完成，并写入最终 usage。
    ///
    /// finish 只能在所有 chunk 都成功写入后调用；它不会重新验证 JMT proof，只消费已持久化的
    /// `StateSnapshotProgress`。
    fn kv_finish(&self, version: Version, usage: StateStorageUsage) -> Result<()>;

    /// 读取指定 snapshot version 的 KV 恢复进度，用于 crash/reboot 后续传。
    fn get_progress(&self, version: Version) -> Result<Option<StateSnapshotProgress>>;
}

#[derive(Clone, Copy, Default, Deserialize, Serialize, PartialEq, Eq)]
pub enum StateSnapshotRestoreMode {
    /// 默认同时恢复 state KV 和 JMT。
    #[default]
    Default,
    /// 只恢复 state KV；用于把值层补齐到指定版本。
    KvOnly,
    /// 只恢复 state tree；用于重建 JMT/root hash。
    TreeOnly,
}

impl FromStr for StateSnapshotRestoreMode {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, anyhow::Error> {
        match s {
            "default" => Ok(Self::Default),
            "kv_only" => Ok(Self::KvOnly),
            "tree_only" => Ok(Self::TreeOnly),
            _ => Err(anyhow!("Invalid state snapshot restore mode: {}", s)),
        }
    }
}

/// state KV 层的 snapshot 恢复状态。
///
/// 进度以 key hash 单调推进；每个 chunk 的 KV 数据、usage 和进度必须同批落盘，才能在重启后
/// 从最后完成的 key 之后继续。
struct StateValueRestore<K, V> {
    version: Version,
    db: Arc<dyn StateValueWriter<K, V>>,
}

impl<K: Key + CryptoHash + Eq + Hash, V: Value> StateValueRestore<K, V> {
    pub fn new<D: 'static + StateValueWriter<K, V>>(db: Arc<D>, version: Version) -> Self {
        Self { version, db }
    }

    pub fn add_chunk(&mut self, mut chunk: Vec<(K, V)>) -> Result<()> {
        // 读取已持久化进度，用于恢复中断后的去重。
        let progress_opt = self.db.get_progress(self.version)?;

        // 跳过不大于上次进度的 key。snapshot chunk 按 key hash 有序，进度 hash 之前的数据已经写入。
        if let Some(progress) = progress_opt {
            let idx = chunk
                .iter()
                .position(|(k, _v)| CryptoHash::hash(k) > progress.key_hash)
                .unwrap_or(chunk.len());
            chunk = chunk.split_off(idx);
        }

        // 整个 chunk 都已覆盖时直接返回，保持恢复操作幂等。
        if chunk.is_empty() {
            return Ok(());
        }

        // 累加 usage 并准备写入。本进度与 KV 数据同批写入，避免 crash 后 usage 超前或落后。
        let mut usage = progress_opt.map_or(StateStorageUsage::zero(), |p| p.usage);
        let (last_key, _last_value) = chunk.last().unwrap();
        let last_key_hash = CryptoHash::hash(last_key);

        // TreeOnly 恢复时仍需要计算 KV usage；最终 metadata 依赖该 usage 与 JMT leaf count 一致。
        for (k, v) in chunk.iter() {
            usage.add_item(k.key_size() + v.value_size());
        }

        // 准备按 `(key, version)` 编码的 KV 批次，具体分片由 writer 实现处理。
        let kv_batch: StateValueBatch<K, Option<V>> = chunk
            .into_iter()
            .map(|(k, v)| ((k, self.version), Some(v)))
            .collect();

        self.db.write_kv_batch(
            self.version,
            &kv_batch,
            StateSnapshotProgress::new(last_key_hash, usage),
        )
    }

    pub fn finish(self) -> Result<()> {
        let progress = self.db.get_progress(self.version)?;
        self.db.kv_finish(
            self.version,
            progress.map_or(StateStorageUsage::zero(), |p| p.usage),
        )
    }

    pub fn previous_key_hash(&self) -> Result<Option<HashValue>> {
        Ok(self
            .db
            .get_progress(self.version)?
            .map(|progress| progress.key_hash))
    }
}

/// 同时协调 JMT 与 state KV 的 snapshot receiver。
///
/// 两个 `Mutex<Option<_>>` 不是为了允许并发写入，而是为了满足 trait 对 `&mut self` / `self`
/// 的不同入口：`finish()` 会 `take()` 掉内部状态，保证 receiver 只能完成一次；后续误用会通过
/// `unwrap()` 暴露调用方协议错误。
pub struct StateSnapshotRestore<K, V> {
    /// JMT 恢复器，负责 proof 验证、node batch 写入和 root hash 校验。
    tree_restore: Arc<Mutex<Option<JellyfishMerkleRestore<K>>>>,
    /// state KV 恢复器，负责值层写入、usage 累加和续传进度。
    kv_restore: Arc<Mutex<Option<StateValueRestore<K, V>>>>,
    /// 控制本 receiver 是否同时恢复 KV 与 JMT，或只恢复其中一侧。
    restore_mode: StateSnapshotRestoreMode,
}

impl<K: Key + CryptoHash + Hash + Eq, V: Value> StateSnapshotRestore<K, V> {
    pub fn new<T: 'static + TreeReader<K> + TreeWriter<K>, S: 'static + StateValueWriter<K, V>>(
        tree_store: &Arc<T>,
        value_store: &Arc<S>,
        version: Version,
        expected_root_hash: HashValue,
        async_commit: bool,
        restore_mode: StateSnapshotRestoreMode,
    ) -> Result<Self> {
        Ok(Self {
            tree_restore: Arc::new(Mutex::new(Some(JellyfishMerkleRestore::new(
                Arc::clone(tree_store),
                version,
                expected_root_hash,
                async_commit,
            )?))),
            kv_restore: Arc::new(Mutex::new(Some(StateValueRestore::new(
                Arc::clone(value_store),
                version,
            )))),
            restore_mode,
        })
    }

    pub fn new_overwrite<T: 'static + TreeWriter<K>, S: 'static + StateValueWriter<K, V>>(
        tree_store: &Arc<T>,
        value_store: &Arc<S>,
        version: Version,
        expected_root_hash: HashValue,
        restore_mode: StateSnapshotRestoreMode,
    ) -> Result<Self> {
        Ok(Self {
            tree_restore: Arc::new(Mutex::new(Some(JellyfishMerkleRestore::new_overwrite(
                Arc::clone(tree_store),
                version,
                expected_root_hash,
            )?))),
            kv_restore: Arc::new(Mutex::new(Some(StateValueRestore::new(
                Arc::clone(value_store),
                version,
            )))),
            restore_mode,
        })
    }

    pub fn previous_key_hash(&self) -> Result<Option<HashValue>> {
        let hash_opt = match (
            self.kv_restore
                .lock()
                .as_ref()
                .unwrap()
                .previous_key_hash()?,
            self.tree_restore
                .lock()
                .as_ref()
                .unwrap()
                .previous_key_hash(),
        ) {
            (None, hash_opt) => hash_opt,
            (hash_opt, None) => hash_opt,
            (Some(hash1), Some(hash2)) => Some(std::cmp::min(hash1, hash2)),
        };
        // 同时恢复 KV 与 JMT 时，从两边较小进度继续，保证较落后一侧能补齐；较领先一侧会对
        // 已处理 chunk 做幂等跳过。
        Ok(hash_opt)
    }

    pub fn wait_for_async_commit(&self) -> Result<()> {
        self.tree_restore
            .lock()
            .as_mut()
            .unwrap()
            .wait_for_async_commit()
    }
}

impl<K: Key + CryptoHash + Hash + Eq, V: Value> StateSnapshotReceiver<K, V>
    for StateSnapshotRestore<K, V>
{
    fn add_chunk(&mut self, chunk: Vec<(K, V)>, proof: SparseMerkleRangeProof) -> Result<()> {
        match self.restore_mode {
            StateSnapshotRestoreMode::KvOnly => {
                let _timer = OTHER_TIMERS_SECONDS.timer_with(&["state_value_add_chunk"]);
                self.kv_restore.lock().as_mut().unwrap().add_chunk(chunk)?;
            },
            StateSnapshotRestoreMode::TreeOnly => {
                let _timer = OTHER_TIMERS_SECONDS.timer_with(&["jmt_add_chunk"]);
                self.tree_restore
                    .lock()
                    .as_mut()
                    .unwrap()
                    .add_chunk_impl(chunk.iter().map(|(k, v)| (k, v.hash())).collect(), proof)?;
            },
            StateSnapshotRestoreMode::Default => {
                // 顺序必须是：验证 proof -> 写 state_kv_db -> 写 state_merkle_db。
                // 这样任意 crash 点上磁盘里的 state_kv_db 都不落后于 state_merkle_db。若 merkle
                // 进度超前，恢复路径会从 `min(kv_progress, tree_progress)` 继续投喂 chunk，
                // `(kv_progress, tree_progress]` 这段数据会被 tree 侧跳过，从而失去重新验证 proof 的机会。
                {
                    let _timer = OTHER_TIMERS_SECONDS.timer_with(&["jmt_verify_chunk"]);
                    self.tree_restore
                        .lock()
                        .as_mut()
                        .unwrap()
                        .verify_chunk(chunk.iter().map(|(k, v)| (k, v.hash())).collect(), proof)?;
                }
                {
                    let _timer = OTHER_TIMERS_SECONDS.timer_with(&["state_value_add_chunk"]);
                    self.kv_restore.lock().as_mut().unwrap().add_chunk(chunk)?;
                }
                {
                    let _timer = OTHER_TIMERS_SECONDS.timer_with(&["jmt_commit_chunk"]);
                    self.tree_restore.lock().as_mut().unwrap().commit_chunk()?;
                }
            },
        }

        Ok(())
    }

    fn finish(self) -> Result<()> {
        match self.restore_mode {
            StateSnapshotRestoreMode::KvOnly => self.kv_restore.lock().take().unwrap().finish()?,
            StateSnapshotRestoreMode::TreeOnly => {
                self.tree_restore.lock().take().unwrap().finish_impl()?
            },
            StateSnapshotRestoreMode::Default => {
                // Default 模式下先完成 KV usage/进度，再完成 JMT；最终 metadata 要同时反映值层和树层。
                self.kv_restore.lock().take().unwrap().finish()?;
                self.tree_restore.lock().take().unwrap().finish_impl()?
            },
        }
        Ok(())
    }

    fn finish_box(self: Box<Self>) -> Result<()> {
        self.finish()
    }
}
