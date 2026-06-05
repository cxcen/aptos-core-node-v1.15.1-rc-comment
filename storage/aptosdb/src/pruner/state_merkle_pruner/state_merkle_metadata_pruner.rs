// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pruner::state_merkle_pruner::{generics::StaleNodeIndexSchemaTrait, StateMerklePruner},
    schema::{
        db_metadata::{DbMetadataSchema, DbMetadataValue},
        jellyfish_merkle_node::JellyfishMerkleNodeSchema,
    },
    utils::get_progress,
};
use anyhow::Result;
use aptos_jellyfish_merkle::StaleNodeIndex;
use aptos_schemadb::{batch::SchemaBatch, schema::KeyCodec, DB};
use aptos_types::transaction::{AtomicVersion, Version};
use std::{
    cmp::max,
    marker::PhantomData,
    sync::{atomic::Ordering, Arc},
};

pub(in crate::pruner) struct StateMerkleMetadataPruner<S> {
    /// metadata DB，保存未分片状态树节点、stale index 和 pruner progress。
    metadata_db: Arc<DB>,
    /// 下一批要处理的 stale index 版本。
    ///
    /// `maybe_prune_single_version()` 会在 worker 线程内更新该值；使用 `SeqCst` 让测试和潜在并发
    /// 观察保持统一顺序。该原子值只是扫描游标，持久化 progress 才是重启后的可信边界。
    next_version: AtomicVersion,
    _phantom: PhantomData<S>,
}

impl<S: StaleNodeIndexSchemaTrait> StateMerkleMetadataPruner<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    pub(in crate::pruner) fn new(metadata_db: Arc<DB>) -> Self {
        Self {
            metadata_db,
            next_version: AtomicVersion::new(0),
            _phantom: PhantomData,
        }
    }

    pub(in crate::pruner) fn maybe_prune_single_version(
        &self,
        current_progress: Version,
        target_version: Version,
    ) -> Result<Option<Version>> {
        let next_version = self.next_version.load(Ordering::SeqCst);
        // `next_version` 初始为 0；用 max 兜住未初始化游标，使第一轮从当前 progress 开始。
        let target_version_for_this_round = max(next_version, current_progress);
        if target_version_for_this_round > target_version {
            return Ok(None);
        }

        // 读取本轮 metadata DB 中需要删除的 stale index；如果游标还未初始化，该调用同时发现下一
        // 个待处理版本。
        let (indices, next_version) = StateMerklePruner::get_stale_node_indices(
            &self.metadata_db,
            current_progress,
            target_version_for_this_round,
            usize::MAX,
        )?;

        let mut batch = SchemaBatch::new();
        indices.into_iter().try_for_each(|index| {
            batch.delete::<JellyfishMerkleNodeSchema>(&index.node_key)?;
            batch.delete::<S>(&index)
        })?;

        batch.put::<DbMetadataSchema>(
            &S::progress_metadata_key(None),
            &DbMetadataValue::Version(target_version_for_this_round),
        )?;

        self.metadata_db.write_schemas(batch)?;

        self.next_version
            // `next_version = None` 表示已经扫描到 stale index 末尾；把游标推进到目标版本，确保
            // worker 不会因为没有新 index 而停在旧 progress。
            .store(next_version.unwrap_or(target_version), Ordering::SeqCst);

        Ok(Some(target_version_for_this_round))
    }

    pub(in crate::pruner) fn progress(&self) -> Result<Version> {
        Ok(get_progress(&self.metadata_db, &S::progress_metadata_key(None))?.unwrap_or(0))
    }
}
