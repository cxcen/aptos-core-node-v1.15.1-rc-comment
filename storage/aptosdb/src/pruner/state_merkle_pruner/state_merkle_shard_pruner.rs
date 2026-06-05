// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    pruner::{
        pruner_utils::get_or_initialize_subpruner_progress,
        state_merkle_pruner::{generics::StaleNodeIndexSchemaTrait, StateMerklePruner},
    },
    schema::{
        db_metadata::{DbMetadataSchema, DbMetadataValue},
        jellyfish_merkle_node::JellyfishMerkleNodeSchema,
    },
};
use anyhow::Result;
use aptos_jellyfish_merkle::StaleNodeIndex;
use aptos_logger::info;
use aptos_schemadb::{batch::SchemaBatch, schema::KeyCodec, DB};
use aptos_types::transaction::Version;
use std::{marker::PhantomData, sync::Arc};

/// 单个 state merkle shard 的 stale node pruner。
///
/// JMT 更新会把被新 root 覆盖的旧节点记录到 stale node index。该 pruner 根据 index
/// 删除历史节点并推进 shard progress。progress 推进后，早于保留窗口的 state proof
/// 或旧 root 读取可能失败；最新 root 所需节点不能被目标版本覆盖。
pub(in crate::pruner) struct StateMerkleShardPruner<S> {
    shard_id: usize,
    db_shard: Arc<DB>,
    _phantom: PhantomData<S>,
}

impl<S: StaleNodeIndexSchemaTrait> StateMerkleShardPruner<S>
where
    StaleNodeIndex: KeyCodec<S>,
{
    /// 创建 shard pruner，并在启动时把 shard progress 追到 metadata progress。
    pub(in crate::pruner) fn new(
        shard_id: usize,
        db_shard: Arc<DB>,
        metadata_progress: Version,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            &db_shard,
            &S::progress_metadata_key(Some(shard_id)),
            metadata_progress,
        )?;
        let myself = Self {
            shard_id,
            db_shard,
            _phantom: PhantomData,
        };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up {} shard {shard_id}.",
            S::name(),
        );
        myself.prune(progress, metadata_progress, usize::MAX)?;

        Ok(myself)
    }

    pub(in crate::pruner) fn prune(
        &self,
        current_progress: Version,
        target_version: Version,
        max_nodes_to_prune: usize,
    ) -> Result<()> {
        loop {
            let mut batch = SchemaBatch::new();
            // 按 stale index 读取一批可删节点。`next_version` 表示本批之后仍有未处理节点，
            // 因此只有全部处理完才可以把 progress 推到 `target_version`。
            let (indices, next_version) = StateMerklePruner::get_stale_node_indices(
                &self.db_shard,
                current_progress,
                target_version,
                max_nodes_to_prune,
            )?;

            indices.into_iter().try_for_each(|index| {
                // 先删除 JMT 节点，再删除对应 stale index；两者与 progress 元数据同批写入。
                batch.delete::<JellyfishMerkleNodeSchema>(&index.node_key)?;
                batch.delete::<S>(&index)
            })?;

            let mut done = true;
            if let Some(next_version) = next_version {
                if next_version <= target_version {
                    done = false;
                }
            }

            if done {
                // 只有确认没有剩余批次时才推进 progress；否则 crash 后必须从旧 progress
                // 继续扫描，避免漏删 stale node。
                batch.put::<DbMetadataSchema>(
                    &S::progress_metadata_key(Some(self.shard_id)),
                    &DbMetadataValue::Version(target_version),
                )?;
            }

            self.db_shard.write_schemas(batch)?;

            if done {
                break;
            }
        }

        Ok(())
    }

    pub(in crate::pruner) fn shard_id(&self) -> usize {
        self.shard_id
    }
}
