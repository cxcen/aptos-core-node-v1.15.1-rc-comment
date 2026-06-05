// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::schema::{
    db_metadata::DbMetadataKey, stale_node_index::StaleNodeIndexSchema,
    stale_node_index_cross_epoch::StaleNodeIndexCrossEpochSchema,
};
use aptos_jellyfish_merkle::StaleNodeIndex;
use aptos_schemadb::schema::{KeyCodec, Schema};

/// 抽象普通 state merkle stale index 与 epoch-ending stale index 的差异。
///
/// 两类 schema 都以 `StaleNodeIndex` 为 key，但使用不同的 progress metadata key 和日志名。
/// shard pruner 通过该 trait 复用删除逻辑，同时保持普通状态树与 epoch snapshot 的
/// 历史读取边界彼此独立。
pub trait StaleNodeIndexSchemaTrait: Schema<Key = StaleNodeIndex>
where
    StaleNodeIndex: KeyCodec<Self>,
{
    /// 返回整体或单 shard pruner 使用的进度 metadata key。
    fn progress_metadata_key(shard_id: Option<usize>) -> DbMetadataKey;
    /// 返回日志和指标中使用的 pruner 名称。
    fn name() -> &'static str;
}

impl StaleNodeIndexSchemaTrait for StaleNodeIndexSchema {
    fn progress_metadata_key(shard_id: Option<usize>) -> DbMetadataKey {
        if let Some(shard_id) = shard_id {
            DbMetadataKey::StateMerkleShardPrunerProgress(shard_id)
        } else {
            DbMetadataKey::StateMerklePrunerProgress
        }
    }

    fn name() -> &'static str {
        "state_merkle_pruner"
    }
}

impl StaleNodeIndexSchemaTrait for StaleNodeIndexCrossEpochSchema {
    fn progress_metadata_key(shard_id: Option<usize>) -> DbMetadataKey {
        if let Some(shard_id) = shard_id {
            DbMetadataKey::EpochEndingStateMerkleShardPrunerProgress(shard_id)
        } else {
            DbMetadataKey::EpochEndingStateMerklePrunerProgress
        }
    }

    fn name() -> &'static str {
        "epoch_snapshot_pruner"
    }
}
