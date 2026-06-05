// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod iterators;
pub(crate) mod truncation_helper;

use crate::schema::db_metadata::{DbMetadataKey, DbMetadataSchema};
use aptos_schemadb::{batch::NativeBatch, DB};
use aptos_storage_interface::Result;
use aptos_types::{state_store::NUM_STATE_SHARDS, transaction::Version};

pub(crate) type ShardedStateKvSchemaBatch<'db> = [NativeBatch<'db>; NUM_STATE_SHARDS];

/// 读取存放在 DB metadata schema 中的版本进度。
///
/// 该 helper 只解析 `DbMetadataValue` 中的版本号，不推进任何 pruner、restore 或提交进度。
/// 调用方需要根据传入的 `progress_key` 自行解释该版本属于哪条恢复/裁剪流程。
pub(crate) fn get_progress(db: &DB, progress_key: &DbMetadataKey) -> Result<Option<Version>> {
    Ok(db
        .get::<DbMetadataSchema>(progress_key)?
        .map(|v| v.expect_version()))
}
