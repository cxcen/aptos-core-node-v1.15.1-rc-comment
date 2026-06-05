// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::LedgerDb,
    pruner::{db_sub_pruner::DBSubPruner, pruner_utils::get_or_initialize_subpruner_progress},
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
};
use aptos_db_indexer::db_indexer::InternalIndexerDB;
use aptos_db_indexer_schemas::{
    metadata::{MetadataKey as IndexerMetadataKey, MetadataValue as IndexerMetadataValue},
    schema::indexer_metadata::InternalIndexerMetadataSchema,
};
use aptos_logger::info;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::sync::Arc;

/// 清理 ledger event 及 event index 的子 pruner。
///
/// event 既可能存放在主 ledger DB，也可能在 internal indexer 开启时写入独立 indexer DB。
/// 因此本 pruner 需要分别维护主 DB 与 indexer DB 的进度。进度推进后，低于目标版本的
/// event 历史查询可能不再可读，storage service 应按 pruner 边界返回缺失或被裁剪的结果。
#[derive(Debug)]
pub struct EventStorePruner {
    ledger_db: Arc<LedgerDb>,
    internal_indexer_db: Option<InternalIndexerDB>,
}

impl EventStorePruner {
    fn expect_indexer_db(&self) -> &InternalIndexerDB {
        self.internal_indexer_db
            .as_ref()
            .expect("internal indexer not enabled")
    }

    fn indexer_db(&self) -> Option<&InternalIndexerDB> {
        self.internal_indexer_db.as_ref()
    }
}

impl DBSubPruner for EventStorePruner {
    fn name(&self) -> &str {
        "EventStorePruner"
    }

    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()> {
        let mut batch = SchemaBatch::new();
        let mut indexer_batch = None;

        // 如果 internal indexer 管理 event index，就把 index 删除写入 indexer batch；
        // 否则 index 和 event 本体一起写入 ledger DB batch，保证进度与实际删除同批落盘。
        let indices_batch = if let Some(indexer_db) = self.indexer_db() {
            if indexer_db.event_enabled() {
                indexer_batch = Some(SchemaBatch::new());
            }
            indexer_batch.as_mut()
        } else {
            Some(&mut batch)
        };
        // 先删除 event index 并取得每个版本的 event 数，再用这些数量删除 event 本体。
        // 两者都完成后才推进 EventPrunerProgress。
        let num_events_per_version = self.ledger_db.event_db().prune_event_indices(
            current_progress,
            target_version,
            indices_batch,
        )?;
        self.ledger_db.event_db().prune_events(
            num_events_per_version,
            current_progress,
            target_version,
            &mut batch,
        )?;
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::EventPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;

        if let Some(mut indexer_batch) = indexer_batch {
            // indexer DB 有自己的 progress，防止重启后主 DB 进度与 indexer index 删除状态分叉。
            indexer_batch.put::<InternalIndexerMetadataSchema>(
                &IndexerMetadataKey::EventPrunerProgress,
                &IndexerMetadataValue::Version(target_version),
            )?;
            self.expect_indexer_db()
                .get_inner_db_ref()
                .write_schemas(indexer_batch)?;
        }
        self.ledger_db.event_db().write_schemas(batch)
    }
}

impl EventStorePruner {
    /// 创建 event 子 pruner，并把子进度追到 ledger pruner 的 metadata progress。
    ///
    /// `metadata_progress` 是 manager 已确认可以裁剪到的账本版本；构造时的 catch-up
    /// 让新开启或落后的子 pruner 不会扩大历史读取窗口。
    pub(in crate::pruner) fn new(
        ledger_db: Arc<LedgerDb>,
        metadata_progress: Version,
        internal_indexer_db: Option<InternalIndexerDB>,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            ledger_db.event_db_raw(),
            &DbMetadataKey::EventPrunerProgress,
            metadata_progress,
        )?;

        let myself = EventStorePruner {
            ledger_db,
            internal_indexer_db,
        };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up EventStorePruner."
        );
        myself.prune(progress, metadata_progress)?;

        Ok(myself)
    }
}
