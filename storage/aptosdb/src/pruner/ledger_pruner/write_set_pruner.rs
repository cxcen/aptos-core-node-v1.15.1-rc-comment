// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::{write_set_db::WriteSetDb, LedgerDb},
    pruner::{db_sub_pruner::DBSubPruner, pruner_utils::get_or_initialize_subpruner_progress},
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
};
use aptos_logger::info;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::sync::Arc;

/// 清理 write set 的 ledger 子 pruner。
///
/// write set 是重放、恢复和历史查询的重要输入。裁剪后，低于进度的历史交易仍可能有
/// ledger 元数据，但不再能取回完整写集；调用方必须把 pruner 进度视为历史读取下界。
#[derive(Debug)]
pub struct WriteSetPruner {
    ledger_db: Arc<LedgerDb>,
}

impl DBSubPruner for WriteSetPruner {
    fn name(&self) -> &str {
        "WriteSetPruner"
    }

    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()> {
        let mut batch = SchemaBatch::new();
        // write set 删除和 `WriteSetPrunerProgress` 同批提交，避免重启后进度领先于数据删除。
        WriteSetDb::prune(current_progress, target_version, &mut batch)?;
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::WriteSetPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;
        self.ledger_db.write_set_db().write_schemas(batch)
    }
}

impl WriteSetPruner {
    /// 创建 write set 子 pruner，并追平全局 ledger pruning 进度。
    pub(in crate::pruner) fn new(
        ledger_db: Arc<LedgerDb>,
        metadata_progress: Version,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            ledger_db.write_set_db_raw(),
            &DbMetadataKey::WriteSetPrunerProgress,
            metadata_progress,
        )?;

        let myself = WriteSetPruner { ledger_db };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up WriteSetPruner."
        );
        myself.prune(progress, metadata_progress)?;

        Ok(myself)
    }
}
