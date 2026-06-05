// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::{persisted_auxiliary_info_db::PersistedAuxiliaryInfoDb, LedgerDb},
    pruner::{db_sub_pruner::DBSubPruner, pruner_utils::get_or_initialize_subpruner_progress},
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
};
use aptos_logger::info;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::sync::Arc;

/// 清理 persisted auxiliary info 的 ledger 子 pruner。
///
/// auxiliary info 与交易版本一一对应，但不参与 state root 计算。进度推进后，
/// 对已裁剪版本的辅助信息查询会失败；它不能影响已经提交的 ledger/state 版本一致性。
#[derive(Debug)]
pub struct PersistedAuxiliaryInfoPruner {
    ledger_db: Arc<LedgerDb>,
}

impl DBSubPruner for PersistedAuxiliaryInfoPruner {
    fn name(&self) -> &str {
        "PersistedAuxiliaryInfoPruner"
    }

    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()> {
        let mut batch = SchemaBatch::new();
        // 删除数据与推进子 pruner progress 写入同一个 batch，避免重启后重复扫描已删除范围。
        PersistedAuxiliaryInfoDb::prune(current_progress, target_version, &mut batch)?;
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::PersistedAuxiliaryInfoPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;
        self.ledger_db
            .persisted_auxiliary_info_db()
            .write_schemas(batch)
    }
}

impl PersistedAuxiliaryInfoPruner {
    /// 创建子 pruner，并在启动时追平 ledger pruner 的全局 metadata progress。
    pub(in crate::pruner) fn new(
        ledger_db: Arc<LedgerDb>,
        metadata_progress: Version,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            ledger_db.persisted_auxiliary_info_db_raw(),
            &DbMetadataKey::PersistedAuxiliaryInfoPrunerProgress,
            metadata_progress,
        )?;

        let myself = PersistedAuxiliaryInfoPruner { ledger_db };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up PersistedAuxiliaryInfoPruner."
        );
        myself.prune(progress, metadata_progress)?;

        Ok(myself)
    }
}
