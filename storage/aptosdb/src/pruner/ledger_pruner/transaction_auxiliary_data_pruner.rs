// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::{transaction_auxiliary_data_db::TransactionAuxiliaryDataDb, LedgerDb},
    pruner::{db_sub_pruner::DBSubPruner, pruner_utils::get_or_initialize_subpruner_progress},
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
};
use aptos_logger::info;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::sync::Arc;

/// 清理 transaction auxiliary data 的 ledger 子 pruner。
///
/// 这类数据按交易版本索引，随 ledger pruner 进度被裁剪。它和交易本体、write set、
/// transaction info 使用独立 progress，避免某个 column family 清理失败时误报整体完成。
#[derive(Debug)]
pub struct TransactionAuxiliaryDataPruner {
    ledger_db: Arc<LedgerDb>,
}

impl DBSubPruner for TransactionAuxiliaryDataPruner {
    fn name(&self) -> &str {
        "TransactionAuxiliaryDataPruner"
    }

    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()> {
        let mut batch = SchemaBatch::new();
        // 先删除目标范围数据，再在同一 batch 中推进 progress。
        TransactionAuxiliaryDataDb::prune(current_progress, target_version, &mut batch)?;
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionAuxiliaryDataPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;
        self.ledger_db
            .transaction_auxiliary_data_db()
            .write_schemas(batch)
    }
}

impl TransactionAuxiliaryDataPruner {
    /// 创建子 pruner，并把落后的子进度追到 ledger metadata progress。
    pub(in crate::pruner) fn new(
        ledger_db: Arc<LedgerDb>,
        metadata_progress: Version,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            ledger_db.transaction_auxiliary_data_db_raw(),
            &DbMetadataKey::TransactionAuxiliaryDataPrunerProgress,
            metadata_progress,
        )?;

        let myself = TransactionAuxiliaryDataPruner { ledger_db };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up TransactionAuxiliaryDataPruner."
        );
        myself.prune(progress, metadata_progress)?;

        Ok(myself)
    }
}
