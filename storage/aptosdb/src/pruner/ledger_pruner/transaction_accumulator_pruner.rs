// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::{transaction_accumulator_db::TransactionAccumulatorDb, LedgerDb},
    pruner::{db_sub_pruner::DBSubPruner, pruner_utils::get_or_initialize_subpruner_progress},
    schema::db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
};
use aptos_logger::info;
use aptos_schemadb::batch::SchemaBatch;
use aptos_storage_interface::Result;
use aptos_types::transaction::Version;
use std::sync::Arc;

/// 清理交易累加器历史节点的 ledger 子 pruner。
///
/// transaction accumulator 是 ledger proof 的一部分。裁剪旧节点会缩短可生成历史交易证明
/// 的范围，但不能删除仍需服务的最新 ledger info 路径。manager 只会把目标版本推进到
/// 配置允许的历史窗口之外。
#[derive(Debug)]
pub struct TransactionAccumulatorPruner {
    ledger_db: Arc<LedgerDb>,
}

impl DBSubPruner for TransactionAccumulatorPruner {
    fn name(&self) -> &str {
        "TransactionAccumulatorPruner"
    }

    fn prune(&self, current_progress: Version, target_version: Version) -> Result<()> {
        let mut batch = SchemaBatch::new();
        // 数据删除和 progress 更新同批写入，保证 crash recovery 后不会把未完成范围视为已裁剪。
        TransactionAccumulatorDb::prune(current_progress, target_version, &mut batch)?;
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionAccumulatorPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;
        self.ledger_db
            .transaction_accumulator_db()
            .write_schemas(batch)
    }
}

impl TransactionAccumulatorPruner {
    /// 创建交易累加器子 pruner，并执行启动 catch-up。
    pub(in crate::pruner) fn new(
        ledger_db: Arc<LedgerDb>,
        metadata_progress: Version,
    ) -> Result<Self> {
        let progress = get_or_initialize_subpruner_progress(
            ledger_db.transaction_accumulator_db_raw(),
            &DbMetadataKey::TransactionAccumulatorPrunerProgress,
            metadata_progress,
        )?;

        let myself = TransactionAccumulatorPruner { ledger_db };

        info!(
            progress = progress,
            metadata_progress = metadata_progress,
            "Catching up TransactionAccumulatorPruner."
        );
        myself.prune(progress, metadata_progress)?;

        Ok(myself)
    }
}
