// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::schema::{
    db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
    version_data::VersionDataSchema,
};
use aptos_schemadb::{batch::SchemaBatch, DB};
use aptos_storage_interface::{AptosDbError, Result};
use aptos_types::transaction::Version;
use std::sync::Arc;

#[derive(Debug)]
pub struct LedgerMetadataPruner {
    ledger_metadata_db: Arc<DB>,
}

impl LedgerMetadataPruner {
    pub(in crate::pruner) fn new(ledger_metadata_db: Arc<DB>) -> Result<Self> {
        if let Some(v) =
            ledger_metadata_db.get::<DbMetadataSchema>(&DbMetadataKey::LedgerPrunerProgress)?
        {
            v.expect_version();
        } else {
            // 旧数据库可能没有 `LedgerPrunerProgress`。这里用最早存在的 `VersionDataSchema`
            // 版本作为保守起点，并立即写回 progress，使后续重启走统一路径。
            let mut iter = ledger_metadata_db.iter::<VersionDataSchema>()?;
            iter.seek_to_first();
            let version = match iter.next().transpose()? {
                Some((version, _)) => version,
                None => 0,
            };
            ledger_metadata_db.put::<DbMetadataSchema>(
                &DbMetadataKey::LedgerPrunerProgress,
                &DbMetadataValue::Version(version),
            )?;
        }

        Ok(LedgerMetadataPruner { ledger_metadata_db })
    }

    pub(in crate::pruner) fn prune(
        &self,
        current_progress: Version,
        target_version: Version,
    ) -> Result<()> {
        let mut batch = SchemaBatch::new();
        for version in current_progress..target_version {
            batch.delete::<VersionDataSchema>(&version)?;
        }
        batch.put::<DbMetadataSchema>(
            &DbMetadataKey::LedgerPrunerProgress,
            &DbMetadataValue::Version(target_version),
        )?;
        self.ledger_metadata_db.write_schemas(batch)
    }

    pub(in crate::pruner) fn progress(&self) -> Result<Version> {
        self.ledger_metadata_db
            .get::<DbMetadataSchema>(&DbMetadataKey::LedgerPrunerProgress)?
            .map(|v| v.expect_version())
            .ok_or_else(|| AptosDbError::Other("LedgerPrunerProgress cannot be None.".to_string()))
    }
}
