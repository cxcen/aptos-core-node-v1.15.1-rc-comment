// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::schema::{
    db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
    transaction_auxiliary_data::TransactionAuxiliaryDataSchema,
};
#[cfg(test)]
use crate::utils::iterators::ExpectContinuousVersions;
use aptos_schemadb::{batch::SchemaBatch, DB};
use aptos_storage_interface::Result;
use aptos_types::transaction::{TransactionAuxiliaryData, Version};
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct TransactionAuxiliaryDataDb {
    db: Arc<DB>,
}

impl TransactionAuxiliaryDataDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionAuxiliaryDataPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(super) fn db(&self) -> &DB {
        &self.db
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }

    pub(crate) fn get_transaction_auxiliary_data(
        &self,
        version: Version,
    ) -> Result<Option<TransactionAuxiliaryData>> {
        self.db.get::<TransactionAuxiliaryDataSchema>(&version)
    }

    /// 返回从 `start_version` 开始的连续 `TransactionAuxiliaryData` 迭代器。
    ///
    /// 该接口只在测试中启用，用来断言辅助数据按交易版本连续落库；生产读取路径通过单版本查询
    /// 或更高层存储接口访问。
    #[cfg(test)]
    pub(crate) fn get_transaction_auxiliary_data_iter(
        &self,
        start_version: Version,
        num_transaction_auxiliary_data: usize,
    ) -> Result<impl Iterator<Item = Result<TransactionAuxiliaryData>> + '_> {
        let mut iter = self.db.iter::<TransactionAuxiliaryDataSchema>()?;
        iter.seek(&start_version)?;
        iter.expect_continuous_versions(start_version, num_transaction_auxiliary_data)
    }

    /// 将指定版本的 `TransactionAuxiliaryData` 写入 batch。
    ///
    /// 该入口仅用于测试或 fuzzing 构造数据；正常提交路径由执行输出统一驱动。
    #[cfg(any(test, feature = "fuzzing"))]
    pub(crate) fn put_transaction_auxiliary_data(
        version: Version,
        transaction_auxiliary_data: &TransactionAuxiliaryData,
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        batch.put::<TransactionAuxiliaryDataSchema>(&version, transaction_auxiliary_data)
    }

    /// 删除 `[begin, end)` 范围内的交易辅助数据。
    ///
    /// 函数只修改传入 batch，不提交；调用方负责与交易主表和 metadata 裁剪进度协调。
    pub(crate) fn prune(begin: Version, end: Version, batch: &mut SchemaBatch) -> Result<()> {
        for version in begin..end {
            batch.delete::<TransactionAuxiliaryDataSchema>(&version)?;
        }
        Ok(())
    }
}
