// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    ledger_db::transaction_accumulator_db::TransactionAccumulatorDb,
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        transaction_info::TransactionInfoSchema,
    },
    utils::iterators::ExpectContinuousVersions,
};
use aptos_schemadb::{batch::SchemaBatch, ReadOptions, DB};
use aptos_storage_interface::{AptosDbError, Result};
use aptos_types::{
    proof::TransactionInfoWithProof,
    transaction::{TransactionInfo, Version},
};
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct TransactionInfoDb {
    db: Arc<DB>,
}

impl TransactionInfoDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionInfoPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(super) fn db(&self) -> &DB {
        &self.db
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }
}

impl TransactionInfoDb {
    /// 返回指定版本的 `TransactionInfo`。
    ///
    /// `TransactionInfo` 是交易哈希、状态变更哈希、事件哈希和 gas 等提交摘要的证明载体；
    /// 缺失通常表示该版本尚未提交、metadata 不完整或已被裁剪。
    pub(crate) fn get_transaction_info(&self, version: Version) -> Result<TransactionInfo> {
        self.db
            .get::<TransactionInfoSchema>(&version)?
            .ok_or_else(|| {
                AptosDbError::NotFound(format!("No TransactionInfo at version {}", version))
            })
    }

    /// 返回从 `start_version` 开始连续 `num_transaction_infos` 个 `TransactionInfo` 的迭代器。
    ///
    /// 迭代器会校验版本连续性，适合状态同步一次性读取证明摘要。调用方需确保范围未跨过裁剪
    /// 边界，否则消费迭代器时会得到缺失版本错误。
    pub(crate) fn get_transaction_info_iter(
        &self,
        start_version: Version,
        num_transaction_infos: usize,
    ) -> Result<impl Iterator<Item = Result<TransactionInfo>> + '_> {
        self.get_transaction_info_iter_with_opts(
            start_version,
            num_transaction_infos,
            ReadOptions::default(),
        )
    }

    /// 与 `get_transaction_info_iter()` 相同，但使用调用方提供的 `ReadOptions`。
    ///
    /// 后台批量读取可调整 cache 策略；`ReadOptions` 的所有权随 RocksDB iterator 一起移动。
    pub(crate) fn get_transaction_info_iter_with_opts(
        &self,
        start_version: Version,
        num_transaction_infos: usize,
        opts: ReadOptions,
    ) -> Result<impl Iterator<Item = Result<TransactionInfo>> + '_> {
        let mut iter = self.db.iter_with_opts::<TransactionInfoSchema>(opts)?;
        iter.seek(&start_version)?;
        iter.expect_continuous_versions(start_version, num_transaction_infos)
    }

    /// 返回指定版本的 `TransactionInfo` 及其相对于 `ledger_version` 的交易 accumulator 证明。
    ///
    /// 证明由 `transaction_accumulator_db` 读取，摘要由本表读取；调用方必须保证二者来自同一
    /// ledger commit 边界，否则会构造出无法被目标根验证的组合。
    pub(crate) fn get_transaction_info_with_proof(
        &self,
        version: Version,
        ledger_version: Version,
        transaction_accumulator_db: &TransactionAccumulatorDb,
    ) -> Result<TransactionInfoWithProof> {
        Ok(TransactionInfoWithProof::new(
            transaction_accumulator_db.get_transaction_proof(version, ledger_version)?,
            self.get_transaction_info(version)?,
        ))
    }

    /// 将指定版本的 `TransactionInfo` 写入 batch。
    ///
    /// 函数只组装 batch，不更新 accumulator；外层提交路径必须同步调用
    /// `put_transaction_accumulator()`，使摘要和证明节点保持一致。
    pub(crate) fn put_transaction_info(
        version: Version,
        transaction_info: &TransactionInfo,
        batch: &mut SchemaBatch,
    ) -> Result<()> {
        batch.put::<TransactionInfoSchema>(&version, transaction_info)
    }

    /// 删除 `[begin, end)` 范围内的 `TransactionInfo`。
    ///
    /// 只有当对应交易 accumulator 证明和交易主表也低于最小可读版本时，调用方才能裁剪该范围。
    pub(crate) fn prune(begin: Version, end: Version, batch: &mut SchemaBatch) -> Result<()> {
        for version in begin..end {
            batch.delete::<TransactionInfoSchema>(&version)?;
        }
        Ok(())
    }
}
