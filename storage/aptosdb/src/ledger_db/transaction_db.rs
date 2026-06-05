// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::OTHER_TIMERS_SECONDS,
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        transaction::TransactionSchema,
        transaction_by_hash::TransactionByHashSchema,
        transaction_summaries_by_account::TransactionSummariesByAccountSchema,
    },
    utils::iterators::ExpectContinuousVersions,
};
use aptos_crypto::hash::HashValue;
use aptos_db_indexer_schemas::schema::ordered_transaction_by_account::OrderedTransactionByAccountSchema;
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::{
    batch::{NativeBatch, SchemaBatch, WriteBatch},
    ReadOptions, DB,
};
use aptos_storage_interface::{AptosDbError, Result};
use aptos_types::transaction::{IndexedTransactionSummary, ReplayProtector, Transaction, Version};
use rayon::prelude::*;
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct TransactionDb {
    db: Arc<DB>,
}

impl TransactionDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionPrunerProgress,
            &DbMetadataValue::Version(version),
        )
    }

    pub(crate) fn db(&self) -> &DB {
        &self.db
    }

    pub(crate) fn write_schemas(&self, batch: SchemaBatch) -> Result<()> {
        self.db.write_schemas(batch)
    }

    /// 返回指定版本的已提交交易。
    ///
    /// 版本是账本提交后的全局连续序号；如果该版本已经被裁剪或尚未提交，会返回 `NotFound`。
    /// 返回值为反序列化后的 `Transaction`，不借用底层 RocksDB 数据。
    pub(crate) fn get_transaction(&self, version: Version) -> Result<Transaction> {
        self.db
            .get::<TransactionSchema>(&version)?
            .ok_or_else(|| AptosDbError::NotFound(format!("Txn {version}")))
    }

    /// 返回从 `start_version` 开始、最多 `num_transactions` 笔连续交易的迭代器。
    ///
    /// 迭代器会检查版本连续性；如果中途缺少某个版本，会在迭代时返回错误。该方法适合状态同步
    /// 和 REST 范围读取，调用方需要保证请求范围没有跨过裁剪边界。
    pub(crate) fn get_transaction_iter(
        &self,
        start_version: Version,
        num_transactions: usize,
    ) -> Result<impl Iterator<Item = Result<Transaction>> + '_> {
        self.get_transaction_iter_with_opts(start_version, num_transactions, ReadOptions::default())
    }

    /// 与 `get_transaction_iter()` 相同，但使用调用方提供的 `ReadOptions`。
    ///
    /// `ReadOptions` 被移动进 RocksDB iterator；常见用途是后台批量扫描时关闭 cache fill，
    /// 让裁剪或同步读取不干扰前台查询缓存。
    pub(crate) fn get_transaction_iter_with_opts(
        &self,
        start_version: Version,
        num_transactions: usize,
        opts: ReadOptions,
    ) -> Result<impl Iterator<Item = Result<Transaction>> + '_> {
        let mut iter = self.db.iter_with_opts::<TransactionSchema>(opts)?;
        iter.seek(&start_version)?;
        iter.expect_continuous_versions(start_version, num_transactions)
    }

    /// 按交易哈希查找版本，并用 `ledger_version` 限制可见上界。
    ///
    /// 哈希索引可能已经包含更高版本的预写入数据；只有索引版本不超过调用方声明的账本版本时
    /// 才返回，避免读请求越过已证明的 ledger info 边界。
    pub(crate) fn get_transaction_version_by_hash(
        &self,
        hash: &HashValue,
        ledger_version: Version,
    ) -> Result<Option<Version>> {
        Ok(match self.db.get::<TransactionByHashSchema>(hash)? {
            Some(version) if version <= ledger_version => Some(version),
            _ => None,
        })
    }

    pub(crate) fn commit_transactions(
        &self,
        first_version: Version,
        transactions: &[Transaction],
        skip_index: bool,
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transactions"]);
        let chunk_size = transactions.len() / 4 + 1;
        let batches = transactions
            .par_chunks(chunk_size)
            .enumerate()
            .map(|(chunk_index, txns_in_chunk)| -> Result<NativeBatch> {
                let mut batch = self.db().new_native_batch();
                let chunk_first_version = first_version + (chunk_size * chunk_index) as u64;
                txns_in_chunk
                    .iter()
                    .enumerate()
                    .try_for_each(|(i, txn)| -> Result<()> {
                        self.put_transaction(
                            chunk_first_version + i as u64,
                            txn,
                            skip_index,
                            &mut batch,
                        )?;

                        Ok(())
                    })?;
                Ok(batch)
            })
            .collect::<Result<Vec<_>>>()?;

        // 目前按顺序提交各个 batch。并行提交可能短暂制造版本空洞；即使进度元数据最终能兜底，
        // 交易表属于账本可见面，除非这里成为明确的生产瓶颈，否则优先保持物理写入顺序简单。
        {
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_transactions___commit"]);
            for batch in batches {
                self.db().write_schemas(batch)?
            }
            Ok(())
        }
    }

    /// 把指定版本的交易及其查询索引写入 batch。
    ///
    /// `skip_index` 用于恢复或迁移路径；正常提交时会维护按账户序号、按账户摘要和按哈希查询的
    /// 索引。函数不提交 batch，调用方必须把交易、交易信息、写集和 metadata 放在同一提交流程中。
    pub(crate) fn put_transaction(
        // TODO(grao): 评估是否移除 `&self`；当前实现只使用 schema 编码能力，不读取实例状态。
        &self,
        version: Version,
        transaction: &Transaction,
        skip_index: bool,
        batch: &mut impl WriteBatch,
    ) -> Result<()> {
        if !skip_index {
            if let Some(txn) = transaction.try_as_signed_user_txn() {
                if let ReplayProtector::SequenceNumber(seq_num) = txn.replay_protector() {
                    batch.put::<OrderedTransactionByAccountSchema>(
                        &(txn.sender(), seq_num),
                        &version,
                    )?;
                }
            }
        }

        let transaction_hash = transaction.committed_hash();

        if let Some(signed_txn) = transaction.try_as_signed_user_txn() {
            let txn_summary = IndexedTransactionSummary::V1 {
                sender: signed_txn.sender(),
                replay_protector: signed_txn.replay_protector(),
                version,
                transaction_hash,
            };
            batch.put::<TransactionSummariesByAccountSchema>(
                &(signed_txn.sender(), version),
                &txn_summary,
            )?;
        }
        batch.put::<TransactionByHashSchema>(&transaction_hash, &version)?;
        batch.put::<TransactionSchema>(&version, transaction)?;

        Ok(())
    }

    /// 删除 `[begin, end)` 范围内的交易主表数据。
    ///
    /// 该函数只删除 `TransactionSchema`，哈希等二级索引由独立裁剪函数处理，便于裁剪器分批控制
    /// 读交易、删索引和删主表的顺序。
    pub(crate) fn prune_transactions(
        &self,
        begin: Version,
        end: Version,
        db_batch: &mut SchemaBatch,
    ) -> Result<()> {
        for version in begin..end {
            db_batch.delete::<TransactionSchema>(&version)?;
        }
        Ok(())
    }

    /// 根据交易哈希列表删除 `TransactionByHashSchema` 索引。
    ///
    /// 调用方通常先从待裁剪版本读取交易得到哈希，再调用本函数删除索引；这里不重新读取主表，
    /// 避免主表和索引裁剪之间产生额外 RocksDB 扫描。
    pub(crate) fn prune_transaction_by_hash_indices(
        &self,
        transaction_hashes: impl Iterator<Item = HashValue>,
        db_batch: &mut SchemaBatch,
    ) -> Result<()> {
        for hash in transaction_hashes {
            db_batch.delete::<TransactionByHashSchema>(&hash)?;
        }
        Ok(())
    }
}
