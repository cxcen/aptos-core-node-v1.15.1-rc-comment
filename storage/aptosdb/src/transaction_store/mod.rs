// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件定义与已提交签名交易相关的 transaction store API。
//!
//! 这里维护账户维度的交易索引和摘要索引，reader 用它按 account/sequence/version 查询交易；
//! pruner 也通过同一索引删除历史版本，保证 ledger 可读窗口与账户索引一致。

use crate::{
    ledger_db::LedgerDb,
    schema::transaction_summaries_by_account::TransactionSummariesByAccountSchema,
    utils::iterators::AccountTransactionSummariesIter,
};
use aptos_db_indexer_schemas::schema::ordered_transaction_by_account::OrderedTransactionByAccountSchema;
#[cfg(test)]
use aptos_db_indexer_schemas::utils::AccountOrderedTransactionsIter;
use aptos_schemadb::{batch::SchemaBatch, iterator::ScanDirection};
#[cfg(test)]
use aptos_storage_interface::AptosDbError;
use aptos_storage_interface::Result;
use aptos_types::{
    account_address::AccountAddress,
    transaction::{ReplayProtector, Transaction, Version},
};
use std::sync::Arc;

#[cfg(test)]
mod test;
#[derive(Clone, Debug)]
pub struct TransactionStore {
    ledger_db: Arc<LedgerDb>,
}

impl TransactionStore {
    pub fn new(ledger_db: Arc<LedgerDb>) -> Self {
        Self { ledger_db }
    }

    /// 按发送方 `address` 和 `sequence_number` 查询交易版本，并受 `ledger_version` 上界约束。
    #[cfg(test)]
    pub fn get_account_ordered_transaction_version(
        &self,
        address: AccountAddress,
        sequence_number: u64,
        ledger_version: Version,
    ) -> Result<Option<Version>> {
        if let Some(version) =
            self.ledger_db
                .transaction_db_raw()
                .get::<OrderedTransactionByAccountSchema>(&(address, sequence_number))?
        {
            if version <= ledger_version {
                return Ok(Some(version));
            }
        }
        Ok(None)
    }

    /// 返回账户交易迭代器，产出 `(sequence_number, version)`。
    ///
    /// 结果从不小于 `min_seq_num` 的 sequence number 开始，最多返回 `num_versions` 条，且交易版本
    /// 不超过 `ledger_version`。返回的 sequence number 保证连续，即
    /// `seq_num_{i} + 1 = seq_num_{i+1}`。
    #[cfg(test)]
    pub fn get_account_ordered_transactions_iter(
        &self,
        address: AccountAddress,
        min_seq_num: u64,
        num_versions: u64,
        ledger_version: Version,
    ) -> Result<AccountOrderedTransactionsIter<'_>> {
        let mut iter = self
            .ledger_db
            .transaction_db_raw()
            .iter::<OrderedTransactionByAccountSchema>()?;
        iter.seek(&(address, min_seq_num))?;
        Ok(AccountOrderedTransactionsIter::new(
            iter,
            address,
            min_seq_num
                .checked_add(num_versions)
                .ok_or(AptosDbError::TooManyRequested(min_seq_num, num_versions))?,
            ledger_version,
        ))
    }

    // TODO[Orderless]: 扩展接口，让调用方也可以指定 chain timestamp 范围。
    pub fn get_account_transaction_summaries_iter(
        &self,
        address: AccountAddress,
        start_version: Option<u64>,
        end_version: Option<u64>,
        limit: u64,
        ledger_version: Version,
    ) -> Result<AccountTransactionSummariesIter<'_>> {
        // Question[Orderless]: 指定 start version 时当前从 start version 向前扫；未指定 start
        // version 时则反向扫描以返回最近交易。这个接口形状不理想，后续可考虑让 API 显式传入扫描方向。
        if let Some(sv) = start_version {
            let mut iter = self
                .ledger_db
                .transaction_db_raw()
                .iter::<TransactionSummariesByAccountSchema>()?;
            iter.seek(&(address, sv))?;
            Ok(AccountTransactionSummariesIter::new(
                iter,
                address,
                start_version,
                end_version,
                limit,
                ScanDirection::Forward,
                ledger_version,
            ))
        } else if let Some(ev) = end_version {
            let mut iter = self
                .ledger_db
                .transaction_db_raw()
                .rev_iter::<TransactionSummariesByAccountSchema>()?;
            iter.seek_for_prev(&(address, ev))?;
            Ok(AccountTransactionSummariesIter::new(
                iter,
                address,
                start_version,
                end_version,
                limit,
                ScanDirection::Backward,
                ledger_version,
            ))
        } else {
            let mut iter = self
                .ledger_db
                .transaction_db_raw()
                .rev_iter::<TransactionSummariesByAccountSchema>()?;
            iter.seek_for_prev(&(address, u64::MAX))?;
            Ok(AccountTransactionSummariesIter::new(
                iter,
                address,
                start_version,
                Some(u64::MAX),
                limit,
                ScanDirection::Backward,
                ledger_version,
            ))
        }
    }

    /// 根据交易列表裁剪 account -> sequence number -> version 索引。
    pub fn prune_transaction_by_account(
        &self,
        transactions: &[(Version, Transaction)],
        db_batch: &mut SchemaBatch,
    ) -> Result<()> {
        for (_, transaction) in transactions {
            if let Some(txn) = transaction.try_as_signed_user_txn() {
                if let ReplayProtector::SequenceNumber(seq_num) = txn.replay_protector() {
                    db_batch
                        .delete::<OrderedTransactionByAccountSchema>(&(txn.sender(), seq_num))?;
                }
            }
        }
        Ok(())
    }

    pub fn prune_transaction_summaries_by_account(
        &self,
        transactions: &[(Version, Transaction)],
        db_batch: &mut SchemaBatch,
    ) -> Result<()> {
        for (version, transaction) in transactions {
            if let Some(txn) = transaction.try_as_signed_user_txn() {
                db_batch
                    .delete::<TransactionSummariesByAccountSchema>(&(txn.sender(), *version))?;
            }
        }
        Ok(())
    }
}
