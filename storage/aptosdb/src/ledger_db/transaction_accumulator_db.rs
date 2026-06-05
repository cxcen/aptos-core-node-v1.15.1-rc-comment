// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::schema::{
    db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
    transaction_accumulator::TransactionAccumulatorSchema,
    transaction_accumulator_root_hash::TransactionAccumulatorRootHashSchema,
};
use anyhow::anyhow;
use aptos_accumulator::{HashReader, MerkleAccumulator};
use aptos_crypto::{
    hash::{CryptoHash, TransactionAccumulatorHasher},
    HashValue,
};
use aptos_schemadb::{batch::SchemaBatch, DB};
use aptos_storage_interface::Result;
use aptos_types::{
    proof::{
        definition::LeafCount, position::Position, AccumulatorConsistencyProof,
        TransactionAccumulatorProof, TransactionAccumulatorRangeProof,
    },
    transaction::{TransactionInfo, Version},
};
use std::{borrow::Borrow, path::Path, sync::Arc};

pub(crate) type Accumulator =
    MerkleAccumulator<TransactionAccumulatorDb, TransactionAccumulatorHasher>;

#[derive(Debug)]
pub(crate) struct TransactionAccumulatorDb {
    db: Arc<DB>,
}

impl TransactionAccumulatorDb {
    pub(super) fn new(db: Arc<DB>) -> Self {
        Self { db }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::TransactionAccumulatorPrunerProgress,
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

impl TransactionAccumulatorDb {
    /// 返回交易 accumulator 的 frozen subtree 根哈希，顺序为从左到右。
    ///
    /// `num_transactions` 表示当前账本包含的叶子数量，而不是最新版本号。返回值用于状态同步
    /// 和证明构造，调用方必须保证该叶子数已经被持久化，否则底层 `HashReader` 会报告缺失节点。
    pub fn get_frozen_subtree_hashes(&self, num_transactions: LeafCount) -> Result<Vec<HashValue>> {
        Accumulator::get_frozen_subtree_hashes(self, num_transactions).map_err(Into::into)
    }

    /// 返回 `version` 处交易相对于 `ledger_version` 账本根的 accumulator 证明。
    ///
    /// `ledger_version + 1` 会转换为叶子数量；调用方必须保证 `version <= ledger_version`，
    /// 且对应区间未被裁剪。证明只覆盖交易信息哈希在账本 accumulator 中的位置，不代表交易
    /// 输出或状态值本身已经被读取。
    pub fn get_transaction_proof(
        &self,
        version: Version,
        ledger_version: Version,
    ) -> Result<TransactionAccumulatorProof> {
        Accumulator::get_proof(self, ledger_version + 1 /* num_leaves */, version)
            .map_err(Into::into)
    }

    /// 返回从 `start_version` 开始连续 `num_txns` 笔交易相对于 `ledger_version` 的范围证明。
    ///
    /// `start_version = None` 表示从 accumulator 的起始边界构造证明。该证明用于批量同步或
    /// 交易范围响应，要求请求区间完全落在 `ledger_version` 已确认的叶子范围内。
    pub fn get_transaction_range_proof(
        &self,
        start_version: Option<Version>,
        num_txns: u64,
        ledger_version: Version,
    ) -> Result<TransactionAccumulatorRangeProof> {
        Accumulator::get_range_proof(
            self,
            ledger_version + 1, /* num_leaves */
            start_version,
            num_txns,
        )
        .map_err(Into::into)
    }

    /// 返回一致性证明，说明 `ledger_version` 的账本是从 `client_known_version` 单调扩展而来。
    ///
    /// 客户端未知版本时使用 `0` 个已知叶子。这里使用 `saturating_add(1)` 把版本转换为叶子数，
    /// 避免边界输入溢出；实际版本合法性仍由 accumulator 读取路径和上层账本信息校验负责。
    pub fn get_consistency_proof(
        &self,
        client_known_version: Option<Version>,
        ledger_version: Version,
    ) -> Result<AccumulatorConsistencyProof> {
        let client_known_num_leaves = client_known_version
            .map(|v| v.saturating_add(1))
            .unwrap_or(0);
        let ledger_num_leaves = ledger_version.saturating_add(1);
        Accumulator::get_consistency_proof(self, ledger_num_leaves, client_known_num_leaves)
            .map_err(Into::into)
    }

    /// 把从 `first_version` 开始的连续 `TransactionInfo` 哈希追加到 accumulator 写入 batch。
    ///
    /// 函数返回追加后的 root hash，但只把节点写入传入的 `SchemaBatch`，不会自行提交。外层必须
    /// 与 `TransactionInfoSchema`、交易输出和 ledger metadata 同一提交边界写入，才能保证崩溃
    /// 后证明节点和交易信息不会互相缺失。
    pub fn put_transaction_accumulator(
        &self,
        first_version: Version,
        txn_infos: &[impl Borrow<TransactionInfo>],
        transaction_accumulator_batch: &mut SchemaBatch,
    ) -> Result<HashValue> {
        let txn_hashes: Vec<HashValue> = txn_infos.iter().map(|t| t.borrow().hash()).collect();

        let (root_hash, writes) = Accumulator::append(
            self,
            first_version, /* num_existing_leaves */
            &txn_hashes,
        )?;
        writes.iter().try_for_each(|(pos, hash)| {
            transaction_accumulator_batch.put::<TransactionAccumulatorSchema>(pos, hash)
        })?;

        Ok(root_hash)
    }

    /// 返回指定版本对应的交易 accumulator 根哈希。
    ///
    /// 优先读取显式缓存的根哈希；缺失时根据 accumulator 节点重新计算。这里的 `version`
    /// 仍是交易版本，因此传给 accumulator 时转换为 `version + 1` 个叶子。
    pub fn get_root_hash(&self, version: Version) -> Result<HashValue> {
        if let Some(hash) = self
            .db
            .get::<TransactionAccumulatorRootHashSchema>(&version)?
        {
            return Ok(hash);
        }
        Accumulator::get_root_hash(self, version + 1).map_err(Into::into)
    }

    /// 删除 `[begin, end)` 版本范围内不再需要的交易 accumulator 节点。
    ///
    /// 为了避免每次都删除完整左子树，裁剪按奇数叶子推进：
    ///
    /// 1. 对每个奇数叶子，从叶子向上寻找第一个“作为父节点左孩子”的祖先；该祖先本身仍可能被
    ///    后续证明使用，因此不会被删除。
    /// 2. 从该祖先开始，沿右孩子方向向下，删除每一层左右孩子中已变为无用的节点，直到叶子。
    ///
    /// 偶数叶子对应的节点会在相邻奇数叶子的迭代中被处理。更多背景见
    /// https://github.com/aptos-labs/aptos-core/issues/1288。调用方必须保证目标范围已经低于
    /// 账本最小可读版本，否则会破坏历史交易证明。
    pub(crate) fn prune(begin: Version, end: Version, db_batch: &mut SchemaBatch) -> Result<()> {
        for version_to_delete in begin..end {
            db_batch.delete::<TransactionAccumulatorRootHashSchema>(&version_to_delete)?;
            // 偶数叶子的可删节点会在 `version + 1` 的奇数叶子迭代中统一删除。
            if version_to_delete % 2 == 0 {
                continue;
            }

            let first_ancestor_that_is_a_left_child =
                Self::find_first_ancestor_that_is_a_left_child(version_to_delete);

            // 前面跳过了地址为 2 的倍数的叶子，因此找到的第一个左孩子祖先必定位于叶子之上。
            assert!(!first_ancestor_that_is_a_left_child.is_leaf());

            let mut current = first_ancestor_that_is_a_left_child;
            while !current.is_leaf() {
                db_batch.delete::<TransactionAccumulatorSchema>(&current.left_child())?;
                db_batch.delete::<TransactionAccumulatorSchema>(&current.right_child())?;
                current = current.right_child();
            }
        }
        Ok(())
    }

    /// 返回从给定叶子向上遇到的第一个“作为父节点左孩子”的祖先位置。
    fn find_first_ancestor_that_is_a_left_child(version: Version) -> Position {
        // 位置计算依赖三条性质：
        // - 某层节点的位置除以 2 后向下取整，就是父节点在上一层的位置。
        // - 如果节点是父节点的左孩子，它在本层的位置一定是 2 的倍数。
        // - “层内位置”从 0 开始计数，例如：
        //                a（层内位置 = 0）
        //         /                                \
        //    b（层内位置 = 0）          c（层内位置 = 1）
        //
        // 因此可以不断把叶子版本除以 2 来向上找祖先，直到得到 2 的倍数。除法次数就是祖先
        // 所在层级，剩余值就是祖先的层内位置。
        let first_ancestor_that_is_a_left_child_level = version.trailing_ones();
        let index_in_level = version >> first_ancestor_that_is_a_left_child_level;
        Position::from_level_and_pos(first_ancestor_that_is_a_left_child_level, index_in_level)
    }
}

impl HashReader for TransactionAccumulatorDb {
    fn get(&self, position: Position) -> Result<HashValue, anyhow::Error> {
        self.db
            .get::<TransactionAccumulatorSchema>(&position)?
            .ok_or_else(|| anyhow!("{} does not exist.", position))
    }
}
