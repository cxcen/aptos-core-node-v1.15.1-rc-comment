// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::OTHER_TIMERS_SECONDS,
    schema::{
        db_metadata::{DbMetadataKey, DbMetadataSchema, DbMetadataValue},
        write_set::{encode_write_set, WriteSetSchema},
        WRITE_SET_CF_NAME,
    },
    utils::iterators::ExpectContinuousVersions,
};
use aptos_metrics_core::TimerHelper;
use aptos_schemadb::{
    batch::{SchemaBatch, WriteBatch},
    schema::KeyCodec,
    ReadOptions, DB,
};
use aptos_storage_interface::{db_ensure as ensure, AptosDbError, Result};
use aptos_types::{
    transaction::{TransactionOutput, Version},
    write_set::WriteSet,
};
use rayon::prelude::*;
use std::{path::Path, sync::Arc};

#[derive(Debug)]
pub(crate) struct WriteSetDb {
    db: Arc<DB>,
    persist_hotness: bool,
}

impl WriteSetDb {
    pub(super) fn new(db: Arc<DB>, persist_hotness: bool) -> Self {
        Self {
            db,
            persist_hotness,
        }
    }

    pub(super) fn create_checkpoint(&self, path: impl AsRef<Path>) -> Result<()> {
        self.db.create_checkpoint(path)
    }

    pub(super) fn write_pruner_progress(&self, version: Version) -> Result<()> {
        self.db.put::<DbMetadataSchema>(
            &DbMetadataKey::WriteSetPrunerProgress,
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

impl WriteSetDb {
    /// 返回指定版本交易执行产生的 `WriteSet`。
    ///
    /// 该数据是 VM 输出落库后的状态写集合，不包含完整 `TransactionOutput` 的事件或 gas 信息。
    /// 版本不存在时返回 `NotFound`，调用方需要区分“尚未提交”和“已被裁剪”的场景。
    pub(crate) fn get_write_set(&self, version: Version) -> Result<WriteSet> {
        self.db
            .get::<WriteSetSchema>(&version)?
            .ok_or_else(|| AptosDbError::NotFound(format!("WriteSet at version {}", version)))
    }

    /// 返回从 `start_version` 开始连续 `num_transactions` 个版本的写集迭代器。
    ///
    /// 迭代器会校验版本连续性；如果中间版本缺失，会在消费迭代器时返回错误。返回项拥有
    /// `WriteSet`，不会借用底层 RocksDB value。
    pub(crate) fn get_write_set_iter(
        &self,
        start_version: Version,
        num_transactions: usize,
    ) -> Result<impl Iterator<Item = Result<WriteSet>> + '_> {
        self.get_write_set_iter_with_opts(start_version, num_transactions, ReadOptions::default())
    }

    /// 与 `get_write_set_iter()` 相同，但使用调用方提供的 `ReadOptions`。
    ///
    /// 后台同步或裁剪读取可以通过该入口调整 cache 行为；`ReadOptions` 的所有权随 iterator
    /// 一起进入 RocksDB，不需要调用方额外维护生命周期。
    pub(crate) fn get_write_set_iter_with_opts(
        &self,
        start_version: Version,
        num_transactions: usize,
        opts: ReadOptions,
    ) -> Result<impl Iterator<Item = Result<WriteSet>> + '_> {
        let mut iter = self.db.iter_with_opts::<WriteSetSchema>(opts)?;
        iter.seek(&start_version)?;
        iter.expect_continuous_versions(start_version, num_transactions)
    }

    /// 返回半开区间 `[begin_version, end_version)` 内的写集。
    ///
    /// `begin_version == end_version` 时返回空 `Vec`；`begin_version > end_version` 是调用错误。
    /// 函数按版本逐个校验实际 key，防止 RocksDB 迭代器因为裁剪空洞而静默返回后续版本的数据。
    pub(crate) fn get_write_sets(
        &self,
        begin_version: Version,
        end_version: Version,
    ) -> Result<Vec<WriteSet>> {
        if begin_version == end_version {
            return Ok(Vec::new());
        }
        ensure!(
            begin_version < end_version,
            "begin_version {} >= end_version {}",
            begin_version,
            end_version
        );

        let mut iter = self.db.iter::<WriteSetSchema>()?;
        iter.seek(&begin_version)?;

        let mut ret = Vec::with_capacity((end_version - begin_version) as usize);
        for current_version in begin_version..end_version {
            let (version, write_set) = iter.next().transpose()?.ok_or_else(|| {
                AptosDbError::NotFound(format!("Write set missing for version {}", current_version))
            })?;
            ensure!(
                version == current_version,
                "Write set missing for version {}, got version {}",
                current_version,
                version,
            );
            ret.push(write_set);
        }

        Ok(ret)
    }

    /// 将从 `first_version` 开始的连续交易输出写集提交到数据库。
    ///
    /// 写入准备阶段可并行编码各分片 batch，但最终写入仍由外层顺序执行，确保物理版本不会出现
    /// 可观察空洞。`persist_hotness` 在构造 `WriteSetDb` 时确定，控制是否把热度信息编码进写集。
    pub(crate) fn commit_write_sets(
        &self,
        first_version: Version,
        transaction_outputs: &[TransactionOutput],
    ) -> Result<()> {
        let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_write_sets"]);

        let persist_hotness = self.persist_hotness;
        let chunk_size = transaction_outputs.len() / 4 + 1;
        let batches = transaction_outputs
            .par_chunks(chunk_size)
            .enumerate()
            .map(|(chunk_idx, chunk)| {
                let mut batch = self.db().new_native_batch();
                let chunk_first_version = first_version + (chunk_idx * chunk_size) as Version;

                chunk.iter().enumerate().try_for_each(|(i, txn_out)| {
                    Self::put_write_set(
                        chunk_first_version + i as Version,
                        txn_out.write_set(),
                        &mut batch,
                        persist_hotness,
                    )
                })?;
                Ok(batch)
            })
            .collect::<Result<Vec<_>>>()?;

        {
            let _timer = OTHER_TIMERS_SECONDS.timer_with(&["commit_write_sets___commit"]);
            for batch in batches {
                self.db().write_schemas(batch)?
            }
            Ok(())
        }
    }

    /// 将指定版本的写集写入传入 batch。
    ///
    /// 当 `persist_hotness` 为真时，需要绕过 schema 默认编码接口，因为默认 `ValueCodec`
    /// 无法携带热度编码开关；此时直接编码 key/value 并调用 `raw_put`，同时手动更新 batch 统计。
    pub(crate) fn put_write_set(
        version: Version,
        write_set: &WriteSet,
        batch: &mut impl WriteBatch,
        persist_hotness: bool,
    ) -> Result<()> {
        if persist_hotness {
            // `ValueCodec::encode_value` 的签名无法传入热度开关，因此这里用 `encode_write_set`
            // 加 `raw_put` 保持列族不变，只替换 value 编码路径。
            let key_bytes = <Version as KeyCodec<WriteSetSchema>>::encode_key(&version)?;
            let value_bytes = encode_write_set(write_set, /*persist_hotness=*/ true)?;
            batch
                .stats()
                .put(WRITE_SET_CF_NAME, key_bytes.len() + value_bytes.len());
            batch.raw_put(WRITE_SET_CF_NAME, key_bytes, value_bytes)
        } else {
            batch.put::<WriteSetSchema>(&version, write_set)
        }
    }

    /// 删除 `[begin, end)` 范围内的写集记录。
    ///
    /// 调用方必须保证该范围低于写集最小可读版本；本函数只把删除操作放入 batch，不提交，也不
    /// 更新 pruner progress。
    pub(crate) fn prune(begin: Version, end: Version, db_batch: &mut SchemaBatch) -> Result<()> {
        for version in begin..end {
            db_batch.delete::<WriteSetSchema>(&version)?;
        }
        Ok(())
    }
}
