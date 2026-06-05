// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    metrics::{APTOS_SCHEMADB_DELETES_SAMPLED, APTOS_SCHEMADB_PUT_BYTES_SAMPLED, TIMER},
    schema::{KeyCodec, Schema, ValueCodec},
    ColumnFamilyName, DB,
};
use aptos_drop_helper::DropHelper;
use aptos_metrics_core::{IntCounterVecHelper, TimerHelper};
use aptos_storage_interface::Result as DbResult;
use std::{
    collections::HashMap,
    fmt::{Debug, Formatter},
};

/// 一个写批次的采样统计。
///
/// 统计只记录每个 column family 的 put 字节数和 delete 次数，用于指标观测；它不影响
/// RocksDB write batch 的内容和提交顺序。
#[derive(Debug, Default)]
pub struct BatchStats {
    put_sizes: HashMap<ColumnFamilyName, Vec<usize>>,
    num_deletes: HashMap<ColumnFamilyName, usize>,
}

impl BatchStats {
    fn put(&mut self, cf_name: ColumnFamilyName, size: usize) {
        self.put_sizes.entry(cf_name).or_default().push(size);
    }

    fn delete(&mut self, cf_name: ColumnFamilyName) {
        *self.num_deletes.entry(cf_name).or_default() += 1
    }

    fn commit(&self) {
        for (cf_name, put_sizes) in &self.put_sizes {
            for put_size in put_sizes {
                APTOS_SCHEMADB_PUT_BYTES_SAMPLED.observe_with(&[cf_name], *put_size as f64);
            }
        }
        for (cf_name, num_deletes) in &self.num_deletes {
            APTOS_SCHEMADB_DELETES_SAMPLED.inc_with_by(&[cf_name], *num_deletes as u64);
        }
    }
}

#[derive(Debug)]
pub struct SampledBatchStats {
    inner: Option<BatchStats>,
}

impl SampledBatchStats {
    pub fn put(&mut self, cf_name: ColumnFamilyName, size: usize) {
        if let Some(inner) = self.inner.as_mut() {
            inner.put(cf_name, size)
        }
    }

    pub fn delete(&mut self, cf_name: ColumnFamilyName) {
        if let Some(inner) = self.inner.as_mut() {
            inner.delete(cf_name)
        }
    }

    pub fn commit(&self) {
        if let Some(inner) = self.inner.as_ref() {
            inner.commit()
        }
    }
}

impl Default for SampledBatchStats {
    fn default() -> Self {
        const SAMPLING_PCT: usize = 1;

        Self {
            inner: (rand::random::<usize>() % 100 < SAMPLING_PCT).then_some(Default::default()),
        }
    }
}

#[derive(Default)]
pub struct RawBatch {
    /// RocksDB 原生写批次，已经包含编码后的 raw key/value。
    pub inner: rocksdb::WriteBatch,
    /// 与该批次绑定的采样统计，提交后由 DB 统一上报。
    pub stats: SampledBatchStats,
}

/// 将 schema 层批次转换为 RocksDB 原生批次。
///
/// 转换过程中会解析 column family handle，但不会重新编码 key/value；编码边界在
/// [`WriteBatch::put`] 和 [`WriteBatch::delete`] 进入批次时已经完成。
pub trait IntoRawBatch {
    fn into_raw_batch(self, db: &DB) -> DbResult<RawBatch>;
}

impl IntoRawBatch for RawBatch {
    fn into_raw_batch(self, _db: &DB) -> DbResult<RawBatch> {
        Ok(self)
    }
}

pub trait WriteBatch: IntoRawBatch {
    fn stats(&mut self) -> &mut SampledBatchStats;

    /// 向批次加入插入或更新操作。
    ///
    /// key/value 在这里通过 schema codec 编码成 raw bytes，之后批次只按 bytes 处理。
    fn put<S: Schema>(&mut self, key: &S::Key, value: &S::Value) -> DbResult<()> {
        let key = <S::Key as KeyCodec<S>>::encode_key(key)?;
        let value = <S::Value as ValueCodec<S>>::encode_value(value)?;

        self.stats()
            .put(S::COLUMN_FAMILY_NAME, key.len() + value.len());
        self.raw_put(S::COLUMN_FAMILY_NAME, key, value)
    }

    fn raw_put(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>, value: Vec<u8>) -> DbResult<()>;

    /// 向批次加入删除操作。
    ///
    /// delete 只编码 key，不解读 value；是否存在由 RocksDB 提交时处理。
    fn delete<S: Schema>(&mut self, key: &S::Key) -> DbResult<()> {
        let key = <S::Key as KeyCodec<S>>::encode_key(key)?;

        self.stats().delete(S::COLUMN_FAMILY_NAME);
        self.raw_delete(S::COLUMN_FAMILY_NAME, key)
    }

    fn raw_delete(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>) -> DbResult<()>;
}

#[derive(Debug)]
pub enum WriteOp {
    Value { key: Vec<u8>, value: Vec<u8> },
    Deletion { key: Vec<u8> },
}

/// 可原子应用到 DB 的 schema 写批次。
///
/// `SchemaBatch` 先按 column family 暂存操作，再转换为 RocksDB `WriteBatch`。同一 column
/// family 内保持加入顺序；跨 column family 的整体原子性由 RocksDB write batch 提供。
#[derive(Debug, Default)]
pub struct SchemaBatch {
    rows: DropHelper<HashMap<ColumnFamilyName, Vec<WriteOp>>>,
    stats: SampledBatchStats,
}

impl SchemaBatch {
    /// 创建空批次。
    pub fn new() -> Self {
        Self::default()
    }

    /// 保留在结构体上的便捷方法，避免调用点显式写 trait 路径。
    pub fn put<S: Schema>(&mut self, key: &S::Key, value: &S::Value) -> DbResult<()> {
        <Self as WriteBatch>::put::<S>(self, key, value)
    }

    pub fn delete<S: Schema>(&mut self, key: &S::Key) -> DbResult<()> {
        <Self as WriteBatch>::delete::<S>(self, key)
    }
}

impl WriteBatch for SchemaBatch {
    fn stats(&mut self) -> &mut SampledBatchStats {
        &mut self.stats
    }

    fn raw_put(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>, value: Vec<u8>) -> DbResult<()> {
        self.rows
            .entry(cf_name)
            .or_default()
            .push(WriteOp::Value { key, value });

        Ok(())
    }

    fn raw_delete(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>) -> DbResult<()> {
        self.rows
            .entry(cf_name)
            .or_default()
            .push(WriteOp::Deletion { key });

        Ok(())
    }
}

impl IntoRawBatch for SchemaBatch {
    fn into_raw_batch(self, db: &DB) -> DbResult<RawBatch> {
        let labels = ["schema_batch_to_raw_batch", &db.name];
        let _timer = TIMER.timer_with(&labels);

        let Self { rows, stats } = self;

        let mut db_batch = rocksdb::WriteBatch::default();
        for (cf_name, rows) in rows.iter() {
            let cf_handle = db.get_cf_handle(cf_name)?;
            for write_op in rows {
                match write_op {
                    WriteOp::Value { key, value } => db_batch.put_cf(cf_handle, key, value),
                    WriteOp::Deletion { key } => db_batch.delete_cf(cf_handle, key),
                }
            }
        }

        Ok(RawBatch {
            inner: db_batch,
            stats,
        })
    }
}

/// 直接包装 RocksDB `WriteBatch` 的 schema 批次。
///
/// 它持有 DB 引用，以便每次 raw put/delete 时立即解析 column family handle。
pub struct NativeBatch<'db> {
    db: &'db DB,
    raw_batch: RawBatch,
}

impl Debug for NativeBatch<'_> {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "NativeBatch for DB {} ", self.db.name)
    }
}

impl<'db> NativeBatch<'db> {
    /// 创建绑定到指定 DB 的空原生批次。
    pub fn new(db: &'db DB) -> Self {
        Self {
            db,
            raw_batch: RawBatch::default(),
        }
    }
}

impl WriteBatch for NativeBatch<'_> {
    fn stats(&mut self) -> &mut SampledBatchStats {
        &mut self.raw_batch.stats
    }

    fn raw_put(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>, value: Vec<u8>) -> DbResult<()> {
        self.raw_batch
            .inner
            .put_cf(&self.db.get_cf_handle(cf_name)?, &key, &value);

        Ok(())
    }

    fn raw_delete(&mut self, cf_name: ColumnFamilyName, key: Vec<u8>) -> DbResult<()> {
        self.raw_batch
            .inner
            .delete_cf(&self.db.get_cf_handle(cf_name)?, &key);

        Ok(())
    }
}

impl IntoRawBatch for NativeBatch<'_> {
    fn into_raw_batch(self, _db: &DB) -> DbResult<RawBatch> {
        let Self { db: _, raw_batch } = self;

        Ok(raw_batch)
    }
}
