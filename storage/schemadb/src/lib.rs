// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 本库在 [RocksDB](https://rocksdb.org/) 之上提供 schema 化 DB。
//!
//! `Schema` 把 column family、key 类型和值类型绑定在一起，所有公开读写接口都会先调用
//! `KeyCodec`/`ValueCodec`，避免调用方直接传 raw bytes。不同数据种类必须放入不同 column
//! family；新增 schema 时应使用 [`define_schema!`] 声明名称、key/value 类型和 column
//! family 名称。key 的字节编码同时决定 RocksDB 的迭代顺序，因此编码实现是存储协议的一部分。

mod metrics;
#[macro_use]
pub mod schema;
pub mod batch;
pub mod iterator;

use crate::{
    metrics::{
        APTOS_SCHEMADB_BATCH_COMMIT_BYTES, APTOS_SCHEMADB_BATCH_COMMIT_LATENCY_SECONDS,
        APTOS_SCHEMADB_GET_BYTES, APTOS_SCHEMADB_GET_LATENCY_SECONDS, APTOS_SCHEMADB_ITER_BYTES,
        APTOS_SCHEMADB_ITER_LATENCY_SECONDS, APTOS_SCHEMADB_SEEK_LATENCY_SECONDS,
    },
    schema::{KeyCodec, Schema, SeekKeyCodec, ValueCodec},
};
use anyhow::format_err;
use aptos_logger::prelude::*;
use aptos_metrics_core::TimerHelper;
use aptos_storage_interface::{AptosDbError, Result as DbResult};
use batch::{IntoRawBatch, NativeBatch, WriteBatch};
use iterator::{ScanDirection, SchemaIterator};
/// RocksDB 类型重导出。
///
/// 这些类型用于配置 snapshot、cache、column family 等底层选项；schema 层不重新包装它们。
pub use rocksdb::{
    statistics::Ticker, BlockBasedIndexType, BlockBasedOptions, Cache, ColumnFamilyDescriptor,
    DBCompressionType, Env, Options, ReadOptions, SliceTransform, DEFAULT_COLUMN_FAMILY_NAME,
};
use rocksdb::{ErrorKind, WriteOptions};
use std::{collections::HashSet, fmt, iter::Iterator, path::Path};

pub type ColumnFamilyName = &'static str;

#[derive(Debug)]
enum OpenMode<'a> {
    ReadWrite,
    ReadOnly,
    Secondary(&'a Path),
}

/// 按 [`Schema`] 约束读写的 RocksDB wrapper。
pub struct DB {
    name: String, // 日志和指标标签使用的 DB 名称。
    inner: rocksdb::DB,
    opts: Options, // 保留给 RocksDB statistics / ticker 读取使用。
}

impl fmt::Debug for DB {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DB").field("name", &self.name).finish()
    }
}

impl DB {
    pub fn open(
        path: impl AsRef<Path>,
        name: &str,
        column_families: Vec<ColumnFamilyName>,
        db_opts: Options,
    ) -> DbResult<Self> {
        Self::open_impl(path, name, column_families, db_opts, OpenMode::ReadWrite)
    }

    pub fn open_readonly(
        path: impl AsRef<Path>,
        name: &str,
        column_families: Vec<ColumnFamilyName>,
        db_opts: Options,
    ) -> DbResult<Self> {
        Self::open_impl(path, name, column_families, db_opts, OpenMode::ReadOnly)
    }

    pub fn open_cf(
        db_opts: Options,
        path: impl AsRef<Path>,
        name: &str,
        cfds: Vec<ColumnFamilyDescriptor>,
    ) -> DbResult<DB> {
        Self::open_cf_impl(db_opts, path, name, cfds, OpenMode::ReadWrite)
    }

    /// 以 readonly 模式打开 DB。
    ///
    /// 该模式仍假定同一 DB 只有一个主进程打开；需要跟随主库读取时使用
    /// `open_cf_as_secondary`。
    pub fn open_cf_readonly(
        opts: Options,
        path: impl AsRef<Path>,
        name: &str,
        cfds: Vec<ColumnFamilyDescriptor>,
    ) -> DbResult<DB> {
        Self::open_cf_impl(opts, path, name, cfds, OpenMode::ReadOnly)
    }

    pub fn open_cf_as_secondary<P: AsRef<Path>>(
        opts: Options,
        primary_path: P,
        secondary_path: P,
        name: &str,
        cfds: Vec<ColumnFamilyDescriptor>,
    ) -> DbResult<DB> {
        Self::open_cf_impl(
            opts,
            primary_path,
            name,
            cfds,
            OpenMode::Secondary(secondary_path.as_ref()),
        )
    }

    fn open_impl(
        path: impl AsRef<Path>,
        name: &str,
        column_families: Vec<ColumnFamilyName>,
        db_opts: Options,
        open_mode: OpenMode,
    ) -> DbResult<Self> {
        let db = DB::open_cf_impl(
            db_opts,
            path,
            name,
            column_families
                .iter()
                .map(|cf_name| {
                    let mut cf_opts = Options::default();
                    cf_opts.set_compression_type(DBCompressionType::Lz4);
                    ColumnFamilyDescriptor::new((*cf_name).to_string(), cf_opts)
                })
                .collect(),
            open_mode,
        )?;
        Ok(db)
    }

    fn open_cf_impl(
        db_opts: Options,
        path: impl AsRef<Path>,
        name: &str,
        cfds: Vec<ColumnFamilyDescriptor>,
        open_mode: OpenMode,
    ) -> DbResult<DB> {
        // 首次打开 DB 时还没有 CF 列表，`list_cf` 失败可视为没有已存在 CF。
        let existing_cfs: HashSet<String> = rocksdb::DB::list_cf(&db_opts, path.de_unc())
            .unwrap_or_default()
            .into_iter()
            .collect();
        let requested_cfs: HashSet<String> =
            cfds.iter().map(|cfd| cfd.name().to_string()).collect();
        let missing_cfs: HashSet<&str> = requested_cfs
            .difference(&existing_cfs)
            .map(|cf| {
                warn!("Missing CF: {}", cf);
                cf.as_ref()
            })
            .collect();
        let unrecognized_cfs = existing_cfs.difference(&requested_cfs);

        let all_cfds = cfds
            .into_iter()
            .chain(unrecognized_cfs.map(Self::cfd_for_unrecognized_cf));

        let inner = {
            use rocksdb::DB;
            use OpenMode::*;

            match open_mode {
                ReadWrite => DB::open_cf_descriptors(&db_opts, path.de_unc(), all_cfds),
                ReadOnly => {
                    DB::open_cf_descriptors_read_only(
                        &db_opts,
                        path.de_unc(),
                        all_cfds.filter(|cfd| !missing_cfs.contains(cfd.name())),
                        false, /* error_if_log_file_exist */
                    )
                },
                Secondary(secondary_path) => DB::open_cf_descriptors_as_secondary(
                    &db_opts,
                    path.de_unc(),
                    secondary_path,
                    all_cfds,
                ),
            }
        }
        .into_db_res()?;

        Ok(Self::log_construct(name, open_mode, inner, db_opts))
    }

    fn cfd_for_unrecognized_cf(cf: &String) -> ColumnFamilyDescriptor {
        warn!("Unrecognized CF: {}", cf);

        let mut cf_opts = Options::default();
        cf_opts.set_compression_type(DBCompressionType::Lz4);
        ColumnFamilyDescriptor::new(cf.to_string(), cf_opts)
    }

    fn log_construct(name: &str, open_mode: OpenMode, inner: rocksdb::DB, opts: Options) -> DB {
        info!(
            rocksdb_name = name,
            open_mode = ?open_mode,
            "Opened RocksDB."
        );
        DB {
            name: name.to_string(),
            inner,
            opts,
        }
    }

    /// 按 schema key 读取单条记录。
    ///
    /// 返回 `None` 表示 RocksDB 中没有该 key；若 value 本身是 `Option<T>`，仍会通过
    /// `ValueCodec` 解码出 schema 语义上的 `None`。
    pub fn get<S: Schema>(&self, schema_key: &S::Key) -> DbResult<Option<S::Value>> {
        let _timer = APTOS_SCHEMADB_GET_LATENCY_SECONDS.timer_with(&[S::COLUMN_FAMILY_NAME]);

        let k = <S::Key as KeyCodec<S>>::encode_key(schema_key)?;
        let cf_handle = self.get_cf_handle(S::COLUMN_FAMILY_NAME)?;

        let result = self.inner.get_cf(cf_handle, k).into_db_res()?;
        APTOS_SCHEMADB_GET_BYTES.observe_with(
            &[S::COLUMN_FAMILY_NAME],
            result.as_ref().map_or(0.0, |v| v.len() as f64),
        );

        result
            .map(|raw_value| <S::Value as ValueCodec<S>>::decode_value(&raw_value))
            .transpose()
            .map_err(Into::into)
    }

    pub fn new_native_batch(&self) -> NativeBatch<'_> {
        NativeBatch::new(self)
    }

    /// 写入单条记录。
    pub fn put<S: Schema>(&self, key: &S::Key, value: &S::Value) -> DbResult<()> {
        // 单条写入也走 batch，统一统计计数并复用提交路径。
        let mut batch = self.new_native_batch();
        batch.put::<S>(key, value)?;
        self.write_schemas(batch)
    }

    /// 删除单条记录。
    pub fn delete<S: Schema>(&self, key: &S::Key) -> DbResult<()> {
        // 单条删除也走 batch，统一统计计数并复用提交路径。
        let mut batch = self.new_native_batch();
        batch.delete::<S>(key)?;
        self.write_schemas(batch)
    }

    fn iter_with_direction<S: Schema>(
        &self,
        opts: ReadOptions,
        direction: ScanDirection,
    ) -> DbResult<SchemaIterator<'_, S>> {
        let cf_handle = self.get_cf_handle(S::COLUMN_FAMILY_NAME)?;
        Ok(SchemaIterator::new(
            self.inner.raw_iterator_cf_opt(cf_handle, opts),
            direction,
        ))
    }

    /// 返回某个 schema 上的正向 [`SchemaIterator`]。
    pub fn iter<S: Schema>(&self) -> DbResult<SchemaIterator<'_, S>> {
        self.iter_with_opts(ReadOptions::default())
    }

    /// 使用非默认 ReadOptions，返回某个 schema 上的正向 [`SchemaIterator`]。
    pub fn iter_with_opts<S: Schema>(&self, opts: ReadOptions) -> DbResult<SchemaIterator<'_, S>> {
        self.iter_with_direction::<S>(opts, ScanDirection::Forward)
    }

    /// 返回某个 schema 上的反向 [`SchemaIterator`]。
    pub fn rev_iter<S: Schema>(&self) -> DbResult<SchemaIterator<'_, S>> {
        self.rev_iter_with_opts(ReadOptions::default())
    }

    /// 使用非默认 ReadOptions，返回某个 schema 上的反向 [`SchemaIterator`]。
    pub fn rev_iter_with_opts<S: Schema>(
        &self,
        opts: ReadOptions,
    ) -> DbResult<SchemaIterator<'_, S>> {
        self.iter_with_direction::<S>(opts, ScanDirection::Backward)
    }

    fn write_schemas_inner(&self, batch: impl IntoRawBatch, option: &WriteOptions) -> DbResult<()> {
        let labels = [self.name.as_str()];
        let _timer = APTOS_SCHEMADB_BATCH_COMMIT_LATENCY_SECONDS.timer_with(&labels);

        let raw_batch = batch.into_raw_batch(self)?;

        let serialized_size = raw_batch.inner.size_in_bytes();
        self.inner
            .write_opt(raw_batch.inner, option)
            .into_db_res()?;

        raw_batch.stats.commit();
        APTOS_SCHEMADB_BATCH_COMMIT_BYTES.observe_with(&[&self.name], serialized_size as f64);

        Ok(())
    }

    /// 写入一个 schema 批次中的多条记录。
    ///
    /// `IntoRawBatch` 在这里完成 RocksDB `WriteBatch` 转换；之后由 RocksDB 保证该批次
    /// 内所有 column family 操作的原子提交。
    pub fn write_schemas(&self, batch: impl IntoRawBatch) -> DbResult<()> {
        self.write_schemas_inner(batch, &sync_write_option())
    }

    /// 在 write option 中不设置 sync flag 进行写入。
    /// 如果该 flag 为 false 且机器崩溃，最近的一些写入可能丢失。
    /// 注意，如果只是进程崩溃（即机器没有重启），即使 sync==false 也不会丢失写入。
    pub fn write_schemas_relaxed(&self, batch: impl IntoRawBatch) -> DbResult<()> {
        self.write_schemas_inner(batch, &WriteOptions::default())
    }

    fn get_cf_handle(&self, cf_name: &str) -> DbResult<&rocksdb::ColumnFamily> {
        self.inner
            .cf_handle(cf_name)
            .ok_or_else(|| {
                format_err!(
                    "DB::cf_handle not found for column family name: {}",
                    cf_name
                )
            })
            .map_err(Into::into)
    }

    /// Flush memtable 数据。
    /// 这只用于单元测试中测试 `get_approximate_sizes_cf`。
    pub fn flush_cf(&self, cf_name: &str) -> DbResult<()> {
        self.inner
            .flush_cf(self.get_cf_handle(cf_name)?)
            .into_db_res()
    }

    pub fn get_property(&self, cf_name: &str, property_name: &str) -> DbResult<u64> {
        self.inner
            .property_int_value_cf(self.get_cf_handle(cf_name)?, property_name)
            .into_db_res()?
            .ok_or_else(|| {
                aptos_storage_interface::AptosDbError::Other(
                    format!(
                        "Unable to get property \"{}\" of  column family \"{}\".",
                        property_name, cf_name,
                    )
                    .to_string(),
                )
            })
    }

    /// 在 `path` 指定目录中创建新的物理 DB checkpoint。
    pub fn create_checkpoint<P: AsRef<Path>>(&self, path: P) -> DbResult<()> {
        rocksdb::checkpoint::Checkpoint::new(&self.inner)
            .into_db_res()?
            .create_checkpoint(path)
            .into_db_res()?;
        Ok(())
    }

    /// 返回该 DB 实例的名称。
    pub fn name(&self) -> &str {
        &self.name
    }

    /// 返回 RocksDB ticker 的累计计数。
    /// 需要在 DB options 中启用 statistics（通过 `Options::enable_statistics`）。
    /// 如果未启用 statistics，则返回 0。
    pub fn get_ticker_count(&self, ticker: Ticker) -> u64 {
        self.opts.get_ticker_count(ticker)
    }
}

impl Drop for DB {
    fn drop(&mut self) {
        info!(rocksdb_name = self.name, "Dropped RocksDB.");
    }
}

/// 目前始终使用同步写入。
/// 这能保证操作一旦返回 `Ok(())`，即使机器崩溃，数据也已经持久化。
/// 未来可以考虑对部分非关键写入有选择地关闭该选项以提升性能。
fn sync_write_option() -> rocksdb::WriteOptions {
    let mut opts = rocksdb::WriteOptions::default();
    opts.set_sync(true);
    opts
}

trait DeUnc: AsRef<Path> {
    fn de_unc(&self) -> &Path {
        // `dunce` 用于 “de-UNC”，因为 rocksdb 不接受形如 `\\?\C:\` 的 Windows UNC 路径。
        dunce::simplified(self.as_ref())
    }
}

impl<T> DeUnc for T where T: AsRef<Path> {}

fn to_db_err(rocksdb_err: rocksdb::Error) -> AptosDbError {
    match rocksdb_err.kind() {
        ErrorKind::Incomplete => AptosDbError::RocksDbIncompleteResult(rocksdb_err.to_string()),
        ErrorKind::NotFound
        | ErrorKind::Corruption
        | ErrorKind::NotSupported
        | ErrorKind::InvalidArgument
        | ErrorKind::IOError
        | ErrorKind::MergeInProgress
        | ErrorKind::ShutdownInProgress
        | ErrorKind::TimedOut
        | ErrorKind::Aborted
        | ErrorKind::Busy
        | ErrorKind::Expired
        | ErrorKind::TryAgain
        | ErrorKind::CompactionTooLarge
        | ErrorKind::ColumnFamilyDropped
        | ErrorKind::Unknown => AptosDbError::OtherRocksDbError(rocksdb_err.to_string()),
    }
}

trait IntoDbResult<T> {
    fn into_db_res(self) -> DbResult<T>;
}

impl<T> IntoDbResult<T> for Result<T, rocksdb::Error> {
    fn into_db_res(self) -> DbResult<T> {
        self.map_err(to_db_err)
    }
}
