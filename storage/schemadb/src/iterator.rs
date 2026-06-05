// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    IntoDbResult, KeyCodec, Schema, SeekKeyCodec, ValueCodec, APTOS_SCHEMADB_ITER_BYTES,
    APTOS_SCHEMADB_ITER_LATENCY_SECONDS, APTOS_SCHEMADB_SEEK_LATENCY_SECONDS,
};
use aptos_metrics_core::TimerHelper;
use std::marker::PhantomData;

#[derive(PartialEq)]
pub enum ScanDirection {
    /// 按 RocksDB key 字节序递增扫描。
    Forward,
    /// 按 RocksDB key 字节序递减扫描。
    Backward,
}

enum Status {
    Initialized,
    DoneSeek,
    Advancing,
    Invalid,
}

/// 绑定 [`Schema`] 的 DB iterator。
///
/// seek 使用 `SeekKeyCodec` 编码 raw seek key，产出时再用 `KeyCodec`/`ValueCodec` 解码。
/// 第一次 `next` 会返回 seek 定位到的当前记录；之后才根据 `ScanDirection` 调用 raw
/// iterator 的 `next` 或 `prev`。raw iterator 失效后不能继续推进，否则 RocksDB 可能崩溃。
pub struct SchemaIterator<'a, S> {
    db_iter: rocksdb::DBRawIterator<'a>,
    direction: ScanDirection,
    status: Status,
    phantom: PhantomData<S>,
}

impl<'a, S> SchemaIterator<'a, S>
where
    S: Schema,
{
    pub(crate) fn new(db_iter: rocksdb::DBRawIterator<'a>, direction: ScanDirection) -> Self {
        SchemaIterator {
            db_iter,
            direction,
            status: Status::Initialized,
            phantom: PhantomData,
        }
    }

    /// 定位到 column family 中的第一条 key。
    pub fn seek_to_first(&mut self) {
        let _timer = APTOS_SCHEMADB_SEEK_LATENCY_SECONDS
            .timer_with(&[S::COLUMN_FAMILY_NAME, "seek_to_first"]);
        self.db_iter.seek_to_first();
        self.status = Status::DoneSeek;
    }

    /// 定位到 column family 中的最后一条 key。
    pub fn seek_to_last(&mut self) {
        let _timer = APTOS_SCHEMADB_SEEK_LATENCY_SECONDS
            .timer_with(&[S::COLUMN_FAMILY_NAME, "seek_to_last"]);
        self.db_iter.seek_to_last();
        self.status = Status::DoneSeek;
    }

    /// 定位到第一条 raw key 大于等于 `seek_key` 编码结果的记录。
    pub fn seek<SK>(&mut self, seek_key: &SK) -> aptos_storage_interface::Result<()>
    where
        SK: SeekKeyCodec<S>,
    {
        let _timer =
            APTOS_SCHEMADB_SEEK_LATENCY_SECONDS.timer_with(&[S::COLUMN_FAMILY_NAME, "seek"]);
        let key = <SK as SeekKeyCodec<S>>::encode_seek_key(seek_key)?;
        self.db_iter.seek(&key);
        self.status = Status::DoneSeek;
        Ok(())
    }

    /// 定位到最后一条 raw key 小于等于 `seek_key` 编码结果的记录。
    ///
    /// See example in [`RocksDB doc`](https://github.com/facebook/rocksdb/wiki/SeekForPrev).
    pub fn seek_for_prev<SK>(&mut self, seek_key: &SK) -> aptos_storage_interface::Result<()>
    where
        SK: SeekKeyCodec<S>,
    {
        let _timer = APTOS_SCHEMADB_SEEK_LATENCY_SECONDS
            .timer_with(&[S::COLUMN_FAMILY_NAME, "seek_for_prev"]);
        let key = <SK as SeekKeyCodec<S>>::encode_seek_key(seek_key)?;
        self.db_iter.seek_for_prev(&key);
        self.status = Status::DoneSeek;
        Ok(())
    }

    fn next_impl(&mut self) -> aptos_storage_interface::Result<Option<(S::Key, S::Value)>> {
        let _timer = APTOS_SCHEMADB_ITER_LATENCY_SECONDS.timer_with(&[S::COLUMN_FAMILY_NAME]);

        if let Status::Advancing = self.status {
            match self.direction {
                ScanDirection::Forward => self.db_iter.next(),
                ScanDirection::Backward => self.db_iter.prev(),
            }
        } else {
            self.status = Status::Advancing;
        }

        if !self.db_iter.valid() {
            self.db_iter.status().into_db_res()?;
            // raw iterator 失效后继续推进可能触发 RocksDB 层崩溃，必须转入 Invalid 状态。
            self.status = Status::Invalid;
            return Ok(None);
        }

        let raw_key = self.db_iter.key().expect("db_iter.key() failed.");
        let raw_value = self.db_iter.value().expect("db_iter.value(0 failed.");
        APTOS_SCHEMADB_ITER_BYTES.observe_with(
            &[S::COLUMN_FAMILY_NAME],
            (raw_key.len() + raw_value.len()) as f64,
        );

        let key = <S::Key as KeyCodec<S>>::decode_key(raw_key);
        let value = <S::Value as ValueCodec<S>>::decode_value(raw_value);

        Ok(Some((key?, value?)))
    }
}

impl<S> Iterator for SchemaIterator<'_, S>
where
    S: Schema,
{
    type Item = aptos_storage_interface::Result<(S::Key, S::Value)>;

    fn next(&mut self) -> Option<Self::Item> {
        self.next_impl().transpose()
    }
}
