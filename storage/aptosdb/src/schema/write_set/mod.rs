// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义每笔交易产生的 `WriteSet` 的物理存储 schema。
//!
//! key 是交易版本，value 是持久化后的 write set 字节。
//! ```text
//! |<--key-->|<-----value----->|
//! | version | write_set bytes |
//! ```
//!
//! `Version` 使用 big-endian 编码，保证同一 column family 内按字节迭代时保持版本顺序。
//! value 兼容旧的 `WriteSet::Serialize` V0 布局，也可用 V1 保存 hot state key 集合。
//! 这里的枚举只描述磁盘格式，不改变 `WriteSet` 的哈希语义或对外 BCS 表示。

use crate::schema::{ensure_slice_len_eq, WRITE_SET_CF_NAME};
use anyhow::Result;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::{
    state_store::state_key::StateKey,
    transaction::Version,
    write_set::{HotStateOp, ValueWriteSet, WriteSet, WriteSetV0},
};
use byteorder::{BigEndian, ReadBytesExt};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeSet, mem::size_of};

define_schema!(WriteSetSchema, Version, WriteSet, WRITE_SET_CF_NAME);

impl KeyCodec<WriteSetSchema> for Version {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }

    fn decode_key(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Version>())?;
        Ok(data.read_u64::<BigEndian>()?)
    }
}

/// `WriteSet` 的存储专用序列化格式。
///
/// 它刻意独立于 `ValueWriteSet`，这样 `BCSCryptoHash` 仍沿用
/// `WriteSet::Serialize` 到 `ValueWriteSet` 的路径，不会因为热度信息持久化而改变交易
/// 输出哈希。
#[derive(Serialize, Deserialize)]
enum PersistedWriteSet {
    /// 旧格式：BCS 布局与 `ValueWriteSet::V0` 完全一致。
    V0(WriteSetV0),
    /// 扩展格式：额外持久化被标记为 hot 的 state key 集合。
    V1 {
        value: WriteSetV0,
        hotness: BTreeSet<StateKey>,
    },
}

/// 按存储格式编码 `WriteSet`。
///
/// `persist_hotness` 为 true 时写入 V1，并带上 hot key 集合；否则写入与
/// `bcs::to_bytes(write_set)` 字节一致的旧 V0 格式，用于保持历史数据兼容。
pub(crate) fn encode_write_set(
    write_set: &WriteSet,
    persist_hotness: bool,
) -> bcs::Result<Vec<u8>> {
    if persist_hotness {
        let persisted = PersistedWriteSet::V1 {
            value: write_set.as_v0().clone(),
            hotness: write_set.hotness_keys().cloned().collect(),
        };
        bcs::to_bytes(&persisted)
    } else {
        // 沿用 WriteSet::Serialize -> ValueWriteSet -> V0 的旧布局。
        bcs::to_bytes(write_set)
    }
}

/// 从磁盘字节解码 `WriteSet`，同时接受旧 V0 和带 hotness 的 V1 格式。
fn decode_write_set(data: &[u8]) -> bcs::Result<WriteSet> {
    match bcs::from_bytes(data)? {
        PersistedWriteSet::V0(ws_v0) => Ok(WriteSet::new_from_value(ValueWriteSet::V0(ws_v0))),
        PersistedWriteSet::V1 { value, hotness } => Ok(WriteSet::new_from_value_with_hotness(
            ValueWriteSet::V0(value),
            hotness
                .into_iter()
                .map(|key| (key, HotStateOp::make_hot()))
                .collect(),
        )),
    }
}

impl ValueCodec<WriteSetSchema> for WriteSet {
    fn encode_value(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(Into::into)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        decode_write_set(data).map_err(Into::into)
    }
}

#[cfg(test)]
mod test;
