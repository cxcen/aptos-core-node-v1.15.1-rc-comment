// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义从 block 起始版本到 block height 的索引 schema。
//!
//! ```text
//! |<--------key-------->|<---value---->|
//! | block_start_version | block_height |
//! ```
//!
//! key 只记录每个 block 的起始版本，调用方通过按版本 seek/迭代定位某个 ledger version
//! 所在 block。整数均用 big-endian 编码，不能改成变长或 little-endian，否则会破坏范围
//! 查询的排序语义。

use crate::schema::{ensure_slice_len_eq, BLOCK_BY_VERSION_CF_NAME};
use anyhow::Result;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::{block_info::BlockHeight, transaction::Version};
use byteorder::{BigEndian, ReadBytesExt};
use std::mem::size_of;

type Key = Version;
type Value = BlockHeight;

define_schema!(BlockByVersionSchema, Key, Value, BLOCK_BY_VERSION_CF_NAME);

impl KeyCodec<BlockByVersionSchema> for Key {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }

    fn decode_key(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;
        Ok(data.read_u64::<BigEndian>()?)
    }
}

impl ValueCodec<BlockByVersionSchema> for Value {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }

    fn decode_value(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;
        Ok(data.read_u64::<BigEndian>()?)
    }
}

#[cfg(test)]
mod test;
