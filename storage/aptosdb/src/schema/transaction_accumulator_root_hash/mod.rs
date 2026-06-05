// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义交易累加器根哈希的物理存储 schema。
//!
//! 每个 ledger `Version` 存一条交易累加器 root hash，用于按版本恢复 ledger root。
//! ```text
//! |<--key-->|<-value->|
//! | version |   hash  |
//! ```
//!
//! `version` 使用 big-endian 编码，因此按 RocksDB 字节序扫描时等价于按版本递增扫描。
//! value 是固定长度 `HashValue` 原始字节，解码时由 `HashValue::from_slice` 校验长度。

use crate::schema::{ensure_slice_len_eq, TRANSACTION_ACCUMULATOR_HASH_CF_NAME};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::transaction::Version;
use byteorder::{BigEndian, ReadBytesExt};
use std::mem::size_of;

type Key = Version;
type Value = HashValue;

define_schema!(
    TransactionAccumulatorRootHashSchema,
    Key,
    Value,
    TRANSACTION_ACCUMULATOR_HASH_CF_NAME
);

impl KeyCodec<TransactionAccumulatorRootHashSchema> for Key {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }

    fn decode_key(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;
        Ok(data.read_u64::<BigEndian>()?)
    }
}

impl ValueCodec<TransactionAccumulatorRootHashSchema> for HashValue {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(self.to_vec())
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Self::from_slice(data).map_err(Into::into)
    }
}

#[cfg(test)]
mod test;
