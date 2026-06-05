// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 transaction hash 到版本的反向索引 schema。
//!
//! 该 schema 只保存 hash -> version 映射；拿到版本后仍需读取 `TransactionSchema` 获取交易
//! 内容。key 是固定长度 `HashValue`，不具备版本排序语义。
//!
//! ```text
//! |<--key-->|<-value->|
//! |   hash  | txn_ver |
//! ```

use crate::schema::{ensure_slice_len_eq, TRANSACTION_BY_HASH_CF_NAME};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::transaction::Version;
use byteorder::{BigEndian, ReadBytesExt};
use std::mem::size_of;

define_schema!(
    TransactionByHashSchema,
    HashValue,
    Version,
    TRANSACTION_BY_HASH_CF_NAME
);

impl KeyCodec<TransactionByHashSchema> for HashValue {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_vec())
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;
        Ok(HashValue::from_slice(data)?)
    }
}

impl ValueCodec<TransactionByHashSchema> for Version {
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
