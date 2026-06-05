// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义按 state key hash 和版本直接访问 state value 的物理存储 schema。
//!
//! key 由两段组成：state key hash 和该 key 对应的版本。value 是序列化的
//! `Option<StateValue>`；`None` 表示该版本写入了删除标记，而不是 schema 层缺失记录。
//!
//! ```text
//! |<-------- key -------->|<------ value ---->|
//! |  state key hash | version |  state value  |
//! ```
//!
//! hash 前缀让同一 state key 的多版本值相邻，version 使用 big-endian 保持时间顺序。

use crate::schema::{ensure_slice_len_eq, STATE_VALUE_BY_KEY_HASH_CF_NAME};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::{state_store::state_value::StateValue, transaction::Version};
use byteorder::{BigEndian, ReadBytesExt, WriteBytesExt};
use std::{io::Write, mem::size_of};

type Key = (HashValue, Version);

define_schema!(
    StateValueByKeyHashSchema,
    Key,
    Option<StateValue>,
    STATE_VALUE_BY_KEY_HASH_CF_NAME
);

impl KeyCodec<StateValueByKeyHashSchema> for Key {
    fn encode_key(&self) -> Result<Vec<u8>> {
        let mut encoded = vec![];
        encoded.write_all(self.0.as_ref())?;
        encoded.write_u64::<BigEndian>(!self.1)?;
        Ok(encoded)
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        const VERSION_SIZE: usize = size_of::<Version>();

        ensure_slice_len_eq(data, VERSION_SIZE + HashValue::LENGTH)?;
        let state_key_hash: HashValue = HashValue::from_slice(&data[..HashValue::LENGTH])?;
        let version = !(&data[HashValue::LENGTH..]).read_u64::<BigEndian>()?;
        Ok((state_key_hash, version))
    }
}

impl ValueCodec<StateValueByKeyHashSchema> for Option<StateValue> {
    fn encode_value(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(Into::into)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        bcs::from_bytes(data).map_err(Into::into)
    }
}

#[cfg(test)]
mod test;
