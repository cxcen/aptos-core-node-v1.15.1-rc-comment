// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 `PersistedAuxiliaryInfo` 的物理存储 schema。
//!
//! key 是交易版本，value 是持久化辅助信息的 BCS 字节。
//! ```text
//! |<--key-->|<------------value------------->|
//! | version | persisted_auxiliary_info bytes |
//! ```
//!
//! `Version` 使用 big-endian 编码，保证与交易主表按版本扫描的顺序一致。

use crate::schema::{ensure_slice_len_eq, PERSISTED_AUXILIARY_INFO_CF_NAME};
use anyhow::Result;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, ValueCodec},
};
use aptos_types::transaction::{PersistedAuxiliaryInfo, Version};
use byteorder::{BigEndian, ReadBytesExt};
use std::mem::size_of;

define_schema!(
    PersistedAuxiliaryInfoSchema,
    Version,
    PersistedAuxiliaryInfo,
    PERSISTED_AUXILIARY_INFO_CF_NAME
);

impl KeyCodec<PersistedAuxiliaryInfoSchema> for Version {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_be_bytes().to_vec())
    }

    fn decode_key(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Version>())?;
        Ok(data.read_u64::<BigEndian>()?)
    }
}

impl ValueCodec<PersistedAuxiliaryInfoSchema> for PersistedAuxiliaryInfo {
    fn encode_value(&self) -> Result<Vec<u8>> {
        bcs::to_bytes(self).map_err(Into::into)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        bcs::from_bytes(data).map_err(Into::into)
    }
}

#[cfg(test)]
mod test;
