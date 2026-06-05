// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 single-entry 数据的物理存储 schema。
//!
//! 每一种 `SingleEntryKey` 在该 column family 中最多只有一行。key 是 `repr(u8)` enum
//! 的单字节编码，只用于区分数据类型，不能被解释成版本、round 或排序信息；value 是调用方
//! 已经序列化好的原始字节，本 schema 不知道具体业务类型，也不会验证其中的 vote 或 timeout
//! certificate 是否满足共识安全条件。
//!
//! 当前条目用于恢复本地安全状态：`LastVote` 防止重启后忘记已投过的 vote，
//! `Highest2ChainTimeoutCert` 保存最高 2-chain timeout cert。它们是生产共识恢复输入，
//! 但不是运维修复工具，也不能被外部工具任意覆盖来改变共识安全前提。
//!
//! ```text
//! |<-------key------->|<-----value----->|
//! | single entry key  | raw value bytes |
//! ```

use super::ensure_slice_len_eq;
use crate::define_schema;
use anyhow::{format_err, Result};
use aptos_schemadb::{
    schema::{KeyCodec, ValueCodec},
    ColumnFamilyName,
};
use byteorder::ReadBytesExt;
use num_derive::{FromPrimitive, ToPrimitive};
use num_traits::{FromPrimitive, ToPrimitive};
use std::mem::size_of;

pub const SINGLE_ENTRY_CF_NAME: ColumnFamilyName = "single_entry";

define_schema!(
    SingleEntrySchema,
    SingleEntryKey,
    Vec<u8>,
    SINGLE_ENTRY_CF_NAME
);

#[derive(Debug, Eq, PartialEq, FromPrimitive, ToPrimitive)]
#[repr(u8)]
pub enum SingleEntryKey {
    // 保存最近一次 vote 的序列化字节，用于重启后恢复防双投状态。
    LastVote = 0,
    // 保存最高 2-chain timeout cert 的序列化字节，用于恢复 timeout 推进上下文。
    Highest2ChainTimeoutCert = 1,
}

impl KeyCodec<SingleEntrySchema> for SingleEntryKey {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(vec![self
            .to_u8()
            .ok_or_else(|| format_err!("ToPrimitive failed."))?])
    }

    fn decode_key(mut data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<u8>())?;
        let key = data.read_u8()?;
        SingleEntryKey::from_u8(key).ok_or_else(|| format_err!("FromPrimitive failed."))
    }
}

impl ValueCodec<SingleEntrySchema> for Vec<u8> {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(self.clone())
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(data.to_vec())
    }
}

#[cfg(test)]
mod test;
