// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 consensus block 的物理存储 schema。
//!
//! key 是 `Block::id()` 产生的 `HashValue` 原始 32 字节；value 是该 `Block` 的 BCS
//! 序列化字节。重启恢复时，`ConsensusDB::get_data()` 会扫描本 CF 中所有未清理的 block，
//! 但父子关系、epoch/round 合法性和对应 QC 的有效性仍由上层 block store / recovery manager
//! 重新检查。本 schema 只保证本地字节和类型的互转，不代表 block 已经提交到 ledger。
//! ```text
//! |<---key---->|<---value--->|
//! | block_hash |    block    |
//! ```

use crate::define_schema;
use anyhow::Result;
use aptos_consensus_types::block::Block;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    schema::{KeyCodec, ValueCodec},
    ColumnFamilyName,
};

pub const BLOCK_CF_NAME: ColumnFamilyName = "block";

define_schema!(BlockSchema, HashValue, Block, BLOCK_CF_NAME);

impl KeyCodec<BlockSchema> for HashValue {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_vec())
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        Ok(HashValue::from_slice(data)?)
    }
}

impl ValueCodec<BlockSchema> for Block {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&self)?)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}

#[cfg(test)]
mod test;
