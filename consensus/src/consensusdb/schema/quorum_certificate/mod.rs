// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 consensus quorum certificate（属于某个 block）的物理存储 schema。
//!
//! key 是 QC certified block 的 `HashValue` 原始 32 字节，value 是 `QuorumCert` 的 BCS
//! 序列化字节。恢复时该 CF 通常与 `BlockSchema` 一起全量扫描，用来重建未提交 block
//! 的投票证书上下文；它不等同于 ledger 的 commit proof，也不跳过上层对 epoch、round、
//! validator signatures 和 certified block id 的一致性检查。
//! ```text
//! |<---key---->|<----value--->|
//! | block_hash |  QuorumCert  |
//! ```

use crate::define_schema;
use anyhow::Result;
use aptos_consensus_types::quorum_cert::QuorumCert;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    schema::{KeyCodec, ValueCodec},
    ColumnFamilyName,
};

pub const QC_CF_NAME: ColumnFamilyName = "quorum_certificate";

define_schema!(QCSchema, HashValue, QuorumCert, QC_CF_NAME);

impl KeyCodec<QCSchema> for HashValue {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_vec())
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        Ok(HashValue::from_slice(data)?)
    }
}

impl ValueCodec<QCSchema> for QuorumCert {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(self)?)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}

#[cfg(test)]
mod test;
