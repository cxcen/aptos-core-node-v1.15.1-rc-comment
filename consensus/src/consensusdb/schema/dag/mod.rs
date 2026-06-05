// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 DAG 的物理存储 schemas。
//!
//! DAG 持久化的是本地重启后需要恢复的临时共识材料，不是 ledger commit 证明：
//! `NodeSchema` 使用空 key 保存当前 pending node，`DagVoteSchema` 以 BCS 编码的 `NodeId`
//! 保存本地 vote，`CertifiedNodeSchema` 以 certified node digest 的原始 `HashValue` 字节
//! 保存已聚合证书的 node。DAG adapter 在恢复时分别读取 pending node、所有 votes 和所有
//! certified nodes，随后由 DAG 共识逻辑继续验证依赖、round 和签名。
//!
//! 因为 `NodeSchema` 的 key 类型是 `()`，该 CF 语义上只有一个有效条目；写入新 pending node
//! 会覆盖旧值，删除时也只删除空 key 对应的条目。

use crate::{
    consensusdb::schema::ensure_slice_len_eq,
    dag::{CertifiedNode, Node, NodeId, Vote},
    define_schema,
};
use anyhow::Result;
use aptos_crypto::HashValue;
use aptos_schemadb::{
    schema::{KeyCodec, ValueCodec},
    ColumnFamilyName,
};
use std::mem::size_of;

pub const NODE_CF_NAME: ColumnFamilyName = "node";

define_schema!(NodeSchema, (), Node, NODE_CF_NAME);

impl KeyCodec<NodeSchema> for () {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(vec![])
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        ensure_slice_len_eq(data, size_of::<Self>())?;
        Ok(())
    }
}

impl ValueCodec<NodeSchema> for Node {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&self)?)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}

pub const DAG_VOTE_CF_NAME: ColumnFamilyName = "dag_vote";

define_schema!(DagVoteSchema, NodeId, Vote, DAG_VOTE_CF_NAME);

impl KeyCodec<DagVoteSchema> for NodeId {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&self)?)
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}

impl ValueCodec<DagVoteSchema> for Vote {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&self)?)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}

pub const CERTIFIED_NODE_CF_NAME: ColumnFamilyName = "certified_node";

define_schema!(
    CertifiedNodeSchema,
    HashValue,
    CertifiedNode,
    CERTIFIED_NODE_CF_NAME
);

impl KeyCodec<CertifiedNodeSchema> for HashValue {
    fn encode_key(&self) -> Result<Vec<u8>> {
        Ok(self.to_vec())
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        Ok(HashValue::from_slice(data)?)
    }
}

impl ValueCodec<CertifiedNodeSchema> for CertifiedNode {
    fn encode_value(&self) -> Result<Vec<u8>> {
        Ok(bcs::to_bytes(&self)?)
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Ok(bcs::from_bytes(data)?)
    }
}
