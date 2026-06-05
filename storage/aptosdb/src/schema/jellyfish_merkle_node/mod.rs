// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块定义 state Jellyfish Merkle Tree 节点的物理存储 schema。
//!
//! 节点由 [`NodeKey`] 标识，key 编码包含版本和 nibble path，因此同一版本、同一 state
//! shard 的节点可以通过 `(Version, shard_id)` 前缀 seek 读取。不要在 schema 外部重建
//! 这个前缀；seek key 必须委托 `NodeKey::encode_version_and_shard_id`，否则会破坏 restore
//! 和 snapshot 扫描边界。
//! ```text
//! |<----key--->|<-----value----->|
//! |  node_key  | serialized_node |
//! ```

use crate::schema::JELLYFISH_MERKLE_NODE_CF_NAME;
use anyhow::Result;
use aptos_jellyfish_merkle::node_type::NodeKey;
use aptos_schemadb::{
    define_schema,
    schema::{KeyCodec, SeekKeyCodec, ValueCodec},
};
use aptos_types::{state_store::state_key::StateKey, transaction::Version};
use byteorder::{BigEndian, WriteBytesExt};
use std::mem::size_of;

type Node = aptos_jellyfish_merkle::node_type::Node<StateKey>;

define_schema!(
    JellyfishMerkleNodeSchema,
    NodeKey,
    Node,
    JELLYFISH_MERKLE_NODE_CF_NAME
);

impl KeyCodec<JellyfishMerkleNodeSchema> for NodeKey {
    fn encode_key(&self) -> Result<Vec<u8>> {
        self.encode()
    }

    fn decode_key(data: &[u8]) -> Result<Self> {
        Self::decode(data)
    }
}

impl ValueCodec<JellyfishMerkleNodeSchema> for Node {
    fn encode_value(&self) -> Result<Vec<u8>> {
        self.encode()
    }

    fn decode_value(data: &[u8]) -> Result<Self> {
        Self::decode(data)
    }
}

impl SeekKeyCodec<JellyfishMerkleNodeSchema> for (Version, u8) {
    fn encode_seek_key(&self) -> Result<Vec<u8>> {
        let mut out = Vec::with_capacity(size_of::<Version>() + size_of::<u8>());
        out.write_u64::<BigEndian>(self.0)?;
        out.write_u8(self.1)?;
        Ok(out)
    }
}

#[cfg(test)]
mod test;
