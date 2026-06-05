// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! ConsensusDB 的物理 schema 定义。
//!
//! 每个子模块只描述 RocksDB column family 中 key/value 的二进制编码方式：
//! key 由对应的 `KeyCodec` 编码，value 由 `ValueCodec` 编码。这里不执行投票安全、
//! QC 验证或 DAG 有效性判断；恢复路径只是把本地持久化的 block、QC、DAG node/vote
//! 和 single-entry 状态读回内存，再交给上层共识逻辑重新校验和驱动。
//!
//! `single_entry` 用于最近一次 vote、最高 2-chain timeout cert 等“每种类型最多一条”的
//! 本地恢复材料；`block`、`quorum_certificate` 和 `dag` 则保存需要跨重启恢复的共识暂存状态。

pub(crate) mod block;
pub(crate) mod dag;
pub(crate) mod quorum_certificate;
pub(crate) mod single_entry;

use anyhow::{ensure, Result};

/// 反序列化固定长度 key 前的防御性检查，用来避免把损坏的 RocksDB key 当成有效 schema key。
pub(crate) fn ensure_slice_len_eq(data: &[u8], len: usize) -> Result<()> {
    ensure!(
        data.len() == len,
        "Unexpected data len {}, expected {}.",
        data.len(),
        len,
    );
    Ok(())
}

/// 从 aptos-schemdadb 复制而来，用于生成对当前 crate 可见的 schema marker type。
///
/// 该宏只绑定 schema 名称、key/value Rust 类型和 column family 名称；实际编码仍由
/// 各 schema 的 `KeyCodec`/`ValueCodec` 实现决定。
#[macro_export]
macro_rules! define_schema {
    ($schema_type:ident, $key_type:ty, $value_type:ty, $cf_name:expr) => {
        #[derive(Debug)]
        pub struct $schema_type;

        impl aptos_schemadb::schema::Schema for $schema_type {
            type Key = $key_type;
            type Value = $value_type;

            const COLUMN_FAMILY_NAME: ColumnFamilyName = $cf_name;
        }
    };
}

pub use block::BLOCK_CF_NAME;
pub use dag::{CERTIFIED_NODE_CF_NAME, DAG_VOTE_CF_NAME, NODE_CF_NAME};
pub use quorum_certificate::QC_CF_NAME;
pub use single_entry::SINGLE_ENTRY_CF_NAME;
