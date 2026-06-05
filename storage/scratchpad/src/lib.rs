// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本 crate 提供 executor 使用的 Aptos 核心数据结构内存表示。
//!
//! 主要组件是 scratchpad sparse Merkle tree：它把未提交交易产生的状态变更挂在已提交
//! storage root 之上，让执行器能够在不落盘的情况下查询“基础状态 + 待提交输出”。

mod sparse_merkle;

#[cfg(any(test, feature = "bench", feature = "fuzzing"))]
pub use crate::sparse_merkle::test_utils;
pub use crate::sparse_merkle::{
    dropper::SUBTREE_DROPPER, utils::get_state_shard_id, FrozenSparseMerkleTree, ProofRead,
    SparseMerkleTree, StateStoreStatus,
};
