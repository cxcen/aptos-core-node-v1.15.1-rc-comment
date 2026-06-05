// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod counters;
/// 等价于不经过 quorum store、直接从 mempool 拉取 blocks。
///
/// 该模式没有 batch 持久化、ProofOfStore 或远端 payload retrieval；proposal payload 的边界
/// 由 mempool 直接返回的交易集合决定。
pub mod direct_mempool_quorum_store;

pub(crate) mod batch_coordinator;
pub(crate) mod batch_generator;
pub(crate) mod batch_proof_queue;
pub(crate) mod batch_requester;
pub(crate) mod batch_store;
pub(crate) mod network_listener;
pub(crate) mod proof_coordinator;
pub(crate) mod proof_manager;
pub(crate) mod quorum_store_builder;
pub(crate) mod quorum_store_coordinator;
pub mod quorum_store_db;
pub(crate) mod tracing;
pub mod types;
pub(crate) mod utils;

mod schema;
#[cfg(test)]
mod tests;
