// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 本 crate 提供 [`AptosDB`]，它是 Aptos 核心账本数据、状态数据和索引的物理存储入口。
//!
//! AptosDB 通过 `schemadb` 把 reader/writer 请求转发到底层 Key-Value 存储，并在其上维护
//! 交易累加器、event accumulator、state KV、JMT root hash 以及恢复/裁剪所需的元数据。

pub use crate::db::AptosDB;

// 供本 crate 以及其他 crate 的测试代码构造临时数据库。

pub mod backup;
pub mod common;
pub mod db;
pub mod get_restore_handler;
pub mod metrics;
pub(crate) mod rocksdb_property_reporter;
pub mod schema;
pub mod state_restore;
pub mod utils;

#[cfg(feature = "db-debugger")]
pub mod db_debugger;
pub mod fast_sync_storage_wrapper;

mod db_options;
mod event_store;
mod ledger_db;
mod lru_node_cache;
mod pruner;
mod state_kv_db;
mod state_merkle_db;
mod state_store;
mod transaction_store;
mod versioned_node_cache;
