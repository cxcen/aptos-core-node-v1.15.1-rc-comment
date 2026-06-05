// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! state sync driver 的对外入口。
//!
//! driver 负责在 bootstrap、continuous sync、consensus notification 和 storage synchronizer
//! 之间编排数据流。它消费 streaming service 的数据通知，调用 executor/storage 提交 chunk，
//! 并把 commit 进度通知给 mempool、storage service 和事件订阅服务。

#![forbid(unsafe_code)]

mod bootstrapper;
mod continuous_syncer;
mod driver;
mod driver_client;
pub mod driver_factory;
mod error;
mod logging;
pub mod metadata_storage;
pub mod metrics;
mod notification_handlers;
mod storage_synchronizer;
mod utils;

#[cfg(test)]
mod tests;
