// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! data streaming service 的对外入口。
//!
//! streaming service 把 data client 的按需取数能力封装成可 `poll_next` 的数据流，负责
//! 缺口重试、动态预取、stream id 管理和反馈处理。它不执行 chunk，也不提交存储；消费端
//! 需要把收到的数据交给 state sync driver 或 storage synchronizer。

#![forbid(unsafe_code)]

pub mod data_notification;
pub mod data_stream;
mod dynamic_prefetching;
pub mod error;
mod logging;
mod metrics;
mod stream_engine;
pub mod streaming_client;
pub mod streaming_service;

#[cfg(test)]
mod tests;
