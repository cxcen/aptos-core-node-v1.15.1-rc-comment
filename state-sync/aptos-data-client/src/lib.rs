// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! aptos data client 的对外入口。
//!
//! data client 负责从 storage service peer 拉取账本、状态和摘要数据，并维护 peer
//! 优先级、延迟和全局 advertised data 视图。它只负责取数和错误归类，不决定数据是否
//! 最终提交；提交边界由 state sync driver 和 executor/storage 共同处理。

#![forbid(unsafe_code)]

pub mod client;
pub mod error;
pub mod global_summary;
pub mod interface;
mod latency_monitor;
mod logging;
mod metrics;
pub mod peer_states;
pub mod poller;
pub mod priority;
mod utils;

#[cfg(test)]
mod tests;
