// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! shared mempool 负责把 core mempool 中已 ready 的交易传播给上游 peer，并处理来自网络、
//! 客户端、state sync、reconfig 和 Quorum Store 的事件。
//!
//! 这里的任务共享同一个 `Arc<Mutex<CoreMempool>>`。锁内只做主存储和派生索引的短临界区修改；
//! VM 校验、账户序列号读取、过滤、网络发送、ACK 等待和 retry/backoff 都在锁外完成，避免阻塞
//! commit/reject/GC 以及 Quorum Store 对 mempool 的拉取。

pub mod network;
mod priority;
mod runtime;
pub(crate) mod types;
pub use runtime::bootstrap;
#[cfg(any(test, feature = "fuzzing"))]
pub(crate) use runtime::start_shared_mempool;
mod coordinator;
pub(crate) mod tasks;
pub(crate) mod use_case_history;
