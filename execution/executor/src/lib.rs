// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! Aptos 执行器 crate 的入口。
//!
//! `block_executor` 服务共识提案和提交路径，维护 speculative block tree；`chunk_executor`
//! 服务 state sync 和 replay，以版本连续的 chunk 推进 storage；`workflow` 把 VM 执行、
//! state checkpoint、ledger update 拆成可复用阶段；`db_bootstrapper` 负责 genesis 或
//! hard-fork 边界的初始化。这里仅暴露模块，不保存运行时状态。

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;
mod logging;
pub mod metrics;
#[cfg(test)]
mod tests;

pub mod block_executor;
pub mod chunk_executor;
pub mod db_bootstrapper;
pub mod types;
pub mod workflow;
