// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 面向单笔交易生命周期的延迟 tracing 工具。
//!
//! 该 crate 只在配置的 sender allowlist 命中时记录交易经过
//! mempool、QS batching、consensus、execution 和 commit 等阶段的时间戳，
//! 用于排障和性能分析。它不参与 VM 执行决策，不改变交易结果，也不会影响链上提交语义。

pub mod counters;
pub mod filter;
pub mod store;
pub mod types;

pub use filter::TransactionFilter;
pub use store::TransactionTraceStore;
pub use types::{
    BatchInclusionType, ExecutionStatus, StageMetadata, TransactionStage, TransactionTrace,
};
