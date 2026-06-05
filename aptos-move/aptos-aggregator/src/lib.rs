// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos Move aggregator 与 delayed field 的 VM 扩展层实现。
//!
//! `aggregator_v1_extension` 处理旧版 table-backed Aggregator：执行期先记录
//! `Delta` 和历史边界，读取或最终输出时再按 storage 基值物化。`delayed_field_extension`
//! 处理 Aggregator/Snapshot/Derived 三类 delayed field：native 只生成 VM change set
//! 和延迟写集合，Block-STM 在最终化边界把 speculative delta merge 为确定的写入。
//! 本 crate 中的 `DelayedFieldsSpeculativeError` 表示并行执行中可重试/可重算的
//! 推测失败；`code_invariant_error` 则表示 VM 扩展内部不变量被破坏，不能当成
//! Move 级 abort code 处理。

pub mod aggregator_v1_extension;
pub mod bounded_math;
pub mod delayed_change;
pub mod delayed_field_extension;
pub mod delta_change_set;
pub mod delta_math;
pub mod resolver;
pub mod types;

#[cfg(any(test, feature = "testing"))]
pub mod tests;

#[cfg(any(test, feature = "testing"))]
pub use tests::types::{
    aggregator_v1_id_for_test, aggregator_v1_state_key_for_test, FakeAggregatorView,
};
