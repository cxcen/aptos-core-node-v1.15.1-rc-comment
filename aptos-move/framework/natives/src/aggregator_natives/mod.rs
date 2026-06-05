// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos aggregator native 集合。
//!
//! `aggregator`/`aggregator_factory` 是 V1 table-backed aggregator；`aggregator_v2`
//! 处理 delayed field optimization 下的 Aggregator/Snapshot/Derived；`context`
//! 汇总交易内变化并在 VM 输出阶段交给 Block-STM 最终化。

pub mod aggregator;
pub mod aggregator_factory;
pub mod aggregator_v2;
pub mod context;
pub mod helpers_v1;
pub mod helpers_v2;

pub use context::{AggregatorChangeSet, AggregatorChangeV1, NativeAggregatorContext};
