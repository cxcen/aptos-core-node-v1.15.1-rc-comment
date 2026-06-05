// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DAG 延迟 tracing 辅助函数。
//!
//! 输入 timestamp 来自 node/block 创建时间；如果本地时钟早于 timestamp，则跳过记录，避免负延迟。

use crate::dag::observability::counters;
use aptos_infallible::duration_since_epoch;
use aptos_metrics_core::HistogramVec;
use std::time::Duration;

#[derive(strum_macros::AsRefStr)]
pub enum NodeStage {
    NodeReceived,
    CertAggregated,
    CertifiedNodeReceived,
    AnchorOrdered,
    NodeOrdered,
}

#[derive(strum_macros::AsRefStr)]
pub enum RoundStage {
    NodeBroadcasted,
    CertifiedNodeBroadcasted,
    StrongLinkReceived,
    Finished,
}

fn observe(counter: &HistogramVec, timestamp: u64, name: &str) {
    if let Some(t) = duration_since_epoch().checked_sub(Duration::from_micros(timestamp)) {
        counter.with_label_values(&[name]).observe(t.as_secs_f64());
    }
}

/// 记录 node 到达指定阶段时距离其 timestamp 的耗时。
pub fn observe_node(timestamp: u64, stage: NodeStage) {
    observe(&counters::NODE_TRACING, timestamp, stage.as_ref());
}

/// 记录 round 到达指定阶段时距离本地 node timestamp 的耗时。
pub fn observe_round(timestamp: u64, stage: RoundStage) {
    observe(&counters::ROUND_TRACING, timestamp, stage.as_ref());
}
