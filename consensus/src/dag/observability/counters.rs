// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::unwrap_used)]

//! DAG 指标定义。
//!
//! 指标只用于观测延迟、round 和 payload 大小，不参与共识正确性或同步决策。

use aptos_metrics_core::{
    register_histogram, register_histogram_vec, register_int_gauge, Histogram, HistogramVec,
    IntGauge,
};
use once_cell::sync::Lazy;

/// 记录 node 在 DAG 各阶段之间的延迟。
pub static NODE_TRACING: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_dag_node_tracing",
        "Histogram for different stages of a node",
        &["stage"]
    )
    .unwrap()
});

/// 记录 round 在本地广播流程中的延迟。
pub static ROUND_TRACING: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_consensus_dag_round_tracing",
        "Histogram for different stages of a round",
        &["stage"]
    )
    .unwrap()
});

/// 本地 `round_state` 最近报告的 round。
pub static CURRENT_ROUND: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_consensus_dag_current_round",
        "This counter is set to the last round reported by the dag driver."
    )
    .unwrap()
});

pub static NUM_TXNS_PER_NODE: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_dag_num_txns_per_node",
        "Histogram counting the number of transactions per node",
    )
    .unwrap()
});

pub static NODE_PAYLOAD_SIZE: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_dag_node_payload_size",
        "Histogram counting the size of the node payload",
    )
    .unwrap()
});

pub static NUM_NODES_PER_BLOCK: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_dag_num_nodes_per_block",
        "Histogram counting the number of nodes per block",
    )
    .unwrap()
});

pub static NUM_ROUNDS_PER_BLOCK: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_consensus_dag_num_rounds_per_block",
        "Histogram counting the number of rounds per block",
    )
    .unwrap()
});
