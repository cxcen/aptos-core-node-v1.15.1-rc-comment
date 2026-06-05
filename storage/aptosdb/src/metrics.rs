// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, make_thread_local_histogram_vec, make_thread_local_int_counter_vec,
    register_histogram_vec, register_int_counter, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
};
use aptos_types::state_store::NUM_STATE_SHARDS;
use once_cell::sync::Lazy;

pub static LEDGER_COUNTER: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "aptos_storage_ledger",
        // 指标描述。
        "Aptos storage ledger counters",
        // 指标标签（维度）。
        &["type"]
    )
    .unwrap()
});

pub static COMMITTED_TXNS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_storage_committed_txns",
        "Aptos storage committed transactions"
    )
    .unwrap()
});

pub static LATEST_TXN_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_latest_transaction_version",
        "Aptos storage latest transaction version"
    )
    .unwrap()
});

pub static LEDGER_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_ledger_version",
        "Version in the latest saved ledger info."
    )
    .unwrap()
});

pub static NEXT_BLOCK_EPOCH: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_next_block_epoch",
        "ledger_info.next_block_epoch() for the latest saved ledger info."
    )
    .unwrap()
});

pub static STATE_ITEMS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!("aptos_storage_state_items", "Total number of state items.").unwrap()
});

pub static TOTAL_STATE_BYTES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_total_state_bytes",
        "Total size in bytes of all state items."
    )
    .unwrap()
});

pub static PRUNER_WINDOW: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "aptos_storage_prune_window",
        // 指标描述。
        "Aptos storage prune window",
        // 指标标签（维度）。
        &["pruner_name",]
    )
    .unwrap()
});

/// DB pruner 当前允许读取的最小版本。
pub static PRUNER_VERSIONS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "aptos_pruner_versions",
        // 指标描述。
        "Aptos pruner versions",
        // 指标标签（维度）。
        &["pruner_name", "tag"]
    )
    .unwrap()
});

/// Pruner batch size。
///
/// 对 ledger pruner 表示每批裁剪的版本数；对 state store pruner 表示每批裁剪的 stale node 数量。
pub static PRUNER_BATCH_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "pruner_batch_size",
        // 指标描述。
        "Aptos pruner batch size",
        // 指标标签（维度）。
        &["pruner_name",]
    )
    .unwrap()
});

pub static API_LATENCY_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        // 指标名称。
        "aptos_storage_api_latency_seconds",
        // 指标描述。
        "Aptos storage api latency in seconds",
        // 指标标签（维度）。
        &["api_name", "result"],
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
    )
    .unwrap()
});

pub static OTHER_TIMERS_SECONDS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        // 指标名称。
        "aptos_storage_other_timers_seconds",
        // 指标描述。
        "Various timers below public API level.",
        // 指标标签（维度）。
        &["name"],
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 22).unwrap(),
    )
    .unwrap()
});

make_thread_local_histogram_vec!(
    pub,
    NODE_CACHE_SECONDS,
    // 指标名称。
    "aptos_storage_node_cache_seconds",
    // 指标描述。
    "Latency of node cache.",
    // 指标标签（维度）。
    &["tag", "name", "db_type"],
    exponential_buckets(/*start=*/ 1e-9, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
);

/// RocksDB property 指标。
pub static ROCKSDB_PROPERTIES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "aptos_rocksdb_properties",
        // 指标描述。
        "rocksdb integer properties",
        // 指标标签（维度）。
        &["cf_name", "property_name",]
    )
    .unwrap()
});

/// 分片 RocksDB property 指标。
pub static ROCKSDB_SHARD_PROPERTIES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        // 指标名称。
        "aptos_rocksdb_shard_properties",
        // 指标描述。
        "sharded rocksdb integer properties",
        // 指标标签（维度）。
        &["shard_id", "cf_name", "property_name",]
    )
    .unwrap()
});

/// RocksDB ticker 指标，即每个 DB 实例的累计计数器。
///
/// ticker 与按 CF 暴露的 property 不同，它属于 DB 实例级别；分片 DB 的 `db_name` 已经包含
/// shard 信息，例如 `"state_kv_db_shard_0"`。
pub static ROCKSDB_TICKERS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_rocksdb_tickers",
        "rocksdb cumulative ticker counters",
        &["db_name", "ticker_name"]
    )
    .unwrap()
});

// 异步 committer 进度指标。
pub(crate) static LATEST_SNAPSHOT_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_latest_state_snapshot_version",
        "The version of the most recent snapshot."
    )
    .unwrap()
});

pub(crate) static LATEST_CHECKPOINT_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_storage_latest_state_checkpoint_version",
        "The version of the most recent committed checkpoint."
    )
    .unwrap()
});

// backup 读取进度指标。

pub(crate) static BACKUP_EPOCH_ENDING_EPOCH: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_backup_handler_epoch_ending_epoch",
        "Current epoch returned in an epoch ending backup."
    )
    .unwrap()
});

pub(crate) static BACKUP_TXN_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_backup_handler_transaction_version",
        "Current version returned in a transaction backup."
    )
    .unwrap()
});

pub(crate) static BACKUP_STATE_SNAPSHOT_VERSION: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_backup_handler_state_snapshot_version",
        "Version of requested state snapshot backup."
    )
    .unwrap()
});

pub(crate) static BACKUP_STATE_SNAPSHOT_LEAF_IDX: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_backup_handler_state_snapshot_leaf_index",
        "Index of current leaf index returned in a state snapshot backup."
    )
    .unwrap()
});

pub static BACKUP_TIMER: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_backup_handler_timers_seconds",
        "Various timers for performance analysis.",
        &["name"],
        exponential_buckets(/*start=*/ 1e-6, /*factor=*/ 2.0, /*count=*/ 32).unwrap(),
    )
    .unwrap()
});

pub static STALE_NODE_CLEANUP: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_storage_stale_node_cleanup",
        "Stale node cleanup status.",
        &["db_name", "tag"]
    )
    .unwrap()
});

pub static STALE_NODE_CLEANUP_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_stale_node_cleanup_count",
        "Number of stale nodes cleaned up.",
        &["label"]
    )
    .unwrap()
});

pub static CONCURRENCY_GAUGE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_storage_api_concurrency",
        "Call concurrency by API.",
        &["name"]
    )
    .unwrap()
});

pub static GAUGE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!("aptos_storage_gauge", "Various gauges", &["name"]).unwrap()
});

pub(crate) static HOT_STATE_SHARD_GAUGE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_hot_state_shard_gauge",
        "Per-shard gauges for the hot state cache.",
        &["shard_id", "name"]
    )
    .unwrap()
});

pub(crate) const SHARD_NAME_BY_ID: [&str; NUM_STATE_SHARDS] = [
    "0", "1", "2", "3", "4", "5", "6", "7", "8", "9", "10", "11", "12", "13", "14", "15",
];

make_thread_local_int_counter_vec!(
    pub,
    COUNTER,
    // 指标名称。
    "aptos_storage_counter",
    // 指标描述。
    "Various counters for Aptos DB / storage.",
    // 指标标签（维度）。
    &["name"],
);
