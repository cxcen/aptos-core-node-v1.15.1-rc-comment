// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, histogram_opts, register_histogram_vec, register_int_counter_vec,
    register_int_gauge, register_int_gauge_vec, HistogramTimer, HistogramVec, IntCounterVec,
    IntGauge, IntGaugeVec,
};
use once_cell::sync::Lazy;
use std::time::Instant;

/// driver 通知路径的指标标签。
pub const DRIVER_CLIENT_NOTIFICATION: &str = "driver_client_notification";
pub const DRIVER_CONSENSUS_COMMIT_NOTIFICATION: &str = "driver_consensus_commit_notification";
pub const DRIVER_CONSENSUS_SYNC_DURATION_NOTIFICATION: &str =
    "driver_consensus_sync_duration_notification";
pub const DRIVER_CONSENSUS_SYNC_TARGET_NOTIFICATION: &str =
    "driver_consensus_sync_target_notification";

/// data notification 生命周期延迟指标标签。
pub const NOTIFICATION_CREATE_TO_APPLY: &str = "notification_create_to_apply";
pub const NOTIFICATION_CREATE_TO_COMMIT: &str = "notification_create_to_commit";
pub const NOTIFICATION_CREATE_TO_COMMIT_POST_PROCESS: &str =
    "notification_create_to_commit_post_process";
pub const NOTIFICATION_CREATE_TO_EXECUTE: &str = "notification_create_to_execute";
pub const NOTIFICATION_CREATE_TO_RECEIVE: &str = "notification_create_to_receive";
pub const NOTIFICATION_CREATE_TO_UPDATE_LEDGER: &str = "notification_create_to_update_ledger";

/// storage synchronizer 阶段指标标签。
pub const STORAGE_SYNCHRONIZER_PENDING_DATA: &str = "storage_synchronizer_pending_data";
pub const STORAGE_SYNCHRONIZER_APPLY_CHUNK: &str = "apply_chunk";
pub const STORAGE_SYNCHRONIZER_EXECUTE_CHUNK: &str = "execute_chunk";
pub const STORAGE_SYNCHRONIZER_UPDATE_LEDGER: &str = "update_ledger";
pub const STORAGE_SYNCHRONIZER_COMMIT_CHUNK: &str = "commit_chunk";
pub const STORAGE_SYNCHRONIZER_COMMIT_POST_PROCESS: &str = "commit_post_process";
pub const STORAGE_SYNCHRONIZER_STATE_VALUE_CHUNK: &str = "state_value_chunk";

/// storage synchronizer pipeline channel 指标标签。
pub const STORAGE_SYNCHRONIZER_EXECUTOR: &str = "executor";
pub const STORAGE_SYNCHRONIZER_LEDGER_UPDATER: &str = "ledger_updater";
pub const STORAGE_SYNCHRONIZER_COMMITTER: &str = "committer";
pub const STORAGE_SYNCHRONIZER_COMMIT_POST_PROCESSOR: &str = "commit_post_processor";
pub const STORAGE_SYNCHRONIZER_STATE_SNAPSHOT_RECEIVER: &str = "state_snapshot_receiver";

/// 当前正在执行 state sync 主循环的组件。
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ExecutingComponent {
    Bootstrapper,
    Consensus,
    ConsensusObserver,
    ContinuousSyncer,
}

impl ExecutingComponent {
    pub fn get_label(&self) -> &'static str {
        match self {
            ExecutingComponent::Bootstrapper => "bootstrapper",
            ExecutingComponent::Consensus => "consensus",
            ExecutingComponent::ConsensusObserver => "consensus_observer",
            ExecutingComponent::ContinuousSyncer => "continuous_syncer",
        }
    }
}

/// state sync storage synchronizer 执行的操作类型。
///
/// 每个变体都是稳定指标标签，用于区分版本推进、状态同步和 epoch 同步进度。
pub enum StorageSynchronizerOperations {
    AppliedTransactionOutputs, // 已 apply 的 transaction output 总数。
    ExecutedTransactions,      // 已执行交易总数。
    Synced,                    // 从 storage 读取到的最新同步版本。
    SyncedIncremental,         // 按已处理交易累计计算的最新同步版本。
    SyncedStates,              // 已同步 state 总数。
    SyncedEpoch,               // 从 storage 读取到的最新同步 epoch。
    SyncedEpochIncremental,    // 按已处理 epoch 累计计算的最新同步 epoch。
}

impl StorageSynchronizerOperations {
    pub fn get_label(&self) -> &'static str {
        match self {
            StorageSynchronizerOperations::AppliedTransactionOutputs => {
                "applied_transaction_outputs"
            },
            StorageSynchronizerOperations::ExecutedTransactions => "executed_transactions",
            StorageSynchronizerOperations::Synced => "synced",
            StorageSynchronizerOperations::SyncedIncremental => "synced_incremental",
            StorageSynchronizerOperations::SyncedStates => "synced_states",
            StorageSynchronizerOperations::SyncedEpoch => "synced_epoch",
            StorageSynchronizerOperations::SyncedEpochIncremental => "synced_epoch_incremental",
        }
    }
}

/// chunk size histogram 桶。
const CHUNK_SIZE_BUCKETS: &[f64] = &[
    1.0, 2.0, 4.0, 5.0, 10.0, 25.0, 50.0, 75.0, 100.0, 250.0, 500.0, 750.0, 1000.0, 2500.0, 5000.0,
    7500.0, 10_000.0, 12_500.0, 15_000.0, 17_500.0, 20_000.0, 25_000.0, 30_000.0, 35_000.0,
    40_000.0, 45_000.0, 50_000.0, 75_000.0, 100_000.0,
];

/// state sync bootstrapper 错误计数。
pub static BOOTSTRAPPER_ERRORS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_state_sync_bootstrapper_errors",
        "Counters related to state sync bootstrapper errors",
        &["error_label"]
    )
    .unwrap()
});

/// consensus 当前是否正在通过 state sync 执行。
pub static CONSENSUS_EXECUTING_GAUGE: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_state_sync_consensus_executing_gauge",
        "Gauge indicating whether consensus is currently executing"
    )
    .unwrap()
});

/// continuous syncer 错误计数。
pub static CONTINUOUS_SYNCER_ERRORS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_state_sync_continuous_syncer_errors",
        "Counters related to state sync continuous syncer errors",
        &["error_label"]
    )
    .unwrap()
});

/// state sync driver 通用计数。
pub static DRIVER_COUNTERS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_state_sync_driver_counters",
        "Counters related to the state sync driver",
        &["label"]
    )
    .unwrap()
});

/// data notification 阶段延迟 histogram。
pub static DATA_NOTIFICATION_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_state_sync_data_notification_latencies",
        "Counters related to the data notification latencies",
        &["label"],
        exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
    )
    .unwrap()
});

/// driver fallback mode 状态。
pub static DRIVER_FALLBACK_MODE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_state_sync_driver_fallback_mode",
        "Gauges related to the driver fallback mode",
        &["label"]
    )
    .unwrap()
});

/// 主 driver loop 当前执行组件计数。
pub static EXECUTING_COMPONENT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_state_sync_executing_component_counters",
        "Counters related to the currently executing component",
        &["label"]
    )
    .unwrap()
});

/// 发送给 storage synchronizer 的数据 chunk 大小 histogram。
pub static STORAGE_SYNCHRONIZER_CHUNK_SIZES: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_state_sync_storage_synchronizer_chunk_sizes",
        "Counter for tracking sizes of data chunks sent to the storage synchronizer",
        CHUNK_SIZE_BUCKETS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["label"]).unwrap()
});

/// storage synchronizer 错误计数。
pub static STORAGE_SYNCHRONIZER_ERRORS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_state_sync_storage_synchronizer_errors",
        "Counters related to storage synchronizer errors",
        &["error_label"]
    )
    .unwrap()
});

/// storage synchronizer gauge 集合。
pub static STORAGE_SYNCHRONIZER_GAUGES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_state_sync_storage_synchronizer_gauges",
        "Gauges related to the storage synchronizer",
        &["label"]
    )
    .unwrap()
});

/// storage synchronizer 阶段延迟 histogram。
pub static STORAGE_SYNCHRONIZER_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_state_sync_storage_synchronizer_latencies",
        "Counters related to the storage synchronizer latencies",
        &["label"],
        exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 20).unwrap(),
    )
    .unwrap()
});

/// storage synchronizer 操作进度 gauge。
pub static STORAGE_SYNCHRONIZER_OPERATIONS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_state_sync_version",
        "The versions processed by the storage synchronizer operations",
        &["type"]
    )
    .unwrap()
});

/// 跟踪 storage synchronizer pipeline channel 背压的 gauge。
pub static STORAGE_SYNCHRONIZER_PIPELINE_CHANNEL_BACKPRESSURE: Lazy<IntGaugeVec> =
    Lazy::new(|| {
        register_int_gauge_vec!(
            "aptos_state_sync_storage_synchronizer_pipeline_channel_backpressure",
            "Gauges for tracking the storage synchronizer pipeline channel backpressure",
            &["channel"]
        )
        .unwrap()
    });

/// 使用给定 label 递增 counter。
pub fn increment_counter(counter: &Lazy<IntCounterVec>, label: &str) {
    counter.with_label_values(&[label]).inc();
}

/// 按 delta 递增指定 label 的 gauge。
pub fn increment_gauge(gauge: &Lazy<IntGaugeVec>, label: &str, delta: u64) {
    gauge.with_label_values(&[label]).add(delta as i64);
}

/// 按 delta 递减指定 label 的 gauge。
pub fn decrement_gauge(gauge: &Lazy<IntGaugeVec>, label: &str, delta: u64) {
    gauge.with_label_values(&[label]).sub(delta as i64);
}

/// 为指定 histogram 和 label 记录一次耗时观测。
pub fn observe_duration(histogram: &Lazy<HistogramVec>, label: &str, start_time: Instant) {
    histogram
        .with_label_values(&[label])
        .observe(start_time.elapsed().as_secs_f64());
}

/// 为指定 histogram、label 和数值记录一次观测。
pub fn observe_value(histogram: &Lazy<HistogramVec>, label: &str, value: u64) {
    histogram.with_label_values(&[label]).observe(value as f64);
}

/// 读取指定 label 的 gauge 当前值。
pub fn read_gauge(gauge: &Lazy<IntGaugeVec>, label: &str) -> i64 {
    gauge.with_label_values(&[label]).get()
}

/// 设置指定 label 的 gauge 当前值。
pub fn set_gauge(gauge: &Lazy<IntGaugeVec>, label: &str, value: u64) {
    gauge.with_label_values(&[label]).set(value as i64);
}

/// 为指定 histogram 和 label 启动 timer。
pub fn start_timer(histogram: &Lazy<HistogramVec>, label: &str) -> HistogramTimer {
    histogram.with_label_values(&[label]).start_timer()
}
