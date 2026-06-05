// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_config::network_id::NetworkId;
use aptos_metrics_core::{
    register_histogram_vec, register_int_counter_vec, register_int_gauge_vec, HistogramVec,
    IntCounterVec, IntGaugeVec,
};
use once_cell::sync::Lazy;
use std::time::Instant;

/// storage service 使用的稳定指标 label 常量。
pub const LRU_CACHE_HIT: &str = "lru_cache_hit";
pub const LRU_CACHE_PROBE: &str = "lru_cache_probe";
pub const OPTIMISTIC_FETCH_ADD: &str = "optimistic_fetch_add";
pub const OPTIMISTIC_FETCH_EXPIRE: &str = "optimistic_fetch_expire";
pub const RESULT_SUCCESS: &str = "success";
pub const RESULT_FAILURE: &str = "failure";
pub const SUBSCRIPTION_ADD: &str = "subscription_add";
pub const SUBSCRIPTION_EXPIRE: &str = "subscription_expire";
pub const SUBSCRIPTION_FAILURE: &str = "subscription_failure";
pub const SUBSCRIPTION_NEW_STREAM: &str = "subscription_new_stream";
pub const TRUNCATION_FOR_SIZE: &str = "size_truncation";
pub const TRUNCATION_FOR_TIME: &str = "time_truncation";

// 请求处理耗时 histogram buckets，单位为秒。
const REQUEST_PROCESSING_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 7.5, 10.0, 15.0, 20.0, 30.0, 40.0,
    60.0, 120.0, 180.0, 240.0, 300.0,
];

/// 当前处于 ignored 状态的 peer 数量。
pub static IGNORED_PEER_COUNT: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_storage_service_server_ignored_peer_count",
        "Gauge for tracking the number of actively ignored peers",
        &["network_id"]
    )
    .unwrap()
});

/// storage service server 侧 LRU cache 事件计数。
pub static LRU_CACHE_EVENT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_lru_cache",
        "Counters for lru cache events in the storage server",
        &["network_id", "event"]
    )
    .unwrap()
});

/// storage response 因网络 frame 大小或 storage read 时间限制被截断的次数。
pub static NETWORK_FRAME_OVERFLOW: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_network_frame_overflow",
        "Counters for network frame overflows in the storage server",
        &["truncation_reason", "response_type"]
    )
    .unwrap()
});

/// 当前 active optimistic fetch 数量。
pub static OPTIMISTIC_FETCH_COUNT: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_storage_service_server_optimistic_fetch_count",
        "Gauge for tracking the number of active optimistic fetches",
        &["network_id"]
    )
    .unwrap()
});

/// optimistic fetch 请求生命周期事件计数。
pub static OPTIMISTIC_FETCH_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_optimistic_fetch_event",
        "Counters related to optimistic fetch events",
        &["network_id", "event"]
    )
    .unwrap()
});

/// optimistic fetch 请求从挂起到回复的处理耗时。
pub static OPTIMISTIC_FETCH_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_optimistic_fetch_latency",
        "Time it takes to process an optimistic fetch request",
        &["network_id", "request_type", "result"],
        REQUEST_PROCESSING_LATENCY_BUCKETS_SECS.to_vec(),
    )
    .unwrap()
});

/// storage service server 侧 pending network events 计数。
pub static PENDING_STORAGE_SERVER_NETWORK_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_pending_network_events",
        "Counters for pending network events for the storage server",
        &["state"]
    )
    .unwrap()
});

/// storage service 处理过程中遇到的错误计数。
pub static STORAGE_ERRORS_ENCOUNTERED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_errors",
        "Counters related to the storage server errors encountered",
        &["network_id", "error_type"]
    )
    .unwrap()
});

/// 被 peer 速率限制拒绝的 storage service 请求计数。
pub static STORAGE_REQUESTS_RATE_LIMITED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_requests_rate_limited",
        "Counters related to the storage server requests that were rate limited",
        &["network_id", "request_type"]
    )
    .unwrap()
});

/// 收到的 storage service 请求计数。
pub static STORAGE_REQUESTS_RECEIVED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_requests_received",
        "Counters related to the storage server requests received",
        &["network_id", "request_type"]
    )
    .unwrap()
});

/// 已发送 storage service 响应计数。
pub static STORAGE_RESPONSES_SENT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_responses_sent",
        "Counters related to the storage server responses sent",
        &["network_id", "response_type"]
    )
    .unwrap()
});

/// 从 storage service DB 读取数据的耗时。
pub static STORAGE_DB_READ_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_db_read_latency",
        "Time it takes to read data from the storage service DB",
        &["request_type", "result"],
    )
    .unwrap()
});

/// 读取并打包 storage service response 的耗时。
pub static STORAGE_FETCH_PROCESSING_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_fetch_processing_latency",
        "Time it takes to fetch and package a storage service response",
        &["network_id", "request_type", "result"],
    )
    .unwrap()
});

/// 创建 storage service response 的耗时。
pub static STORAGE_RESPONSE_CREATION_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_response_creation_latency",
        "Time it takes to create a storage service response",
        &["network_id", "request_type", "result"],
    )
    .unwrap()
});

/// 处理 storage request 的总耗时。
pub static STORAGE_REQUEST_PROCESSING_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_request_latency",
        "Time it takes to process a storage service request",
        &["network_id", "request_type", "result"],
        REQUEST_PROCESSING_LATENCY_BUCKETS_SECS.to_vec(),
    )
    .unwrap()
});

/// 验证 storage request 的耗时。
pub static STORAGE_REQUEST_VALIDATION_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_request_validation_latency",
        "Time it takes to validate a storage service request",
        &["network_id", "request_type", "result"],
        REQUEST_PROCESSING_LATENCY_BUCKETS_SECS.to_vec(),
    )
    .unwrap()
});

/// 当前 active subscriptions 数量。
pub static SUBSCRIPTION_COUNT: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_storage_service_server_subscription_count",
        "Gauge for tracking the number of active subscriptions",
        &["network_id"]
    )
    .unwrap()
});

/// subscription 生命周期事件计数。
pub static SUBSCRIPTION_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_storage_service_server_subscription_event",
        "Counters related to subscription events",
        &["network_id", "event"]
    )
    .unwrap()
});

/// subscription request 从挂起到回复的处理耗时。
pub static SUBSCRIPTION_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_storage_service_server_subscription_latency",
        "Time it takes to process a subscription request",
        &["network_id", "request_type", "result"],
        REQUEST_PROCESSING_LATENCY_BUCKETS_SECS.to_vec(),
    )
    .unwrap()
});

/// 为指定响应类型增加 chunk 截断计数。
pub fn increment_chunk_truncation_counter(truncation_reason: &str, response_type: &str) {
    NETWORK_FRAME_OVERFLOW
        .with_label_values(&[truncation_reason, response_type])
        .inc()
}

/// 使用网络和业务 label 增加给定 counter。
pub fn increment_counter(counter: &Lazy<IntCounterVec>, network_id: NetworkId, label: String) {
    counter
        .with_label_values(&[network_id.as_str(), &label])
        .inc();
}

/// 设置带单个 label 的 gauge 值。
pub fn set_gauge(counter: &Lazy<IntGaugeVec>, label: &str, value: u64) {
    counter.with_label_values(&[label]).set(value as i64);
}

/// 为给定 histogram 记录从 `start_time` 到当前的耗时。
pub fn observe_duration(
    histogram: &Lazy<HistogramVec>,
    label_values: Vec<String>,
    start_time: Instant,
) {
    // 计算从起点到当前的秒级耗时。
    let duration_secs = start_time.elapsed().as_secs_f64();

    // histogram API 需要 `&str` label slice。
    let label_values = label_values
        .iter()
        .map(|label| label.as_str())
        .collect::<Vec<_>>();
    histogram
        .with_label_values(&label_values)
        .observe(duration_secs);
}
