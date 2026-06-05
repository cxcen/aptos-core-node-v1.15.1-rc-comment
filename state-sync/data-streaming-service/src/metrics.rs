// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, histogram_opts, register_histogram_vec, register_int_counter,
    register_int_counter_vec, register_int_gauge, HistogramTimer, HistogramVec, IntCounter,
    IntCounterVec, IntGauge,
};
use once_cell::sync::Lazy;
use std::time::Instant;

// subscription stream 终止原因 label。
pub const MAX_CONSECUTIVE_REQUESTS_LABEL: &str = "max_consecutive_requests";

// data response chunk size 的 histogram 分桶。
const DATA_RESPONSE_CHUNK_SIZE_BUCKETS: &[f64] = &[
    1.0, 2.0, 4.0, 5.0, 10.0, 25.0, 50.0, 75.0, 100.0, 250.0, 500.0, 750.0, 1000.0, 2500.0, 5000.0,
    7500.0, 10_000.0, 12_500.0, 15_000.0, 17_500.0, 20_000.0, 25_000.0, 30_000.0, 35_000.0,
    40_000.0, 45_000.0, 50_000.0, 75_000.0, 100_000.0,
];

// 网络延迟 histogram 分桶。默认分桶只到 10 秒，而同步请求通常需要更长观察窗口。
const NETWORK_LATENCY_BUCKETS: [f64; 14] = [
    0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 7.5, 10.0, 15.0, 20.0, 30.0, 40.0, 60.0,
];

/// 当前活跃 data stream 数量的 gauge。
pub static ACTIVE_DATA_STREAMS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_data_streaming_service_active_data_streams",
        "Counters related to the number of active data streams",
    )
    .unwrap()
});

/// data stream notification 发送失败次数的 counter。
pub static DATA_STREAM_SEND_FAILURE: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_data_streaming_service_stream_send_failure",
        "Counters related to send failures along the data stream",
    )
    .unwrap()
});

/// 新建 data stream 次数的 counter。
pub static CREATE_DATA_STREAM: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_create_data_stream",
        "Counters related to the creation of new data streams",
        &["request_type"]
    )
    .unwrap()
});

/// 新建 subscription stream 次数的 counter。
pub static CREATE_SUBSCRIPTION_STREAM: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_data_streaming_service_create_subscription_stream",
        "Counters related to the creation of new subscription streams",
    )
    .unwrap()
});

/// data stream 终止次数的 counter。
pub static TERMINATE_DATA_STREAM: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_terminate_data_stream",
        "Counters related to the termination of existing data streams",
        &["feedback_type"]
    )
    .unwrap()
});

/// subscription stream 终止次数的 counter。
pub static TERMINATE_SUBSCRIPTION_STREAM: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_terminate_subscription_stream",
        "Counters related to the termination of existing subscription streams",
        &["termination_reason"]
    )
    .unwrap()
});

/// stream progress 检查错误次数的 counter。
pub static CHECK_STREAM_PROGRESS_ERROR: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_check_progress_error",
        "Counters related to stream progress check errors",
        &["error_type"]
    )
    .unwrap()
});

/// global data summary 检查错误次数的 counter。
pub static GLOBAL_DATA_SUMMARY_ERROR: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_global_summary_error",
        "Counters related to global data summary errors",
        &["error_type"]
    )
    .unwrap()
});

/// 已发送 data request 数量的 counter。
pub static SENT_DATA_REQUESTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_sent_data_requests",
        "Counters related to sent data requests",
        &["request_type"]
    )
    .unwrap()
});

/// 为补齐缺失数据而发送的 data request 数量 counter。
pub static SENT_DATA_REQUESTS_FOR_MISSING_DATA: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_sent_data_requests_for_missing_data",
        "Counters related to sent data requests for missing data",
        &["request_type"]
    )
    .unwrap()
});

/// 被重试的 data request 数量 counter。
///
/// label 中包含重试后使用的新 timeout，便于观察指数退避行为。
pub static RETRIED_DATA_REQUESTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_retried_data_requests",
        "Counters related to retried data requests",
        &["request_type", "request_timeout"]
    )
    .unwrap()
});

/// 当前动态 prefetch 允许的最大并发请求数 gauge。
pub static MAX_CONCURRENT_PREFETCHING_REQUESTS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_data_streaming_service_max_concurrent_prefetching_requests",
        "The number of max concurrent prefetching requests",
    )
    .unwrap()
});

/// pending data response 总数 gauge。
pub static PENDING_DATA_RESPONSES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_data_streaming_service_pending_data_responses",
        "Counters related to the number of pending data responses",
    )
    .unwrap()
});

/// 已完成但仍在队列中等待顺序处理的 pending response 数量 gauge。
pub static COMPLETE_PENDING_DATA_RESPONSES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_data_streaming_service_complete_pending_data_responses",
        "Counters related to the number of complete pending data responses",
    )
    .unwrap()
});

/// 已收到 data response 数量 counter。
pub static RECEIVED_DATA_RESPONSE: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_received_data_response",
        "Counters related to received data responses",
        &["response_type"]
    )
    .unwrap()
});

/// 已收到 data chunk 大小 histogram。
pub static RECEIVED_DATA_RESPONSE_CHUNK_SIZE: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_data_streaming_service_received_data_chunk_sizes",
        "Counter for tracking sizes of data chunks received by the data stream",
        DATA_RESPONSE_CHUNK_SIZE_BUCKETS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["request_type", "response_type"]).unwrap()
});

/// data response 错误数量 counter。
pub static RECEIVED_RESPONSE_ERROR: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_streaming_service_received_response_error",
        "Counters related to received response errors",
        &["error_type"]
    )
    .unwrap()
});

/// subscription stream lag gauge，单位为版本数。
pub static SUBSCRIPTION_STREAM_LAG: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_data_streaming_service_subscription_stream_lag",
        "Counters related to the subscription stream lag",
    )
    .unwrap()
});

/// 处理 data request 的耗时 histogram。
pub static DATA_REQUEST_PROCESSING_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_data_streaming_service_data_request_processing_latency",
        "Counters related to data request processing latencies",
        NETWORK_LATENCY_BUCKETS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["request_type"]).unwrap()
});

/// data response 成功后发送 notification 的耗时 histogram。
pub static DATA_NOTIFICATION_SEND_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_data_streaming_service_data_notification_send_latency",
        "Counters related to the data notification send latency",
        &["label"],
        exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 30).unwrap(),
    )
    .unwrap()
});

/// 使用单个 label 递增 counter。
pub fn increment_counter(counter: &Lazy<IntCounterVec>, label: &str) {
    counter.with_label_values(&[label]).inc();
}

/// 使用两个 label 递增 counter。
pub fn increment_counter_multiple_labels(
    counter: &Lazy<IntCounterVec>,
    first_label: &str,
    second_label: &str,
) {
    counter
        .with_label_values(&[first_label, second_label])
        .inc();
}

/// 向 histogram 写入从 `start_time` 到当前时间的耗时观测。
pub fn observe_duration(histogram: &Lazy<HistogramVec>, label: &str, start_time: Instant) {
    histogram
        .with_label_values(&[label])
        .observe(start_time.elapsed().as_secs_f64());
}

/// 向带两个 label 的 histogram 写入数值观测。
pub fn observe_values(
    histogram: &Lazy<HistogramVec>,
    first_label: &str,
    second_label: &str,
    value: u64,
) {
    histogram
        .with_label_values(&[first_label, second_label])
        .observe(value as f64);
}

/// 设置当前活跃 data stream 数。
pub fn set_active_data_streams(value: usize) {
    ACTIVE_DATA_STREAMS.set(value as i64);
}

/// 设置动态 prefetch 最大并发请求数。
pub fn set_max_concurrent_requests(value: u64) {
    MAX_CONCURRENT_PREFETCHING_REQUESTS.set(value as i64);
}

/// 设置已完成 pending response 数。
pub fn set_complete_pending_data_responses(value: u64) {
    COMPLETE_PENDING_DATA_RESPONSES.set(value as i64);
}

/// 设置 pending response 总数。
pub fn set_pending_data_responses(value: u64) {
    PENDING_DATA_RESPONSES.set(value as i64);
}

/// 设置 subscription stream lag。
pub fn set_subscription_stream_lag(value: u64) {
    SUBSCRIPTION_STREAM_LAG.set(value as i64);
}

/// 为指定 histogram 和 label 启动 timer。
pub fn start_timer(histogram: &Lazy<HistogramVec>, label: String) -> HistogramTimer {
    histogram.with_label_values(&[&label]).start_timer()
}
