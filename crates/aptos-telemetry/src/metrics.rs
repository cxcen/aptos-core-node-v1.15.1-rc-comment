// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    register_int_counter, register_int_counter_vec, IntCounter, IntCounterVec,
};
use once_cell::sync::Lazy;

/// TelemetrySender 成功发送到 Telemetry Service 的 telemetry event 计数器。
pub(crate) static APTOS_TELEMETRY_SERVICE_SUCCESS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_telemetry_service_success",
        "Number of telemetry events successfully sent to telemetry service",
        &["event_name"]
    )
    .unwrap()
});

/// TelemetrySender 发送到 Telemetry Service 失败的 telemetry event 计数器。
pub(crate) static APTOS_TELEMETRY_SERVICE_FAILURE: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_telemetry_service_failure",
        "Number of telemetry events that failed to send to telemetry service",
        &["event_name"]
    )
    .unwrap()
});

/// 成功发送到 GA 兼容路径的 telemetry event 计数器。
/// TODO: 清理 GA telemetry exporter 时同步清理该指标。
pub(crate) static APTOS_TELEMETRY_SUCCESS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_telemetry_success",
        "Number of telemetry events successfully sent",
        &["event_name"]
    )
    .unwrap()
});

/// 发送到 GA 兼容路径失败的 telemetry event 计数器。
/// TODO: 清理 GA telemetry exporter 时同步清理该指标。
pub(crate) static APTOS_TELEMETRY_FAILURE: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_telemetry_failure",
        "Number of telemetry events that failed to send",
        &["event_name"]
    )
    .unwrap()
});

/// 增加发送到 GA 兼容路径成功的 telemetry event 数。
pub(crate) fn increment_telemetry_successes(event_name: &str) {
    APTOS_TELEMETRY_SUCCESS
        .with_label_values(&[event_name])
        .inc();
}

/// 增加发送到 GA 兼容路径失败的 telemetry event 数。
pub(crate) fn increment_telemetry_failures(event_name: &str) {
    APTOS_TELEMETRY_FAILURE
        .with_label_values(&[event_name])
        .inc();
}

/// 增加发送到 Telemetry Service 成功的 telemetry event 数。
pub(crate) fn increment_telemetry_service_successes(event_name: &str) {
    APTOS_TELEMETRY_SERVICE_SUCCESS
        .with_label_values(&[event_name])
        .inc();
}

/// 增加发送到 Telemetry Service 失败的 telemetry event 数。
pub(crate) fn increment_telemetry_service_failures(event_name: &str) {
    APTOS_TELEMETRY_SERVICE_FAILURE
        .with_label_values(&[event_name])
        .inc();
}

/// 成功发送到 Telemetry Service 的 log ingest event 计数器。
pub(crate) static APTOS_LOG_INGEST_SUCCESS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_log_ingest_success",
        "Number of log ingest events successfully sent"
    )
    .unwrap()
});

/// 因单条日志过大而被忽略的 log ingest event 计数器。
pub(crate) static APTOS_LOG_INGEST_TOO_LARGE: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_log_ingest_too_large",
        "Number of log ingest events that were too large"
    )
    .unwrap()
});

/// 发送到 Telemetry Service 失败的 log ingest event 计数器。
pub(crate) static APTOS_LOG_INGEST_FAILURE: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_log_ingest_failure",
        "Number of log ingest events that failed to send"
    )
    .unwrap()
});

/// 增加成功发送到 Telemetry Service 的 log ingest event 数。
pub(crate) fn increment_log_ingest_successes_by(v: u64) {
    APTOS_LOG_INGEST_SUCCESS.inc_by(v);
}

/// 增加因单条日志过大而被忽略的 log ingest event 数。
pub(crate) fn increment_log_ingest_too_large_by(v: u64) {
    APTOS_LOG_INGEST_TOO_LARGE.inc_by(v);
}

/// 增加发送失败的 log ingest event 数。
pub(crate) fn increment_log_ingest_failures_by(v: u64) {
    APTOS_LOG_INGEST_FAILURE.inc_by(v);
}
