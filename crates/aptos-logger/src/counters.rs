// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 用于观测日志提交质量的日志指标。
use once_cell::sync::Lazy;
use prometheus::{register_int_counter, IntCounter};

/// 日志宏提交的结构化日志数量。
pub static STRUCT_LOG_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!("aptos_struct_log_count", "Count of the struct logs.").unwrap()
});

/// 已处理的结构化日志数量，但不保证已发送到远端。
pub static PROCESSED_STRUCT_LOG_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_struct_log_processed_count",
        "Count of the struct logs received by the sender."
    )
    .unwrap()
});

/// 按日志级别统计的日志数量。
pub static ERROR_LOG_COUNT: Lazy<IntCounter> =
    Lazy::new(|| register_int_counter!("aptos_error_log_count", "Count of error!() logs").unwrap());
pub static WARN_LOG_COUNT: Lazy<IntCounter> =
    Lazy::new(|| register_int_counter!("aptos_warn_log_count", "Count of warn!() logs").unwrap());
pub static INFO_LOG_COUNT: Lazy<IntCounter> =
    Lazy::new(|| register_int_counter!("aptos_info_log_count", "Count of info!() logs").unwrap());

/// 日志发送到队列失败时递增的指标。
pub static STRUCT_LOG_QUEUE_ERROR_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_struct_log_queue_error_count",
        "Count of all errors during queuing struct logs."
    )
    .unwrap()
});

pub static STRUCT_LOG_PARSE_ERROR_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_struct_log_parse_error_count",
        "Count of all parse errors during struct logs."
    )
    .unwrap()
});

/// 日志 ingest 写入失败计数器；发送侧指标见 aptos-telemetry。
pub static APTOS_LOG_INGEST_WRITER_FULL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_log_ingest_writer_full",
        "Number of log ingest writes that failed due to channel full"
    )
    .unwrap()
});

/// 日志 ingest 写入失败计数器；发送侧指标见 aptos-telemetry。
pub static APTOS_LOG_INGEST_WRITER_DISCONNECTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_log_ingest_writer_disconnected",
        "Number of log ingest writes that failed due to channel disconnected"
    )
    .unwrap()
});
