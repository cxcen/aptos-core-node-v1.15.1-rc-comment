// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::constants::GCP_SERVICE_PROJECT_ID_ENV;
use std::env;

/// 从当前 tracing span 和 GCP project 环境变量构造 Cloud Trace 资源名。
///
/// 没有 trace_id 字段或缺少 GCP_METADATA_PROJECT_ID 时返回 None，日志仍会正常写出，
/// 只是不会附带 `logging.googleapis.com/trace` 字段。
pub fn gcp_trace_id() -> Option<String> {
    let current_span = tracing::Span::current();
    current_span
        .field("trace_id")
        .zip(env::var(GCP_SERVICE_PROJECT_ID_ENV).ok())
        .map(|(trace_id, project_id)| format!("projects/{}/traces/{}", project_id, trace_id))
}

/// 以 `trace` 级别写日志，并在可用时附加 GCP Cloud Trace 字段。
#[macro_export]
macro_rules! trace {
    ($($arg:tt)+) => {
        $crate::log!(aptos_logger::Level::Trace, $($arg)+)
    };
}

/// 以 `debug` 级别写日志，并在可用时附加 GCP Cloud Trace 字段。
#[macro_export]
macro_rules! debug {
    ($($arg:tt)+) => {
        $crate::log!(aptos_logger::Level::Debug, $($arg)+)
    };
}

/// 以 `info` 级别写日志，并在可用时附加 GCP Cloud Trace 字段。
#[macro_export]
macro_rules! info {
    ($($arg:tt)+) => {
        $crate::log!(aptos_logger::Level::Info, $($arg)+)
    };
}

/// 以 `warn` 级别写日志，并在可用时附加 GCP Cloud Trace 字段。
#[macro_export]
macro_rules! warn {
    ($($arg:tt)+) => {
        $crate::log!(aptos_logger::Level::Warn, $($arg)+)
    };
}

/// 以 `error` 级别写日志，并在可用时附加 GCP Cloud Trace 字段。
#[macro_export]
macro_rules! error {
    ($($arg:tt)+) => {
        $crate::log!(aptos_logger::Level::Error, $($arg)+)
    };
}

/// 按指定级别写日志，推荐业务代码优先使用具体级别宏。
///
/// 每次调用都会读取当前 span，并在存在 trace_id 时尝试读取 GCP_METADATA_PROJECT_ID；
/// 因此热路径应保持日志级别过滤和采样策略合理，避免额外环境变量读取成本。
#[macro_export]
macro_rules! log {
    // 入口形式：日志级别加结构化字段/格式化参数。
    ($level:expr, $($args:tt)+) => {{
        if let Some(trace_id) = $crate::gcp_logger::gcp_trace_id() {
            aptos_logger::log!($level, "logging.googleapis.com/trace"=%trace_id, $($args)+)
        } else {
            aptos_logger::log!($level, $($args)+)
        }
    }};
}
