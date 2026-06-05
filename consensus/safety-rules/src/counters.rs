// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::unwrap_used)]

use aptos_metrics_core::{
    register_histogram_vec, register_int_counter_vec, register_int_gauge_vec, HistogramTimer,
    HistogramVec, IntCounterVec, IntGaugeVec,
};
use once_cell::sync::Lazy;

/// 当前 SafetyRules 所处的 epoch。
pub const EPOCH: &str = "epoch";
/// 已签 vote/timeout 的最高投票 round，用于监控 round 单调推进。
pub const LAST_VOTED_ROUND: &str = "last_voted_round";
/// 已签 timeout 的最高 round，用于监控 2-chain order vote 的安全边界。
pub const HIGHEST_TIMEOUT_ROUND: &str = "highest_timeout_round";
/// 当前 preferred round，用于监控 preferred block 规则是否推进。
pub const PREFERRED_ROUND: &str = "preferred_round";
/// 当前 waypoint 的版本号，用于观察 epoch change proof 推进情况。
pub const WAYPOINT_VERSION: &str = "waypoint_version";

/// SafetyRules 内部与外部调用延迟。
pub static LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_safety_rules_latency",
        "Time to perform an operation",
        &["source", "field"]
    )
    .unwrap()
});

/// SafetyRules 请求结果计数，按方法和结果分类。
static QUERY_COUNTER: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_safety_rules_queries",
        "Outcome of calling into LSR",
        &["method", "result"]
    )
    .unwrap()
});

/// SafetyRules 持久化安全状态的最新观测值。
static STATE_GAUGE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_safety_rules_state",
        "Current internal state of LSR",
        &["field"]
    )
    .unwrap()
});

pub fn increment_query(method: &str, result: &str) {
    QUERY_COUNTER.with_label_values(&[method, result]).inc();
}

pub fn start_timer(source: &str, field: &str) -> HistogramTimer {
    LATENCY.with_label_values(&[source, field]).start_timer()
}

pub fn set_state(field: &str, value: i64) {
    STATE_GAUGE.with_label_values(&[field]).set(value);
}

#[cfg(test)]
pub fn get_state(field: &str) -> i64 {
    STATE_GAUGE.with_label_values(&[field]).get()
}
