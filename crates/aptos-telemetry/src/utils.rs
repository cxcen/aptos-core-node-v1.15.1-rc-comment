// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_telemetry_service::types::telemetry::TelemetryEvent;
use prometheus::proto::MetricFamily;
use std::collections::BTreeMap;

/// build information telemetry event name。
const APTOS_NODE_BUILD_INFORMATION: &str = "APTOS_NODE_BUILD_INFORMATION";
/// build information 字段 key。
pub const BUILD_CHAIN_ID: &str = "build_chain_id";

/// 根据 build information 创建 telemetry event。
pub(crate) async fn create_build_info_telemetry_event(
    build_info: BTreeMap<String, String>,
) -> TelemetryEvent {
    // 直接透传 build_info 字段；该 helper 不读取环境或修改节点状态。
    TelemetryEvent {
        name: APTOS_NODE_BUILD_INFORMATION.into(),
        params: build_info,
    }
}

/// 当 optional value 存在时将其写入 map。
pub(crate) fn insert_optional_value(
    map: &mut BTreeMap<String, String>,
    key: &str,
    value: Option<String>,
) {
    if let Some(value) = value {
        map.insert(key.to_string(), value);
    }
}

/// 汇总给定 metric families 中所有 gauge 的值。
pub fn sum_all_gauges(metric_families: &Vec<MetricFamily>) -> f64 {
    let mut gauge_sum = 0.0;
    for metric_family in metric_families {
        for metric in metric_family.get_metric() {
            gauge_sum += metric.get_gauge().get_value();
        }
    }
    gauge_sum
}

/// 汇总给定 metric families 中所有 histogram sample count。
pub fn sum_all_histogram_counts(metric_families: &Vec<MetricFamily>) -> f64 {
    let mut count_sum = 0.0;
    for metric_family in metric_families {
        for metric in metric_family.get_metric() {
            count_sum += metric.get_histogram().get_sample_count() as f64
        }
    }
    count_sum
}

/// 汇总给定 metric families 中所有 histogram sample sum。
pub fn sum_all_histogram_sums(metric_families: &Vec<MetricFamily>) -> f64 {
    let mut count_sum = 0.0;
    for metric_family in metric_families {
        for metric in metric_family.get_metric() {
            count_sum += metric.get_histogram().get_sample_sum()
        }
    }
    count_sum
}
