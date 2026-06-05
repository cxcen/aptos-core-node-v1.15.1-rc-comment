// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_logger::{error, warn};
use aptos_metrics_core::{register_int_counter_vec, IntCounterVec};
use once_cell::sync::Lazy;
use prometheus::{
    proto::{MetricFamily, MetricType},
    Encoder,
};
use std::collections::HashMap;

// 常用 string 常量
pub const CONTENT_TYPE_JSON: &str = "application/json";
pub const CONTENT_TYPE_TEXT: &str = "text/plain";

/// 统计各类状态下 metrics 数量的 counter
pub static NUM_METRICS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!("aptos_metrics", "Number of metrics in certain states", &[
        "type"
    ])
    .unwrap()
});

/// 返回所有 metrics 的简单 utility function，格式为 HashMap
pub fn get_all_metrics() -> HashMap<String, String> {
    let metric_families = get_metric_families();
    get_metrics_map(metric_families)
}

/// 使用给定 encoder 编码 metrics 的简单 utility function
pub fn get_encoded_metrics(encoder: impl Encoder) -> Vec<u8> {
    // 收集并编码 metrics
    let metric_families = get_metric_families();
    let mut encoded_buffer = vec![];
    if let Err(error) = encoder.encode(&metric_families, &mut encoded_buffer) {
        error!("Failed to encode metrics! Error: {}", error);
        return vec![];
    }

    // 更新总 metric bytes counter
    NUM_METRICS
        .with_label_values(&["total_bytes"])
        .inc_by(encoded_buffer.len() as u64);

    encoded_buffer
}

/// 返回所有 metric family 的简单 utility function
fn get_metric_families() -> Vec<MetricFamily> {
    let metric_families = aptos_metrics_core::gather();
    let mut total: u64 = 0;
    let mut families_over_2000: u64 = 0;

    // 记录 metric gathering 自身的指标，以了解该过程可能产生的开销
    for metric_family in &metric_families {
        let family_count = metric_family.get_metric().len();
        if family_count > 2000 {
            families_over_2000 = families_over_2000.saturating_add(1);
            let name = metric_family.get_name();
            warn!(
                count = family_count,
                metric_family = name,
                "Metric Family '{}' over 2000 dimensions '{}'",
                name,
                family_count
            );
        }
        total = total.saturating_add(family_count as u64);
    }

    // 这些 metrics 会在下一次 pull 时上报，而不是创建新的 family
    NUM_METRICS.with_label_values(&["total"]).inc_by(total);
    NUM_METRICS
        .with_label_values(&["families_over_2000"])
        .inc_by(families_over_2000);

    metric_families
}

/// 解析并收集给定 family 关联的所有 metrics 的简单 utility function。
fn get_metrics_map(metric_families: Vec<MetricFamily>) -> HashMap<String, String> {
    // 待办：使用现有 metric encoder（与 prometheus/metric-server 使用的相同）
    let mut all_metrics = HashMap::new();

    // 处理每个 metric family
    for metric_family in metric_families {
        let values: Vec<_> = match metric_family.get_field_type() {
            MetricType::COUNTER => metric_family
                .get_metric()
                .iter()
                .map(|m| m.get_counter().get_value().to_string())
                .collect(),
            MetricType::GAUGE => metric_family
                .get_metric()
                .iter()
                .map(|m| m.get_gauge().get_value().to_string())
                .collect(),
            MetricType::SUMMARY => {
                error!("Unsupported Metric 'SUMMARY'");
                vec![]
            },
            MetricType::UNTYPED => {
                error!("Unsupported Metric 'UNTYPED'");
                vec![]
            },
            MetricType::HISTOGRAM => metric_family
                .get_metric()
                .iter()
                .map(|m| m.get_histogram().get_sample_count().to_string())
                .collect(),
        };
        let metric_names = metric_family.get_metric().iter().map(|m| {
            let label_strings: Vec<String> = m
                .get_label()
                .iter()
                .map(|l| format!("{}={}", l.get_name(), l.get_value()))
                .collect();
            let labels_string = format!("{{{}}}", label_strings.join(","));
            format!("{}{}", metric_family.get_name(), labels_string)
        });

        for (name, value) in metric_names.zip(values.into_iter()) {
            all_metrics.insert(name, value);
        }
    }

    all_metrics
}
