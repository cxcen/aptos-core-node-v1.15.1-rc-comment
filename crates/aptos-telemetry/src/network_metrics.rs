// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils;
use aptos_telemetry_service::types::telemetry::TelemetryEvent;
use prometheus::core::Collector;
use std::collections::BTreeMap;

/// network metrics telemetry event name。
const APTOS_NODE_NETWORK_METRICS: &str = "APTOS_NODE_NETWORK_METRICS";

/// network metrics 字段 key。
const NETWORK_INBOUND_CONNECTIONS: &str = "network_inbound_connections";
const NETWORK_INBOUND_MESSAGE_SUM: &str = "network_inbound_message_sum";
const NETWORK_INBOUND_TRAFFIC_SUM: &str = "network_inbound_traffic_sum";
const NETWORK_OUTBOUND_CONNECTIONS: &str = "network_outbound_connections";
const NETWORK_OUTBOUND_MESSAGE_SUM: &str = "network_outbound_message_sum";
const NETWORK_OUTBOUND_TRAFFIC_SUM: &str = "network_outbound_traffic_sum";

/// 创建 network metrics telemetry event。
pub(crate) async fn create_network_metric_telemetry_event() -> TelemetryEvent {
    // 收集 network metrics；这里只读取 Prometheus 指标快照。
    let network_metrics = get_network_metrics();

    // 创建并返回 telemetry event。
    TelemetryEvent {
        name: APTOS_NODE_NETWORK_METRICS.into(),
        params: network_metrics,
    }
}

/// 暴露节点 network metrics 的快照。
pub fn get_network_metrics() -> BTreeMap<String, String> {
    let mut network_metrics: BTreeMap<String, String> = BTreeMap::new();
    collect_network_metrics(&mut network_metrics);
    network_metrics
}

/// 收集 network metrics 并追加到给定 map。
fn collect_network_metrics(network_metrics: &mut BTreeMap<String, String>) {
    collect_connection_metrics(network_metrics);
    collect_message_and_traffic_metrics(network_metrics);
}

/// 收集连接数指标并追加到 map。
fn collect_connection_metrics(network_metrics: &mut BTreeMap<String, String>) {
    // 根据 direction label 计算 inbound/outbound 连接数。
    let mut inbound_connection_count: f64 = 0.0;
    let mut outbound_connection_count: f64 = 0.0;
    for metric_family in aptos_network::counters::APTOS_CONNECTIONS.collect() {
        for metric in metric_family.get_metric() {
            // TODO(joshlind): 避免依赖可能变化的字符串 label。
            for label in metric.get_label() {
                if label.get_name() == "direction" {
                    if label.get_value() == "inbound" {
                        inbound_connection_count += metric.get_gauge().get_value();
                    } else if label.get_value() == "outbound" {
                        outbound_connection_count += metric.get_gauge().get_value();
                    }
                }
            }
        }
    }

    // 写入连接数指标。
    network_metrics.insert(
        NETWORK_INBOUND_CONNECTIONS.into(),
        inbound_connection_count.to_string(),
    );
    network_metrics.insert(
        NETWORK_OUTBOUND_CONNECTIONS.into(),
        outbound_connection_count.to_string(),
    );
}

/// 收集 message count 和 traffic size 指标并追加到 map。
fn collect_message_and_traffic_metrics(network_metrics: &mut BTreeMap<String, String>) {
    // 计算 inbound messages 和 traffic。
    let inbound_metric_families =
        aptos_network::counters::NETWORK_APPLICATION_INBOUND_METRIC.collect();
    let network_inbound_message_sum = utils::sum_all_histogram_counts(&inbound_metric_families);
    let network_inbound_traffic_sum = utils::sum_all_histogram_sums(&inbound_metric_families);

    // 计算 outbound messages 和 traffic。
    let outbound_metric_families =
        aptos_network::counters::NETWORK_APPLICATION_OUTBOUND_METRIC.collect();
    let network_outbound_message_sum = utils::sum_all_histogram_counts(&outbound_metric_families);
    let network_outbound_traffic_sum = utils::sum_all_histogram_sums(&outbound_metric_families);

    // 写入聚合后的 network metrics。
    network_metrics.insert(
        NETWORK_INBOUND_MESSAGE_SUM.into(),
        network_inbound_message_sum.to_string(),
    );
    network_metrics.insert(
        NETWORK_INBOUND_TRAFFIC_SUM.into(),
        network_inbound_traffic_sum.to_string(),
    );
    network_metrics.insert(
        NETWORK_OUTBOUND_MESSAGE_SUM.into(),
        network_outbound_message_sum.to_string(),
    );
    network_metrics.insert(
        NETWORK_OUTBOUND_TRAFFIC_SUM.into(),
        network_outbound_traffic_sum.to_string(),
    );
}
