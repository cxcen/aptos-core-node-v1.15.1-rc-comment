// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_config::network_id::PeerNetworkId;
use aptos_crypto::_once_cell::sync::Lazy;
use aptos_metrics_core::{
    histogram_opts, register_histogram_vec, register_int_counter_vec, register_int_gauge_vec,
    HistogramTimer, HistogramVec, IntCounterVec, IntGaugeVec,
};

// 指标常量和 label：这些字符串会成为 Prometheus label 值，不能随意改名。
pub const BLOCK_TIMESTAMP_LAG_LABEL: &str = "block_timestamp_lag";
pub const PRIORITIZED_PEER: &str = "prioritized_peer";
pub const PROPOSE_TO_SEEN_LATENCY_LABEL: &str = "propose_to_seen_latency";
pub const PROPOSE_TO_SYNC_LATENCY_LABEL: &str = "propose_to_sync_latency";
pub const REGULAR_PEER: &str = "regular_peer";
pub const SEEN_TO_SYNC_LATENCY_LABEL: &str = "seen_to_sync_latency";
pub const TOTAL_COUNT_LABEL: &str = "TOTAL_COUNT";

// TOOD(joshlind): 后续可把 peer priority 重新加入请求维度。

/// 记录已发送请求数量的 counter。
pub static SENT_REQUESTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_client_sent_requests",
        "Counters related to sent requests",
        &["request_types", "network"]
    )
    .unwrap()
});

/// 记录成功响应数量的 counter。
pub static SUCCESS_RESPONSES: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_client_success_responses",
        "Counters related to success responses",
        &["response_type", "network"]
    )
    .unwrap()
});

/// 记录错误响应数量的 counter。
pub static ERROR_RESPONSES: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_data_client_error_responses",
        "Counters related to error responses",
        &["response_type", "network"]
    )
    .unwrap()
});

// 每个逻辑请求触发的 multi-fetch fan-out 数量分桶。
const MULTI_FETCH_BUCKETS: &[f64] = &[
    1.0, 2.0, 3.0, 4.0, 5.0, 6.0, 7.0, 8.0, 9.0, 10.0, 15.0, 20.0, 30.0, 40.0, 50.0, 60.0, 70.0,
    80.0, 90.0, 100.0, 150.0, 200.0, 300.0, 400.0, 500.0,
];

/// 记录每个逻辑请求实际发送 multi-fetch 数量的 histogram。
pub static MULTI_FETCHES_PER_REQUEST: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_data_client_multi_fetches_per_request",
        "Counters related to the number of multi-fetches sent per request",
        MULTI_FETCH_BUCKETS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["label"]).unwrap()
});

// 网络请求延迟分桶，单位为秒。
const REQUEST_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.05, 0.1, 0.2, 0.3, 0.5, 0.75, 1.0, 1.5, 2.0, 3.0, 5.0, 7.5, 10.0, 15.0, 20.0, 30.0, 40.0,
    60.0, 120.0, 180.0, 240.0, 300.0,
];

/// 记录 data client 请求延迟的 histogram。
pub static REQUEST_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_data_client_request_latencies",
        "Counters related to request latencies",
        REQUEST_LATENCY_BUCKETS_SECS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["request_type", "network"]).unwrap()
});

/// 记录正在进行的 storage summary poll 数量的 gauge。
pub static IN_FLIGHT_POLLS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_in_flight_polls",
        "Gauge related to the number of in-flight polls",
        &["peer_type"]
    )
    .unwrap()
});

/// 记录高优先级与普通已连接 peer 数量的 gauge。
pub static CONNECTED_PEERS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_connected_peers",
        "Gauge related to the number of connected peers",
        &["peer_type"]
    )
    .unwrap()
});

/// 按 `PeerPriority` 记录已连接 peer 数量的 gauge。
pub static CONNECTED_PEERS_AND_PRIORITIES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_connected_peers_and_priorities",
        "Gauge related to the number of connected peers by priority",
        &["peer_type"]
    )
    .unwrap()
});

/// 记录网络中最高广告数据边界的 gauge。
pub static HIGHEST_ADVERTISED_DATA: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_highest_advertised_data",
        "Gauge related to the highest advertised data",
        &["data_type"]
    )
    .unwrap()
});

/// 按 network 记录被低分策略忽略 peer 数量的 gauge。
pub static IGNORED_PEERS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_ignored_peers",
        "Gauge related to the number of ignored peers",
        &["network"]
    )
    .unwrap()
});

/// 记录网络中最低广告数据边界的 gauge。
pub static LOWEST_ADVERTISED_DATA: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_lowest_advertised_data",
        "Gauge related to the lowest advertised data",
        &["data_type"]
    )
    .unwrap()
});

/// 记录 data client 建议 chunk size 的 gauge。
pub static OPTIMAL_CHUNK_SIZES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_optimal_chunk_sizes",
        "Gauge related to the optimal chunk sizes",
        &["data_type"]
    )
    .unwrap()
});

// 同步延迟分桶，单位为秒。这里分桶较密，因为 state sync 对 tail latency 很敏感。
const SYNC_LATENCY_BUCKETS_SECS: &[f64] = &[
    0.05, 0.1, 0.2, 0.3, 0.4, 0.5, 0.6, 0.7, 0.8, 0.9, 1.0, 1.1, 1.2, 1.3, 1.4, 1.5, 1.6, 1.7, 1.8,
    1.9, 2.0, 2.1, 2.2, 2.3, 2.4, 2.5, 3.0, 5.0, 10.0, 15.0, 20.0, 30.0, 40.0, 60.0, 120.0, 180.0,
    240.0, 300.0, 360.0, 420.0, 480.0, 540.0, 600.0, 1200.0, 1800.0, 3600.0, 7200.0, 14400.0,
];

/// 记录不同同步延迟维度的 histogram。
pub static SYNC_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_data_client_sync_latencies",
        "Counters related to sync latencies",
        SYNC_LATENCY_BUCKETS_SECS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["label"]).unwrap()
});

/// 按 peer bucket 记录已发送请求数量的 gauge。
pub static SENT_REQUESTS_BY_PEER_BUCKET: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_sent_requests_by_peer_bucket",
        "Gauge related to the sent requests by peer buckets",
        &["peer_bucket_id", "request_label"]
    )
    .unwrap()
});

/// 按 peer bucket 记录已接收响应数量的 gauge。
pub static RECEIVED_RESPONSES_BY_PEER_BUCKET: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_data_client_received_responses_by_peer_bucket",
        "Gauge related to the received responses by peer buckets",
        &["peer_bucket_id", "request_label"]
    )
    .unwrap()
});

/// data client 可拉取的数据类型集合。
///
/// 这些类型用于 advertised data 和 chunk size 指标的 label 归一化。
pub enum DataType {
    LedgerInfos,
    States,
    TransactionOutputs,
    Transactions,
}

impl DataType {
    pub fn as_str(&self) -> &'static str {
        match self {
            DataType::LedgerInfos => "ledger_infos",
            DataType::States => "states",
            DataType::TransactionOutputs => "transaction_outputs",
            DataType::Transactions => "transactions",
        }
    }

    pub fn get_all_types() -> Vec<DataType> {
        vec![
            DataType::LedgerInfos,
            DataType::States,
            DataType::TransactionOutputs,
            DataType::Transactions,
        ]
    }
}

/// 按请求 label 和 network 递增给定请求 counter。
///
/// 除具体 label 外，还会同步递增 `TOTAL_COUNT`，便于按 network 查看总量。
pub fn increment_request_counter(
    counter: &Lazy<IntCounterVec>,
    label: &str,
    peer_network_id: PeerNetworkId,
) {
    let network = peer_network_id.network_id();
    counter.with_label_values(&[label, network.as_str()]).inc();
    counter
        .with_label_values(&[TOTAL_COUNT_LABEL, network.as_str()])
        .inc();
}

/// 向带单一 label 的 histogram 写入观测值。
pub fn observe_value_with_label(histogram: &Lazy<HistogramVec>, label: &str, value: f64) {
    histogram.with_label_values(&[label]).observe(value)
}

/// 设置带单一 label 的 gauge。
pub fn set_gauge(counter: &Lazy<IntGaugeVec>, label: &str, value: u64) {
    counter.with_label_values(&[label]).set(value as i64);
}

/// 设置按 bucket 与 label 双维度划分的 gauge。
pub fn set_gauge_for_bucket(counter: &Lazy<IntGaugeVec>, bucket: &str, label: &str, value: u64) {
    counter
        .with_label_values(&[bucket, label])
        .set(value as i64);
}

/// 为指定请求类型和 peer network 启动 histogram timer。
///
/// 返回的 `HistogramTimer` 由调用方决定记录或丢弃，错误请求通常会丢弃成功延迟样本。
pub fn start_request_timer(
    histogram: &Lazy<HistogramVec>,
    request_label: &str,
    peer_network_id: PeerNetworkId,
) -> HistogramTimer {
    let network = peer_network_id.network_id();
    histogram
        .with_label_values(&[request_label, network.as_str()])
        .start_timer()
}
