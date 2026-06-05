// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_metrics_core::{
    exponential_buckets, histogram_opts, op_counters::DurationHistogram, register_histogram,
    register_histogram_vec, register_int_counter, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec, Histogram, HistogramTimer, HistogramVec, IntCounter, IntCounterVec,
    IntGauge, IntGaugeVec,
};
use aptos_short_hex_str::AsShortHexStr;
use once_cell::sync::Lazy;
use std::time::Duration;

// core mempool 各派生索引的指标标签。
pub const PRIORITY_INDEX_LABEL: &str = "priority";
pub const EXPIRATION_TIME_INDEX_LABEL: &str = "expiration";
pub const SYSTEM_TTL_INDEX_LABEL: &str = "system_ttl";
pub const TIMELINE_INDEX_LABEL: &str = "timeline";
pub const PARKING_LOT_INDEX_LABEL: &str = "parking_lot";
pub const TRANSACTION_HASH_INDEX_LABEL: &str = "transaction_hash";
pub const SIZE_BYTES_LABEL: &str = "size_bytes";

// core mempool 交易在 commit、consensus pull 和 broadcast 路径上的阶段标签。
pub const BROADCAST_RECEIVED_LABEL: &str = "broadcast_received";
pub const COMMIT_ACCEPTED_LABEL: &str = "commit_accepted";
pub const COMMIT_ACCEPTED_BLOCK_LABEL: &str = "commit_accepted_block";
pub const COMMIT_ACCEPTED_PREV_BLOCK_LABEL: &str = "commit_accepted_prev_block";
pub const COMMIT_REJECTED_LABEL: &str = "commit_rejected";
pub const COMMIT_REJECTED_DUPLICATE_LABEL: &str = "commit_rejected_duplicate";
pub const COMMIT_IGNORED_LABEL: &str = "commit_ignored";
pub const CONSENSUS_READY_LABEL: &str = "consensus_ready";
pub const CONSENSUS_PULLED_LABEL: &str = "consensus_pulled";
pub const BROADCAST_READY_LABEL: &str = "broadcast_ready";
pub const BROADCAST_BATCHED_LABEL: &str = "broadcast_batched";
pub const PARKED_TIME_LABEL: &str = "parked_time";
pub const NON_PARKED_COMMIT_ACCEPTED_LABEL: &str = "non_park_commit_accepted";

// core mempool GC 来源标签：系统 TTL 或客户端过期时间。
pub const GC_SYSTEM_TTL_LABEL: &str = "system_ttl";
pub const GC_CLIENT_EXP_LABEL: &str = "client_expiration";

// core mempool GC 时交易是否曾停留在 parking lot 的状态标签。
pub const GC_ACTIVE_TXN_LABEL: &str = "active";
pub const GC_PARKED_TXN_LABEL: &str = "parked";

// mempool service 处理 consensus/state sync 请求时的阶段标签。
pub const GET_BLOCK_LABEL: &str = "get_block";
pub const GET_BLOCK_LOCK_LABEL: &str = "get_block_lock";
pub const GET_BLOCK_GC_LABEL: &str = "get_block_gc";
pub const GET_BLOCK_GET_BATCH_LABEL: &str = "get_block_get_batch";
pub const COMMIT_STATE_SYNC_LABEL: &str = "commit_accepted";
pub const COMMIT_CONSENSUS_LABEL: &str = "commit_rejected";

// mempool service 请求结果标签；`fail` 表示响应回调失败，不等同于交易执行失败。
pub const REQUEST_FAIL_LABEL: &str = "fail";
pub const REQUEST_SUCCESS_LABEL: &str = "success";

// 处理入池交易时锁外阶段的耗时标签。
// 读取账户序列号、交易过滤和 VM 校验都可能访问存储或执行较重逻辑，因此在获取
// `Arc<Mutex<CoreMempool>>` 之前完成，避免阻塞广播、commit、GC 和 Quorum Store 拉取。
pub const FETCH_SEQ_NUM_LABEL: &str = "storage_fetch";
pub const FILTER_TRANSACTIONS_LABEL: &str = "filter_transactions";
pub const VM_VALIDATION_LABEL: &str = "vm_validation";

// 交易处理结果标签。
pub const CLIENT_LABEL: &str = "client";
pub const SUCCESS_LABEL: &str = "success";

// bounded executor 任务来源标签，用于观察客户端、reconfig 和 peer broadcast 是否互相挤压。
pub const CLIENT_EVENT_LABEL: &str = "client_event";
pub const CLIENT_EVENT_GET_TXN_LABEL: &str = "client_event_get_txn";
pub const CLIENT_EVENT_GET_PARKING_LOT_ADDRESSES: &str = "client_event_get_parking_lot_addresses";
pub const RECONFIG_EVENT_LABEL: &str = "reconfig";
pub const PEER_BROADCAST_EVENT_LABEL: &str = "peer_broadcast";

// 任务派生阶段标签。
pub const SPAWN_LABEL: &str = "spawn";
pub const START_LABEL: &str = "start";

// mempool 网络消息失败类型标签。
pub const BROADCAST_TXNS: &str = "broadcast_txns";
pub const ACK_TXNS: &str = "ack_txns";

// broadcast/ACK 状态标签；retry/backpressure/expired 分别对应重试、背压和超时边界。
pub const EXPIRED_BROADCAST_LABEL: &str = "expired";
pub const RETRY_BROADCAST_LABEL: &str = "retry";
pub const BACKPRESSURE_BROADCAST_LABEL: &str = "backpressure";

// ACK 方向标签。
pub const RECEIVED_LABEL: &str = "received";
pub const SENT_LABEL: &str = "sent";

// 无效 ACK 类型标签。
pub const UNKNOWN_PEER: &str = "unknown_peer";

// ranking_score 观测事件标签。
pub const INSERT_LABEL: &str = "insert";
pub const REMOVE_LABEL: &str = "remove";

// 交易最初进入本节点或网络的位置标签。
pub const SUBMITTED_BY_CLIENT_LABEL: &str = "client";
pub const SUBMITTED_BY_DOWNSTREAM_LABEL: &str = "downstream";
pub const SUBMITTED_BY_PEER_VALIDATOR_LABEL: &str = "peer_validator";

// shared mempool 广播事件标签。
pub const DROP_BROADCAST_LABEL: &str = "drop_broadcast";
pub const RUNNING_LABEL: &str = "running";

// mempool 延迟直方图桶覆盖 0 到 500 秒；中间保留若干固定间隔：
// 0-1.5 秒每 25ms 一个桶，1.5-2 秒每 100ms 一个桶，2-5 秒每 250ms 一个桶，
// 5-10 秒每 1 秒一个桶，10-25 秒每 2.5 秒一个桶。
const MEMPOOL_LATENCY_BUCKETS: &[f64] = &[
    0.025, 0.05, 0.075, 0.1, 0.125, 0.15, 0.175, 0.2, 0.225, 0.250, 0.275, 0.3, 0.325, 0.35, 0.375,
    0.4, 0.425, 0.45, 0.475, 0.5, 0.525, 0.55, 0.575, 0.6, 0.625, 0.65, 0.675, 0.7, 0.725, 0.75,
    0.775, 0.8, 0.825, 0.85, 0.875, 0.9, 0.925, 0.95, 0.975, 1.0, 1.025, 1.05, 1.075, 1.1, 1.125,
    1.15, 1.175, 1.2, 1.225, 1.25, 1.275, 1.3, 1.325, 1.35, 1.375, 1.4, 1.425, 1.45, 1.475, 1.5,
    1.6, 1.7, 1.8, 1.9, 2.0, 2.25, 2.5, 2.75, 3.0, 3.25, 3.5, 3.75, 4.0, 4.25, 4.5, 4.75, 5.0, 6.0,
    7.0, 8.0, 9.0, 10.0, 12.5, 15.0, 17.5, 20.0, 22.5, 25.0, 50.0, 100.0, 250.0, 500.0,
];

// ranking score 直方图桶；公式见本文件下方测试。
const RANKING_SCORE_BUCKETS: &[f64] = &[
    100.0, 147.0, 215.0, 316.0, 464.0, 681.0, 1000.0, 1468.0, 2154.0, 3162.0, 4642.0, 6813.0,
    10000.0, 14678.0, 21544.0, 31623.0, 46416.0, 68129.0, 100000.0, 146780.0, 215443.0,
];

const TXN_CONSENSUS_PULLED_BUCKETS: &[f64] = &[1.0, 2.0, 3.0, 4.0, 5.0, 10.0, 25.0, 50.0, 100.0];

static TXN_COUNT_BUCKETS: Lazy<Vec<f64>> = Lazy::new(|| {
    exponential_buckets(
        /*start=*/ 1.5, /*factor=*/ 1.5, /*count=*/ 20,
    )
    .unwrap()
});

/// 跟踪 core mempool 各索引大小的 gauge。
/// 多个索引大小应随主存储增删同步变化，用来发现 timeline/parking lot/TTL 等派生索引漏删。
pub static CORE_MEMPOOL_INDEX_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_core_mempool_index_size",
        "Size of a core mempool index",
        &["index"]
    )
    .unwrap()
});

pub fn core_mempool_index_size(label: &'static str, size: usize) {
    CORE_MEMPOOL_INDEX_SIZE
        .with_label_values(&[label])
        .set(size as i64)
}

pub static SENDER_BUCKET_FREQUENCIES: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_core_mempool_sender_bucket_frequencies",
        "Frequency of each sender bucket in core mempool",
        &["sender_bucket"]
    )
    .unwrap()
});

/// 跟踪多桶 timeline 每个 ranking bucket 大小的 gauge。
static CORE_MEMPOOL_TIMELINE_INDEX_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_core_mempool_timeline_index_size",
        "Size of each bucket in core mempool timeline index",
        &["bucket"]
    )
    .unwrap()
});

pub fn core_mempool_timeline_index_size(bucket_min_size_pairs: Vec<(String, usize)>) {
    for (bucket_min, size) in bucket_min_size_pairs {
        CORE_MEMPOOL_TIMELINE_INDEX_SIZE
            .with_label_values(&[bucket_min.as_str()])
            .set(size as i64)
    }
}

/// 记录因入站限流被丢弃的交易数量。
/// 限流发生在进入 core mempool 锁之前，避免恶意或突发流量长时间占用索引一致性临界区。
pub static INBOUND_TRANSACTIONS_RATE_LIMITED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_mempool_inbound_transactions_rate_limited",
        "Number of inbound transactions dropped due to the inbound rate limit"
    )
    .unwrap()
});

/// 记录从 core mempool 主存储和所有索引中删除的交易数量。
pub static CORE_MEMPOOL_REMOVED_TXNS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_core_mempool_removed_txns_count",
        "Number of txns removed from core mempool"
    )
    .unwrap()
});

/// 记录收到的幂等重复交易数量。
pub static CORE_MEMPOOL_IDEMPOTENT_TXNS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_core_mempool_idempotent_txns_count",
        "Number of txns received that are idempotent duplicates"
    )
    .unwrap()
});

/// 记录同一发送方和序列号上用更高 gas 替换旧交易的次数。
pub static CORE_MEMPOOL_GAS_UPGRADED_TXNS: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_core_mempool_gas_upgraded_txns_count",
        "Number of txns received that are gas upgraded for the same sequence number"
    )
    .unwrap()
});

pub fn core_mempool_txn_commit_latency(
    stage: &'static str,
    submitted_by: &'static str,
    bucket: &str,
    latency: Duration,
    priority: &str,
    pull_count: usize,
) {
    let pull_count = pull_count_label(pull_count);
    CORE_MEMPOOL_TXN_COMMIT_LATENCY
        .with_label_values(&[stage, submitted_by, bucket, pull_count])
        .observe(latency.as_secs_f64());

    CORE_MEMPOOL_TXN_LATENCIES
        .with_label_values(&[stage, submitted_by, bucket, priority, pull_count])
        .observe(latency.as_secs_f64());
}

/// 把原始 consensus pull 次数压缩成低基数标签，避免指标 label 爆炸。
pub fn pull_count_label(pull_count: usize) -> &'static str {
    match pull_count {
        0 => "0",
        1 => "1",
        2 => "2",
        3 => "3",
        4..=5 => "4-5",
        6..=10 => "6-10",
        _ => "11+",
    }
}

/// 跟踪交易从进入 core mempool 到 commit 相关阶段的延迟。
/// 例如从插入到被 consensus block 拉取的时间，可用于定位 ready queue 或 consensus 拉取积压。
static CORE_MEMPOOL_TXN_COMMIT_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_core_mempool_txn_commit_latency",
        "Latency of txn reaching various stages in core mempool after insertion",
        &["stage", "submitted_by", "bucket", "pull_count"],
        MEMPOOL_LATENCY_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 跟踪交易到达各 mempool 阶段的端到端延迟，并携带 priority 和 pull_count 等维度。
/// 这些标签帮助区分广播、parking lot、consensus pull 和 commit/reject 边界上的等待时间。
static CORE_MEMPOOL_TXN_LATENCIES: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_core_mempool_txn_latencies",
        "Latency of txn reaching various stages in mempool",
        &["stage", "submitted_by", "bucket", "priority", "pull_count"],
        MEMPOOL_LATENCY_BUCKETS.to_vec()
    )
    .unwrap()
});

pub static TXN_E2E_USE_CASE_COMMIT_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_txn_e2e_use_case_commit_latency",
        "Latency of txn commit_accept, by use_case",
        &["use_case", "submitted_by", "bucket"],
        MEMPOOL_LATENCY_BUCKETS.to_vec()
    )
    .unwrap()
});

pub fn core_mempool_txn_ranking_score(
    stage: &'static str,
    status: &str,
    bucket: &str,
    ranking_score: u64,
) {
    CORE_MEMPOOL_TXN_RANKING_BUCKET
        .with_label_values(&[stage, status, bucket])
        .inc();
    CORE_MEMPOOL_TXN_RANKING_SCORE
        .with_label_values(&[stage, status])
        .observe(ranking_score as f64);
}

static CORE_MEMPOOL_TXN_RANKING_BUCKET: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_core_mempool_txn_ranking_bucket",
        "Ranking bucket of txn reaching various stages in core mempool",
        &["stage", "status", "bucket"]
    )
    .unwrap()
});

static CORE_MEMPOOL_TXN_RANKING_SCORE: Lazy<HistogramVec> = Lazy::new(|| {
    let histogram_opts = histogram_opts!(
        "aptos_core_mempool_txn_ranking_score",
        "Ranking score of txn reaching various stages in core mempool",
        RANKING_SCORE_BUCKETS.to_vec()
    );
    register_histogram_vec!(histogram_opts, &["stage", "status"]).unwrap()
});

/// 记录周期性 GC 事件触发次数，不关心本轮实际删除了多少交易。
pub static CORE_MEMPOOL_GC_EVENT_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_core_mempool_gc_event_count",
        "Number of times the periodic garbage-collection event occurs, regardless of how many txns were actually removed",
        &["type"])
        .unwrap()
});

/// 记录带 eager expiration 的客户端过期 GC 触发次数，不关心本轮实际删除了多少交易。
pub static CORE_MEMPOOL_GC_EAGER_EXPIRE_EVENT_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_core_mempool_gc_eager_expire_event_count",
        "Number of times the periodic garbage-collection event triggers eager expiration, regardless of how many txns were actually removed")
        .unwrap()
});

/// 跟踪交易被 GC 前在 core mempool 中停留的时间，并区分 active 与 parked 状态。
pub static CORE_MEMPOOL_GC_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_core_mempool_gc_latency",
        "How long a transaction stayed in core mempool before garbage-collected",
        &["type", "status"]
    )
    .unwrap()
});

pub static CORE_MEMPOOL_TXN_CONSENSUS_PULLED_BY_BUCKET: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_core_mempool_txn_consensus_pulled_by_bucket",
        "Number of times a txn was pulled from core mempool by consensus",
        &["bucket"],
        TXN_CONSENSUS_PULLED_BUCKETS.to_vec()
    )
    .unwrap()
});

pub static CORE_MEMPOOL_PARKING_LOT_EVICTED_COUNT: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_core_mempool_parking_lot_evicted_count",
        "Number of txns evicted from parking lot",
        TXN_COUNT_BUCKETS.clone()
    )
    .unwrap()
});

pub static CORE_MEMPOOL_PARKING_LOT_EVICTED_BYTES: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_core_mempool_parking_lot_evicted_bytes",
        "Bytes of txns evicted from parking lot",
        exponential_buckets(/*start=*/ 500.0, /*factor=*/ 1.4, /*count=*/ 32).unwrap()
    )
    .unwrap()
});

pub static CORE_MEMPOOL_PARKING_LOT_EVICTED_LATENCY: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_core_mempool_parking_lot_evicted_latency",
        "Latency of evicting for each transaction from parking lot",
        MEMPOOL_LATENCY_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 记录等待送入 mempool 的网络事件队列状态。
pub static PENDING_MEMPOOL_NETWORK_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_mempool_pending_network_events",
        "Counters(queued,dequeued,dropped) related to pending network notifications to Mempool",
        &["state"]
    )
    .unwrap()
});

/// 记录每条 consensus 或 state sync 消息中处理的交易数量。
/// 例如 consensus 拉块返回的交易数，或 state sync commit 通知中的交易数。
static MEMPOOL_SERVICE_TXNS: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_mempool_service_transactions",
        "Number of transactions handled in one request/response between mempool and consensus/state sync",
        &["type"],
        TXN_COUNT_BUCKETS.clone()
    )
        .unwrap()
});

pub fn mempool_service_transactions(label: &'static str, num: usize) {
    MEMPOOL_SERVICE_TXNS
        .with_label_values(&[label])
        .observe(num as f64)
}

/// 记录 `get_block` 返回给 consensus 的交易总字节数。
pub static MEMPOOL_SERVICE_BYTES_GET_BLOCK: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_mempool_service_bytes_get_block",
        "Histogram for the number of txns per (mempool returned for proposal) blocks."
    )
    .unwrap()
});

/// 跟踪 mempool 处理 consensus/state sync 请求的耗时。
/// `fail` 表示 mempool 回调响应 consensus/state sync 失败，不表示交易本身被 VM 或执行拒绝。
static MEMPOOL_SERVICE_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_mempool_service_latency_ms",
        "Latency of mempool processing request from consensus/state sync",
        &["type", "result"]
    )
    .unwrap()
});

pub fn mempool_service_latency(label: &'static str, result: &str, duration: Duration) {
    MEMPOOL_SERVICE_LATENCY
        .with_label_values(&[label, result])
        .observe(duration.as_secs_f64());
}

pub fn mempool_service_start_latency_timer(label: &'static str, result: &str) -> HistogramTimer {
    MEMPOOL_SERVICE_LATENCY
        .with_label_values(&[label, result])
        .start_timer()
}

/// 记录 shared mempool 收到的网络事件类型。
static SHARED_MEMPOOL_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_shared_mempool_events",
        "Number of network events received by shared mempool",
        &["event"] // 事件类型："new_peer"、"lost_peer" 或 "message"。
    )
    .unwrap()
});

pub fn shared_mempool_event_inc(event: &'static str) {
    SHARED_MEMPOOL_EVENTS.with_label_values(&[event]).inc();
}

/// 跟踪 mempool 处理客户端和 peer 交易提交请求的端到端耗时。
static PROCESS_TXN_SUBMISSION_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_shared_mempool_request_latency",
        "Latency of mempool processing txn submission requests",
        &["network"]
    )
    .unwrap()
});

pub fn process_txn_submit_latency_timer(network_id: NetworkId) -> HistogramTimer {
    PROCESS_TXN_SUBMISSION_LATENCY
        .with_label_values(&[network_id.as_str()])
        .start_timer()
}

pub fn process_txn_submit_latency_timer_client() -> HistogramTimer {
    PROCESS_TXN_SUBMISSION_LATENCY
        .with_label_values(&[CLIENT_LABEL])
        .start_timer()
}

/// 跟踪 mempool 处理按 hash 查询交易请求的端到端耗时。
static PROCESS_GET_TXN_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_shared_mempool_get_txn_request_latency",
        "Latency of mempool processing get txn by hash requests",
        &["network"]
    )
    .unwrap()
});

pub fn process_get_txn_latency_timer_client() -> HistogramTimer {
    PROCESS_GET_TXN_LATENCY
        .with_label_values(&[CLIENT_LABEL])
        .start_timer()
}

/// 跟踪交易处理拆分阶段耗时，例如 VM 校验、过滤和存储读取。
pub static PROCESS_TXN_BREAKDOWN_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_mempool_process_txn_breakdown_latency",
        "Latency of different stages of processing txns in mempool",
        &["portion"]
    )
    .unwrap()
});

/// 跟踪 shared mempool 向单个 peer 执行广播的耗时。
static SHARED_MEMPOOL_BROADCAST_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_mempool_broadcast_latency",
        "Latency of mempool executing broadcast to another peer",
        &["network"]
    )
    .unwrap()
});

pub fn shared_mempool_broadcast_latency(network_id: NetworkId, latency: Duration) {
    SHARED_MEMPOOL_BROADCAST_LATENCY
        .with_label_values(&[network_id.as_str()])
        .observe(latency.as_secs_f64());
}

/// 跟踪从发送 broadcast 到收到对应 ACK 的往返时间。
pub static SHARED_MEMPOOL_BROADCAST_RTT: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_shared_mempool_broadcast_roundtrip_latency",
        "Time elapsed between sending a broadcast and receiving an ACK for that broadcast",
        &["network"]
    )
    .unwrap()
});

/// 跟踪已经发送但尚未收到 ACK 的 broadcast 数量。
static SHARED_MEMPOOL_PENDING_BROADCASTS_COUNT: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_shared_mempool_pending_broadcasts_count",
        "Number of mempool broadcasts not ACK'ed for yet",
        &["network", "recipient"]
    )
    .unwrap()
});

pub fn shared_mempool_pending_broadcasts(peer: &PeerNetworkId) -> IntGauge {
    SHARED_MEMPOOL_PENDING_BROADCASTS_COUNT.with_label_values(&[
        peer.network_id().as_str(),
        peer.peer_id().short_str().as_str(),
    ])
}

/// 跟踪 shared mempool 中优先级发生变化的 peer 数量。
pub static SHARED_MEMPOOL_PRIORITY_CHANGE_COUNT: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_shared_mempool_priority_change_count",
        "Number of peers that changed priority in shared mempool",
    )
    .unwrap()
});

pub fn shared_mempool_priority_change_count(change_count: i64) {
    SHARED_MEMPOOL_PRIORITY_CHANGE_COUNT.set(change_count);
}

static SHARED_MEMPOOL_TRANSACTIONS_PROCESSED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_shared_mempool_transactions_processed",
        "Number of transactions received and handled by shared mempool",
        &[
            "status",  // 交易处理状态："received"、"success" 或失败处理返回的状态码。
            "network", // 交易来源网络。
        ]
    )
    .unwrap()
});

pub fn shared_mempool_transactions_processed_inc(status: &str, network: &str) {
    SHARED_MEMPOOL_TRANSACTIONS_PROCESSED
        .with_label_values(&[status, network])
        .inc();
}

/// 记录每次 mempool broadcast 发出的交易数量。
static SHARED_MEMPOOL_TRANSACTION_BROADCAST_SIZE: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_shared_mempool_transaction_broadcast",
        "Number of transactions in each mempool broadcast sent",
        &["network"]
    )
    .unwrap()
});

pub fn shared_mempool_broadcast_size(network_id: NetworkId, num_txns: usize) {
    SHARED_MEMPOOL_TRANSACTION_BROADCAST_SIZE
        .with_label_values(&[network_id.as_str()])
        .observe(num_txns as f64);
}

/// 记录 shared mempool 执行的 broadcast 事件数量和类型。
static SHARED_MEMPOOL_BROADCAST_EVENTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_shared_mempool_broadcast_events",
        "Broadcast events (at runtime) for shared mempool",
        &["event", "network_id"]
    )
    .unwrap()
});

pub fn shared_mempool_broadcast_event_inc(event_label: &str, network_id: NetworkId) {
    SHARED_MEMPOOL_BROADCAST_EVENTS
        .with_label_values(&[event_label, network_id.as_str()])
        .inc();
}

static SHARED_MEMPOOL_BROADCAST_TYPE_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_shared_mempool_rebroadcast_count",
        "Number of various types of broadcasts executed by shared mempool",
        &["network", "type"]
    )
    .unwrap()
});

pub fn shared_mempool_broadcast_type_inc(network_id: NetworkId, label: &str) {
    SHARED_MEMPOOL_BROADCAST_TYPE_COUNT
        .with_label_values(&[network_id.as_str(), label])
        .inc();
}

static SHARED_MEMPOOL_ACK_TYPE_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_shared_mempool_ack_count",
        "Number of various types of ACKs sent/received by shared mempool",
        &["network", "direction", "type"]
    )
    .unwrap()
});

pub fn shared_mempool_ack_inc(network_id: NetworkId, direction: &str, label: &'static str) {
    SHARED_MEMPOOL_ACK_TYPE_COUNT
        .with_label_values(&[network_id.as_str(), direction, label])
        .inc();
}

static TASK_SPAWN_LATENCY: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_mempool_bounded_executor_spawn_latency",
        "Time it takes for mempool's coordinator to spawn async tasks",
        &["task", "stage"]
    )
    .unwrap()
});

pub fn task_spawn_latency_timer(task: &'static str, stage: &'static str) -> HistogramTimer {
    TASK_SPAWN_LATENCY
        .with_label_values(&[task, stage])
        .start_timer()
}

pub static CORE_MEMPOOL_INVARIANT_VIOLATION_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_mempool_core_mempool_invariant_violated_count",
        "Number of times a core mempool invariant was violated"
    )
    .unwrap()
});

pub static VM_RECONFIG_UPDATE_FAIL_COUNT: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_mempool_vm_reconfig_update_fail_count",
        "Number of times mempool's VM reconfig update failed"
    )
    .unwrap()
});

/// 记录网络发送失败次数。
static NETWORK_SEND_FAIL: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_mempool_network_send_fail_count",
        "Number of times mempool network send failure occurs",
        &["type"]
    )
    .unwrap()
});

pub fn network_send_fail_inc(label: &'static str) {
    NETWORK_SEND_FAIL.with_label_values(&[label]).inc();
}

static UNEXPECTED_NETWORK_MSG_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_mempool_unexpected_network_count",
        "Number of unexpected network msgs received",
        &["network"]
    )
    .unwrap()
});

pub fn unexpected_msg_count_inc(network_id: &NetworkId) {
    UNEXPECTED_NETWORK_MSG_COUNT
        .with_label_values(&[network_id.as_str()])
        .inc();
}

/// 记录响应 JSON RPC 回调失败次数。
pub static CLIENT_CALLBACK_FAIL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_mempool_json_rpc_callback_fail_count",
        "Number of times callback to JSON RPC failed in mempool"
    )
    .unwrap()
});

/// 记录收到的无效 ACK 数量：其中 `request_id` 并非本节点 mempool 发送过的 broadcast。
static INVALID_ACK_RECEIVED_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_mempool_unrecognized_ack_received_count",
        "Number of ACK messages received with an invalid request_id that this node's mempool did not send",
        &["network", "type"]
    )
        .unwrap()
});

pub fn invalid_ack_inc(network_id: NetworkId, label: &'static str) {
    INVALID_ACK_RECEIVED_COUNT
        .with_label_values(&[network_id.as_str(), label])
        .inc();
}

/// 记录 mempool 读 DB 失败次数。
pub static DB_ERROR: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_mempool_db_error_count",
        "Number of times a DB read error was encountered in mempool"
    )
    .unwrap()
});

/// 记录当前可供 mempool 广播的 active upstream peer 数量，按网络分别统计。
static ACTIVE_UPSTREAM_PEERS_COUNT: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "aptos_mempool_active_upstream_peers_count",
        "Number of active upstream peers for the node of this mempool",
        &["network"]
    )
    .unwrap()
});

pub fn active_upstream_peers(network_id: &NetworkId) -> IntGauge {
    ACTIVE_UPSTREAM_PEERS_COUNT.with_label_values(&[network_id.as_str()])
}

/// shared mempool 主事件循环每轮运行耗时。
pub static MAIN_LOOP: Lazy<DurationHistogram> = Lazy::new(|| {
    DurationHistogram::new(
        register_histogram!(
            "aptos_mempool_main_loop",
            "Duration of the each run of the event loop"
        )
        .unwrap(),
    )
});

#[cfg(test)]
mod test {
    use crate::counters::RANKING_SCORE_BUCKETS;

    #[test]
    fn generate_ranking_score_buckets() {
        let buckets: Vec<f64> = (0..21)
            .map(|n| 100.0 * (10.0_f64.powf(n as f64 / 6.0)))
            .map(|f| f.round())
            .collect();
        assert_eq!(RANKING_SCORE_BUCKETS, &buckets);
    }
}
