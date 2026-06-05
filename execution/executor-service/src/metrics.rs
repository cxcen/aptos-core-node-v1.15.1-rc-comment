// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, register_histogram_vec, register_int_counter_vec, HistogramVec,
    IntCounterVec,
};
use once_cell::sync::Lazy;

pub static REMOTE_EXECUTOR_TIMER: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        // 指标名：远程执行和远程 state view 各阶段耗时。
        "remote_executor_timer",
        // 指标说明：label 中的 name 区分命令接收、BCS 编解码、预取等待和 KV 请求响应。
        "The time spent in remote shard on: \
         1. cmd_rx: after receiving the command from the coordinator; \
         2. cmd_rx_bcs_deser: deserializing the received command; \
         3. init_prefetch: initializing the prefetching of remote state values \
         4. kv_responses: processing the remote key value responses; \
         5. kv_resp_deser: deserializing the remote key value responses; \
         6. prefetch_wait: waiting (approx) for the remote state values to be prefetched; \
         7. non_prefetch_wait: waiting for the remote state values that were not prefetched; \
         8. kv_req_deser: deserializing the remote key value requests; \
         9. kv_requests: processing the remote key value requests; \
         10. kv_resp_ser: serializing the remote key value responses;",
        // 指标维度：shard_id 标识远程 shard，name 标识阶段。
        &["shard_id", "name"],
        exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 20).unwrap(),
    )
    .unwrap()
});

pub static REMOTE_EXECUTOR_REMOTE_KV_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        // 指标名：远程 state view KV 数量。
        "remote_executor_remote_kv_count",
        // 指标说明：区分预取命中、非预取缺页和响应数量。
        "KV counts on a shard for: \
         1. kv_responses: the number of remote key value responses received on a shard; \
         2. non_prefetch_kv: the number of remote key value responses received on a shard that were not prefetched; \
         3. prefetch_kv: the number of remote key value responses received on a shard that were prefetched; ",
        // 指标维度：shard_id 标识远程 shard，name 标识 KV 类型。
        &["shard_id", "name"],
    )
    .unwrap()
});
