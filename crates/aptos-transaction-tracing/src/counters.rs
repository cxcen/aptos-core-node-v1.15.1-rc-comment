// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{register_histogram_vec, HistogramVec};
use once_cell::sync::Lazy;
use std::time::Duration;

/// tracing 延迟直方图的 bucket，单位为秒。
///
/// bucket 重点覆盖亚秒级，因为大多数 pipeline 阶段通常在该区间内完成。
const TRACING_BUCKETS: &[f64] = &[
    0.001, 0.002, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// 从 mempool 插入到各生命周期阶段的单交易延迟，按 sender address 分组。
///
/// 只有 allowlist 中的 sender 会被记录，因此 label 基数受配置控制。
pub static TXN_TRACING: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_transaction_tracing",
        "Per-transaction latency from mempool insertion to each lifecycle stage",
        &["sender", "stage"],
        TRACING_BUCKETS.to_vec()
    )
    .unwrap()
});

/// 记录从插入时间到当前阶段的延迟，并按 sender label 写入指标。
pub fn observe_stage_latency(insertion_time_usecs: u64, sender: &str, stage: &str) {
    let now = aptos_infallible::duration_since_epoch();
    if let Some(latency) = now.checked_sub(Duration::from_micros(insertion_time_usecs)) {
        TXN_TRACING
            .with_label_values(&[sender, stage])
            .observe(latency.as_secs_f64());
    }
}
