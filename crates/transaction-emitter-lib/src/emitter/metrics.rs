// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! transaction emitter 的 Prometheus 指标。
//!
//! 这些指标反映工具层提交、commit、过期、失败和延迟统计，可推送到 vmagent 或任意
//! Prometheus 兼容 endpoint。它们只描述压测客户端观测到的状态，不代表链上共识或 VM
//! 正确性的判定。

use aptos_metrics_core::{
    exponential_buckets, register_histogram, register_int_counter, register_int_gauge, Histogram,
    IntCounter, IntGauge,
};
use once_cell::sync::Lazy;

/// 所有 worker 累计提交的交易数。
pub static TXN_EMITTER_SUBMITTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_txn_emitter_submitted_total",
        "Total number of transactions submitted by the emitter"
    )
    .unwrap()
});

/// 所有 worker 观测到已 commit 的交易数。
pub static TXN_EMITTER_COMMITTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_txn_emitter_committed_total",
        "Total number of transactions committed on chain"
    )
    .unwrap()
});

/// 到过期时间仍未被观测到 commit 的交易数。
pub static TXN_EMITTER_EXPIRED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_txn_emitter_expired_total",
        "Total number of transactions that expired"
    )
    .unwrap()
});

/// REST batch 提交阶段失败的交易数。
pub static TXN_EMITTER_FAILED_SUBMISSION: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_txn_emitter_failed_submission_total",
        "Total number of failed transaction submissions"
    )
    .unwrap()
});

/// 交易从提交到观测到 commit 的延迟直方图，单位为秒。
///
/// bucket 使用指数分布，覆盖约 100ms 到 26s。
pub static TXN_EMITTER_LATENCY_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_txn_emitter_latency_seconds",
        "Transaction latency from submission to commit in seconds",
        // bucket 覆盖 0.1s 到约 26s。
        exponential_buckets(0.1, 2.0, 9).unwrap()
    )
    .unwrap()
});

/// 当前窗口内 commit TPS 的 gauge。
pub static TXN_EMITTER_COMMITTED_TPS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_txn_emitter_committed_tps",
        "Current committed transactions per second"
    )
    .unwrap()
});

/// 当前窗口内 submitted TPS 的 gauge。
pub static TXN_EMITTER_SUBMITTED_TPS: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "aptos_txn_emitter_submitted_tps",
        "Current submitted transactions per second"
    )
    .unwrap()
});

/// 记录本批次提交和提交失败计数。
pub fn record_submission_stats(submitted: u64, failed: u64) {
    TXN_EMITTER_SUBMITTED.inc_by(submitted);
    TXN_EMITTER_FAILED_SUBMISSION.inc_by(failed);
}

/// 记录本批次 commit 和过期计数。
pub fn record_commit_stats(committed: u64, expired: u64) {
    TXN_EMITTER_COMMITTED.inc_by(committed);
    TXN_EMITTER_EXPIRED.inc_by(expired);
}

/// 记录一批交易的毫秒级延迟。
///
/// 同一批中每笔交易都写入一次 observation，使 histogram 分位数按交易数量加权。
pub fn record_latency_ms(latency_ms: u64, count: u64) {
    // Prometheus histogram 使用秒，因此从毫秒转换。
    let latency_secs = latency_ms as f64 / 1000.0;
    // 每笔交易记录一次，保证 histogram 权重正确。
    for _ in 0..count {
        TXN_EMITTER_LATENCY_SECONDS.observe(latency_secs);
    }
}

/// 用当前统计窗口的 rate 更新 TPS gauge。
pub fn update_tps_gauges(committed_tps: f64, submitted_tps: f64) {
    TXN_EMITTER_COMMITTED_TPS.set(committed_tps as i64);
    TXN_EMITTER_SUBMITTED_TPS.set(submitted_tps as i64);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_record_submission_stats() {
        // 只验证指标更新不会 panic。
        record_submission_stats(100, 5);
    }

    #[test]
    fn test_record_commit_stats() {
        record_commit_stats(95, 5);
    }

    #[test]
    fn test_record_latency() {
        record_latency_ms(500, 10); // 500ms for 10 txns
        record_latency_ms(1000, 5); // 1s for 5 txns
    }

    #[test]
    fn test_update_tps_gauges() {
        update_tps_gauges(1000.5, 1100.0);
    }
}
