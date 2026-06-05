// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_metrics_core::{
    exponential_buckets, register_histogram, register_histogram_vec, register_int_counter,
    register_int_counter_vec, register_int_gauge, Histogram, HistogramVec, IntCounter,
    IntCounterVec, IntGauge,
};
use once_cell::sync::Lazy;

const BLOCK_EXECUTION_TIME_BUCKETS: [f64; 16] = [
    0.20, 0.30, 0.40, 0.50, 0.60, 0.70, 0.80, 0.90, 1.0, 1.25, 1.5, 1.75, 2.0, 3.0, 4.0, 5.0,
];

pub static BLOCK_EXECUTOR_EXECUTE_BLOCK_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        // 指标名：只用于观测区块执行耗时，不参与执行正确性判断。
        "block_executor_execute_block_seconds",
        // 指标说明：记录 block executor 执行一个区块的秒级耗时。
        "The time spent in seconds for executing a block in block executor",
        BLOCK_EXECUTION_TIME_BUCKETS.to_vec()
    )
    .unwrap()
});

pub static BLOCK_EXECUTOR_CONCURRENCY: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "block_executor_concurrency",
        "Concurrency level for the block executor"
    )
    .unwrap()
});

pub static BLOCK_EXECUTOR_SIGNATURE_VERIFICATION_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        // 指标名：记录区块签名校验阶段耗时。
        "block_executor_signature_verification_seconds",
        // 指标说明：签名校验失败会体现在 VM 输出或校验状态里，指标本身不改变结果。
        "The time spent in seconds for signature verification of a block in executor",
        exponential_buckets(/*start=*/ 1e-3, /*factor=*/ 2.0, /*count=*/ 20).unwrap(),
    )
    .unwrap()
});

/// 统计破坏 VM 不变量的交易数量。
///
/// 这类计数只服务于告警和排障；不变量错误仍通过执行输出或状态码向上层传播，
/// Move VM 不会因为指标写入而直接提交或回滚存储。
pub static TRANSACTIONS_INVARIANT_VIOLATION: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_vm_transactions_invariant_violation",
        "Number of transactions that broke VM invariant",
    )
    .unwrap()
});

/// 统计经过交易校验的交易数量。
///
/// `status` 标签用于区分成功和失败；计数发生在校验路径上，不表示交易最终进入共识或上链。
pub static TRANSACTIONS_VALIDATED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_vm_transactions_validated",
        "Number of transactions validated",
        &["status"]
    )
    .unwrap()
});

/// 统计已执行的用户交易数量。
///
/// `status` 标签区分完成与丢弃；这里观测的是 VM 执行输出，真正提交仍由 executor/storage
/// 后续阶段决定。
pub static USER_TRANSACTIONS_EXECUTED: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "aptos_vm_user_transactions_executed",
        "Number of user transactions executed",
        &["status"]
    )
    .unwrap()
});

/// 统计已执行的系统交易数量。
///
/// 系统交易同样只在 VM 侧产生输出，计数器不代表状态已经持久化。
pub static SYSTEM_TRANSACTIONS_EXECUTED: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "aptos_vm_system_transactions_executed",
        "Number of system transactions executed"
    )
    .unwrap()
});

const NUM_BLOCK_TRANSACTIONS_BUCKETS: [f64; 24] = [
    5.0, 10.0, 20.0, 40.0, 75.0, 100.0, 200.0, 400.0, 800.0, 1200.0, 1800.0, 2500.0, 3300.0,
    4000.0, 5000.0, 6500.0, 8000.0, 10000.0, 12500.0, 15000.0, 18000.0, 21000.0, 25000.0, 30000.0,
];

pub static BLOCK_TRANSACTION_COUNT: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_vm_num_txns_per_block",
        "Number of transactions per block",
        NUM_BLOCK_TRANSACTIONS_BUCKETS.to_vec()
    )
    .unwrap()
});

const TRANSACTION_EXECUTION_TIME_BUCKETS: [f64; 20] = [
    0.002, 0.004, 0.008, 0.015, 0.02, 0.025, 0.03, 0.035, 0.04, 0.05, 0.06, 0.07, 0.08, 0.09, 0.10,
    0.125, 0.15, 0.20, 0.40, 0.80,
];

pub static TXN_TOTAL_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_vm_txn_total_seconds",
        "Execution time per user transaction",
        TRANSACTION_EXECUTION_TIME_BUCKETS.to_vec()
    )
    .unwrap()
});

const TRANSACTION_VALIDATION_TIME_BUCKETS: [f64; 14] = [
    0.0005, 0.001, 0.0015, 0.002, 0.0025, 0.003, 0.0035, 0.004, 0.0045, 0.005, 0.006, 0.008, 0.01,
    0.015,
];

pub static TXN_VALIDATION_SECONDS: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_vm_txn_validation_seconds",
        "Validation time per user transaction",
        TRANSACTION_VALIDATION_TIME_BUCKETS.to_vec()
    )
    .unwrap()
});

const TXN_GAS_USAGE_BUCKETS: [f64; 22] = [
    150.0, 300.0, 450.0, 600.0, 750.0, 900.0, 1050.0, 1200.0, 1350.0, 1600.0, 1900.0, 2200.0,
    2800.0, 3600.0, 4600.0, 5800.0, 7100.0, 8800.0, 10700.0, 13000.0, 16500.0, 20000.0,
];

pub static TXN_GAS_USAGE: Lazy<Histogram> = Lazy::new(|| {
    register_histogram!(
        "aptos_vm_txn_gas_usage",
        "Gas used per transaction",
        TXN_GAS_USAGE_BUCKETS.to_vec()
    )
    .unwrap()
});

pub static TIMER: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "aptos_vm_timer_seconds",
        "Various timers for performance analysis.",
        &["name"],
        exponential_buckets(/*start=*/ 1e-9, /*factor=*/ 2.0, /*count=*/ 32).unwrap(),
    )
    .unwrap()
});
