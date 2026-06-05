// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_sdk::{crypto::HashValue, types::transaction::SignedTransaction};
use std::time::{SystemTime, UNIX_EPOCH};

pub fn transaction_hashes(transactions: &[&SignedTransaction]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for transaction in transactions.iter() {
        // 这里为兼容旧接口从 SignedTransaction 提取哈希；如果未来只返回
        // txn hash，可以按 https://github.com/aptos-labs/aptos-tap/issues/20 简化。
        let c = transaction.to_owned().to_owned();
        let hash: HashValue = c.committed_hash();
        out.push(hash.to_string());
    }
    out
}

pub fn get_current_time_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("Time has gone backwards???")
        .as_secs()
}

/// tap epoch 的 Unix 时间戳，用于按天切分限流窗口。Redis 和内存限流器都
/// 使用该起点计算“第几天”，从而构造每天独立的计数。
pub const TAP_EPOCH_SECS: u64 = 1664089260;

/// 返回从 tap epoch 到当前时间经过的天数，用作每日限流 key 的日期后缀。
pub fn days_since_tap_epoch(current_time_secs: u64) -> u64 {
    (current_time_secs - TAP_EPOCH_SECS) / 86400
}

pub fn seconds_until_next_day(current_time_secs: u64) -> u64 {
    let seconds_since_midnight = current_time_secs % 86400;
    86400 - seconds_since_midnight
}
