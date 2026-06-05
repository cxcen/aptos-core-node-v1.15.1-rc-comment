// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::HashValue;
use aptos_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

/// 根据 sender address 和两级概率采样决定哪些交易需要 tracing 的过滤器。
///
/// 第一级是 batch 采样：`batch_sample_rate` 控制 QS pull round 中有多少比例执行
/// tracing 工作。未命中的 round 会直接跳过，保持热路径开销很低。
///
/// 第二级是交易采样：`txn_sample_rate` 控制被 allowlist 命中的交易中实际保留多少。
///
/// 有效采样率为 `batch_sample_rate * txn_sample_rate`。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TransactionFilter {
    pub enabled: bool,
    pub sender_allowlist: HashSet<AccountAddress>,
    /// 会执行 tracing 的 QS pull round 比例，范围为 0.0 到 1.0。
    pub batch_sample_rate: f64,
    /// sampled round 内 allowlist 交易被记录的比例，范围为 0.0 到 1.0。
    pub txn_sample_rate: f64,
}

impl TransactionFilter {
    pub fn new(
        enabled: bool,
        sender_allowlist: HashSet<AccountAddress>,
        batch_sample_rate: f64,
        txn_sample_rate: f64,
    ) -> Self {
        Self {
            enabled,
            sender_allowlist,
            batch_sample_rate,
            txn_sample_rate,
        }
    }

    pub fn disabled() -> Self {
        Self {
            enabled: false,
            sender_allowlist: HashSet::new(),
            batch_sample_rate: 0.0,
            txn_sample_rate: 0.0,
        }
    }

    /// 当 tracing 已启用且 allowlist 非空时返回 true。
    pub fn is_active(&self) -> bool {
        self.enabled && !self.sender_allowlist.is_empty()
    }

    /// 判断交易在 mempool 插入时是否需要启动 trace。
    ///
    /// 判断顺序为 enabled、sender 命中 allowlist、交易级采样命中。
    pub fn should_trace(&self, sender: &AccountAddress, hash: &HashValue) -> bool {
        self.enabled
            && self.sender_allowlist.contains(sender)
            && txn_sample_accepts(self.txn_sample_rate, hash)
    }

    /// 判断当前 QS pull round 是否需要执行 tracing。
    ///
    /// 每 100 个 round 中选择 `rate * 100` 个，并尽量均匀分布；采样粒度为 0.01。
    pub fn should_sample_batch(&self, pull_round: u64) -> bool {
        if !self.enabled || self.sender_allowlist.is_empty() {
            return false;
        }
        if self.batch_sample_rate >= 1.0 {
            return true;
        }
        if self.batch_sample_rate <= 0.0 {
            return false;
        }
        let n = (self.batch_sample_rate * 100.0).round() as u64;
        if n >= 100 {
            return true;
        }
        // 使用 Bresenham 风格的均匀分布：当 slot i 使
        // floor(i*n/100) 相对 floor((i-1)*n/100) 跨过新整数边界时采样。
        // n > 0 时 slot 0 总是采样，保证低采样率也能稳定命中。
        let slot = pull_round % 100;
        if slot == 0 {
            return true;
        }
        (slot * n / 100) != ((slot - 1) * n / 100)
    }
}

/// 交易级过滤使用确定性、无状态采样。
///
/// 直接用近似均匀分布的 txn hash 与阈值比较，不需要 RNG 或原子状态，适合热路径。
fn txn_sample_accepts(rate: f64, hash: &HashValue) -> bool {
    if rate >= 1.0 {
        return true;
    }
    if rate <= 0.0 {
        return false;
    }
    let h = u64::from_le_bytes(hash.as_ref()[0..8].try_into().unwrap());
    // Rust 1.45+ 对 f64 到 u64 的转换会饱和，因此 rate 接近 1.0 时也安全。
    h <= (rate * u64::MAX as f64) as u64
}

impl Default for TransactionFilter {
    fn default() -> Self {
        Self::disabled()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_txn_sample_rate_1() {
        for i in 0..100u64 {
            let hash = HashValue::sha3_256_of(&i.to_le_bytes());
            assert!(txn_sample_accepts(1.0, &hash));
        }
    }

    #[test]
    fn test_txn_sample_rate_0() {
        for i in 0..100u64 {
            let hash = HashValue::sha3_256_of(&i.to_le_bytes());
            assert!(!txn_sample_accepts(0.0, &hash));
        }
    }

    #[test]
    fn test_txn_sample_rate_half() {
        let mut accepted = 0;
        for i in 0..10000u64 {
            let hash = HashValue::sha3_256_of(&i.to_le_bytes());
            if txn_sample_accepts(0.5, &hash) {
                accepted += 1;
            }
        }
        // 允许 45% 到 55% 的随机波动范围。
        assert!(
            (4500..=5500).contains(&accepted),
            "Expected ~50% acceptance, got {}/10000",
            accepted
        );
    }

    #[test]
    fn test_should_sample_batch_every_10th() {
        let filter = TransactionFilter::new(
            true,
            vec![AccountAddress::ONE].into_iter().collect(),
            0.1,
            1.0,
        );
        let mut sampled = 0;
        for round in 0..10000u64 {
            if filter.should_sample_batch(round) {
                sampled += 1;
            }
        }
        // rate=0.1 表示每 10 个 round 命中 1 个，因此 10000 轮正好命中 1000 次。
        assert_eq!(sampled, 1000, "Expected exactly 1000/10000 sampled");
    }
}
