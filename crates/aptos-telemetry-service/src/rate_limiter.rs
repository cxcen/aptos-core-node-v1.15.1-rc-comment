// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! unknown/untrusted telemetry 请求的限流器。
//!
//! 模块实现令牌桶算法，只用于 telemetry service 接收未知或未信任节点的日志/指标请求。
//! 它不参与共识或执行正确性，只决定 ingest HTTP 请求是否进入后续处理。

use crate::UnknownTelemetryRateLimitConfig;
use std::{
    collections::HashMap,
    sync::atomic::{AtomicU64, Ordering},
    time::{Duration, Instant},
};
use tokio::sync::RwLock;

/// unknown/untrusted telemetry 的全局限流器。
///
/// 令牌桶语义：
/// - 以 `requests_per_second` 速率补充 token；
/// - 桶容量为 `burst_capacity`；
/// - 每个请求消费一个 token；
/// - token 不足时拒绝请求。
#[derive(Debug)]
pub struct GlobalRateLimiter {
    /// 限流配置快照。
    config: UnknownTelemetryRateLimitConfig,
    /// 可用 token 数，内部按 token * 1000 保存以保留亚 token 精度。
    tokens_millis: AtomicU64,
    /// 最近一次补充 token 的时间。
    last_refill: RwLock<Instant>,
}

impl GlobalRateLimiter {
    /// 使用给定配置创建限流器；初始 token 等于 burst_capacity。
    pub fn new(config: UnknownTelemetryRateLimitConfig) -> Self {
        Self {
            tokens_millis: AtomicU64::new(config.burst_capacity as u64 * 1000),
            last_refill: RwLock::new(Instant::now()),
            config,
        }
    }

    /// 检查当前请求是否允许通过。
    ///
    /// 返回 true 表示放行，false 表示被限流；`enabled=false` 或
    /// `requests_per_second=0` 被视为显式关闭限流。
    pub async fn check_rate_limit(&self) -> bool {
        // 关闭限流时直接放行，用于测试或显式允许 unknown/untrusted 高吞吐。
        if !self.config.enabled || self.config.requests_per_second == 0 {
            return true;
        }

        // 根据距上次 refill 的时间补充 token。
        self.refill_tokens().await;

        // 尝试消费一个完整 token（1000 millis）。
        let current = self.tokens_millis.load(Ordering::Relaxed);
        if current >= 1000 {
            // 使用 compare-and-swap 保证并发消费 token 时不会超扣。
            match self.tokens_millis.compare_exchange(
                current,
                current - 1000,
                Ordering::SeqCst,
                Ordering::Relaxed,
            ) {
                Ok(_) => true,
                Err(_) => self.check_rate_limit_retry().await,
            }
        } else {
            false
        }
    }

    /// CAS 竞争失败后的有限重试，避免高并发下递归等待。
    async fn check_rate_limit_retry(&self) -> bool {
        for _ in 0..3 {
            self.refill_tokens().await;
            let current = self.tokens_millis.load(Ordering::Relaxed);
            if current >= 1000 {
                match self.tokens_millis.compare_exchange(
                    current,
                    current - 1000,
                    Ordering::SeqCst,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => return true,
                    Err(_) => continue,
                }
            } else {
                return false;
            }
        }
        false
    }

    /// 根据经过时间补充 token，并限制在 burst_capacity 以内。
    async fn refill_tokens(&self) {
        let now = Instant::now();
        let mut last_refill = self.last_refill.write().await;
        let elapsed = now.duration_since(*last_refill);

        if elapsed >= Duration::from_millis(1) {
            // 以 millis 为单位计算应增加的 token，避免短间隔下全部截断为 0。
            let tokens_to_add =
                (elapsed.as_millis() as u64 * self.config.requests_per_second as u64) / 1000;

            if tokens_to_add > 0 {
                let max_tokens = self.config.burst_capacity as u64 * 1000;
                let current = self.tokens_millis.load(Ordering::Relaxed);
                let new_tokens = (current + tokens_to_add * 1000).min(max_tokens);
                self.tokens_millis.store(new_tokens, Ordering::Relaxed);
                *last_refill = now;
            }
        }
    }
}

/// 按 custom contract 管理的限流器集合。
///
/// 只有配置了 untrusted rate limit 的 contract 才会有专属 limiter；未配置时默认放行，
/// 由调用方继续走 trusted/untrusted sink 路由。
#[derive(Debug, Default)]
pub struct ContractRateLimiters {
    /// contract name 到对应限流器的映射。
    limiters: RwLock<HashMap<String, GlobalRateLimiter>>,
}

impl ContractRateLimiters {
    /// 创建空的 per-contract 限流管理器。
    pub fn new() -> Self {
        Self {
            limiters: RwLock::new(HashMap::new()),
        }
    }

    /// 为指定 contract 添加或替换限流器。
    pub async fn add_limiter(
        &self,
        contract_name: String,
        config: UnknownTelemetryRateLimitConfig,
    ) {
        let mut limiters = self.limiters.write().await;
        limiters.insert(contract_name, GlobalRateLimiter::new(config));
    }

    /// 检查指定 contract 的限流状态。
    ///
    /// 返回 true 表示允许，false 表示被限流；没有专属 limiter 时返回 true。
    pub async fn check_rate_limit(&self, contract_name: &str) -> bool {
        let limiters = self.limiters.read().await;
        if let Some(limiter) = limiters.get(contract_name) {
            limiter.check_rate_limit().await
        } else {
            // 未配置专属 limiter 的 contract 不在这里限流。
            true
        }
    }

    /// 检查 contract 是否配置了专属限流器。
    pub async fn has_limiter(&self, contract_name: &str) -> bool {
        let limiters = self.limiters.read().await;
        limiters.contains_key(contract_name)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn test_rate_limiter_disabled() {
        let config = UnknownTelemetryRateLimitConfig {
            requests_per_second: 10,
            burst_capacity: 5,
            enabled: false,
        };
        let limiter = GlobalRateLimiter::new(config);

        // disabled 时始终放行。
        for _ in 0..100 {
            assert!(limiter.check_rate_limit().await);
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_zero_rps() {
        let config = UnknownTelemetryRateLimitConfig {
            requests_per_second: 0,
            burst_capacity: 5,
            enabled: true,
        };
        let limiter = GlobalRateLimiter::new(config);

        // requests_per_second 为 0 时约定为关闭限流。
        for _ in 0..100 {
            assert!(limiter.check_rate_limit().await);
        }
    }

    #[tokio::test]
    async fn test_rate_limiter_burst() {
        let config = UnknownTelemetryRateLimitConfig {
            requests_per_second: 10,
            burst_capacity: 5,
            enabled: true,
        };
        let limiter = GlobalRateLimiter::new(config);

        // 初始 burst_capacity 个请求应被放行。
        for _ in 0..5 {
            assert!(limiter.check_rate_limit().await);
        }

        // burst 用尽后应拒绝。
        assert!(!limiter.check_rate_limit().await);
    }

    #[tokio::test]
    async fn test_rate_limiter_refill() {
        let config = UnknownTelemetryRateLimitConfig {
            requests_per_second: 1000, // High rate for fast refill
            burst_capacity: 1,
            enabled: true,
        };
        let limiter = GlobalRateLimiter::new(config);

        // 先耗尽 burst。
        assert!(limiter.check_rate_limit().await);
        assert!(!limiter.check_rate_limit().await);

        // 等待 refill；1000 rps 下约 1ms 可补充 1 个 token。
        tokio::time::sleep(Duration::from_millis(2)).await;

        // refill 后应重新放行。
        assert!(limiter.check_rate_limit().await);
    }

    #[tokio::test]
    async fn test_contract_rate_limiters() {
        let manager = ContractRateLimiters::new();

        // 未配置 limiter 的 contract 默认放行。
        assert!(manager.check_rate_limit("unknown_contract").await);

        // 添加 contract 专属 limiter。
        manager
            .add_limiter(
                "test_contract".to_string(),
                UnknownTelemetryRateLimitConfig {
                    requests_per_second: 10,
                    burst_capacity: 2,
                    enabled: true,
                },
            )
            .await;

        // 专属 limiter 应允许 burst 内请求。
        assert!(manager.check_rate_limit("test_contract").await);
        assert!(manager.check_rate_limit("test_contract").await);
        assert!(!manager.check_rate_limit("test_contract").await);

        // 其他 contract 未配置 limiter，仍默认放行。
        assert!(manager.check_rate_limit("other_contract").await);
    }
}
