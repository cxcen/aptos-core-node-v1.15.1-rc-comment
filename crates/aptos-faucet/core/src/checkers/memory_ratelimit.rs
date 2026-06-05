// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{CheckerData, CheckerTrait, CompleteData};
use crate::{
    endpoints::{AptosTapError, RejectionReason, RejectionReasonCode},
    helpers::{days_since_tap_epoch, get_current_time_secs},
};
use async_trait::async_trait;
use lru::LruCache;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, num::NonZeroUsize, sync::atomic::AtomicU64};
use tokio::sync::Mutex;

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MemoryRatelimitCheckerConfig {
    pub max_requests_per_day: u32,

    #[serde(default = "MemoryRatelimitCheckerConfig::default_max_entries_in_map")]
    pub max_entries_in_map: NonZeroUsize,
}

impl MemoryRatelimitCheckerConfig {
    fn default_max_entries_in_map() -> NonZeroUsize {
        NonZeroUsize::new(1000000).unwrap()
    }
}

/// 基于进程内内存的限流器，按源 IP 统计当天已成功服务的非 500 请求数量。
/// 该实现不跨实例共享状态，也不支持 JWT/Firebase UID 维度的限流。
pub struct MemoryRatelimitChecker {
    pub max_requests_per_day: u32,

    /// IP 到当天非 500 请求次数的映射。为避免恶意 IP 撑爆内存，底层 LRU
    /// map 会限制条目数量。
    pub ip_to_requests_today: Mutex<LruCache<IpAddr, u32>>,

    /// 当前限流日期，和 RedisRatelimitChecker 使用同一个 tap epoch 计算
    /// 天数；跨天后清空内存计数。
    pub current_day: AtomicU64,
}

impl MemoryRatelimitChecker {
    pub fn new(args: MemoryRatelimitCheckerConfig) -> Self {
        Self {
            max_requests_per_day: args.max_requests_per_day,
            ip_to_requests_today: Mutex::new(LruCache::new(args.max_entries_in_map)),
            current_day: AtomicU64::new(days_since_tap_epoch(get_current_time_secs())),
        }
    }

    async fn clear_if_new_day(&self) {
        if days_since_tap_epoch(get_current_time_secs())
            > self.current_day.load(std::sync::atomic::Ordering::Relaxed)
        {
            self.current_day.store(
                days_since_tap_epoch(get_current_time_secs()),
                std::sync::atomic::Ordering::Relaxed,
            );
            self.ip_to_requests_today.lock().await.clear();
        }
    }
}

#[async_trait]
impl CheckerTrait for MemoryRatelimitChecker {
    async fn check(
        &self,
        data: CheckerData,
        dry_run: bool,
    ) -> Result<Vec<RejectionReason>, AptosTapError> {
        self.clear_if_new_day().await;

        let mut ip_to_requests_today = self.ip_to_requests_today.lock().await;

        let requests_today = ip_to_requests_today.get_or_insert_mut(data.source_ip, || 1);
        if *requests_today >= self.max_requests_per_day {
            return Ok(vec![RejectionReason::new(
                format!(
                    "IP {} has exceeded the daily limit of {} requests",
                    data.source_ip, self.max_requests_per_day
                ),
                RejectionReasonCode::UsageLimitExhausted,
            )]);
        } else if !dry_run {
            *requests_today += 1;
        }

        Ok(vec![])
    }

    async fn complete(&self, data: CompleteData) -> Result<(), AptosTapError> {
        if data.response_is_500 {
            *self
                .ip_to_requests_today
                .lock()
                .await
                .get_or_insert_mut(data.checker_data.source_ip, || 1) -= 1;
        }
        Ok(())
    }

    fn cost(&self) -> u8 {
        20
    }
}
