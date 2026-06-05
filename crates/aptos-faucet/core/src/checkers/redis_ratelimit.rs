// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{CheckerData, CheckerTrait, CompleteData};
use crate::{
    endpoints::{AptosTapError, AptosTapErrorCode, RejectionReason, RejectionReasonCode},
    firebase_jwt::{FirebaseJwtVerifier, FirebaseJwtVerifierConfig},
    helpers::{days_since_tap_epoch, get_current_time_secs, seconds_until_next_day},
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use deadpool_redis::{
    redis::{self, AsyncCommands, ConnectionAddr, ConnectionInfo, RedisConnectionInfo},
    Config, Connection, Pool, Runtime,
};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum RatelimitKeyProviderConfig {
    #[default]
    Ip,
    Jwt(FirebaseJwtVerifierConfig),
}

/// Redis 限流 key 的来源。IP 模式直接使用源 IP；JWT 模式会先校验 Firebase
/// JWT，再使用 UID，避免多个用户共享同一出口 IP 时互相影响。
pub enum RatelimitKeyProvider {
    Ip,
    Jwt(FirebaseJwtVerifier),
}

impl RatelimitKeyProvider {
    pub fn ratelimit_key_prefix(&self) -> &'static str {
        match self {
            RatelimitKeyProvider::Ip => "ip",
            RatelimitKeyProvider::Jwt(_) => "jwt",
        }
    }

    /// 返回实际写入 Redis key 的值。按 IP 限流时返回客户端 IP；按 JWT 限流
    /// 时会先验证 `Authorization` 中的 Firebase JWT，并返回其 `sub` 字段
    /// 作为 Firebase UID。
    pub async fn ratelimit_key_value(&self, data: &CheckerData) -> Result<String, AptosTapError> {
        match self {
            RatelimitKeyProvider::Ip => Ok(data.source_ip.to_string()),
            RatelimitKeyProvider::Jwt(jwt_verifier) => {
                jwt_verifier.validate_jwt(data.headers.clone()).await
            },
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct RedisRatelimitCheckerConfig {
    /// Redis 地址，不包含端口，例如 `db.example.com` 或 `234.121.222.42`。
    pub database_address: String,

    /// Redis 端口。
    #[serde(default = "RedisRatelimitCheckerConfig::default_database_port")]
    pub database_port: u16,

    /// 要使用的 Redis database 编号。
    #[serde(default = "RedisRatelimitCheckerConfig::default_database_number")]
    pub database_number: i64,

    /// 需要认证时使用的 Redis 用户名。
    pub database_user: Option<String>,

    /// 需要认证时使用的 Redis 密码。
    pub database_password: Option<String>,

    /// 所有 Redis key 的可选前缀，允许多个 faucet 共享同一 Redis 实例而不
    /// 发生 key 冲突。
    #[serde(default)]
    pub key_prefix: Option<String>,

    /// 每个 key 每天允许的最大请求数。服务端 500 不计入，因为它不是用户
    /// 或调用方造成的失败；其他响应都会计入限额。
    pub max_requests_per_day: u32,

    /// 限流维度，当前支持按 IP 或按 JWT 解析出的 Firebase UID。
    #[serde(default)]
    pub ratelimit_key_provider_config: RatelimitKeyProviderConfig,
}

impl RedisRatelimitCheckerConfig {
    fn default_database_port() -> u16 {
        6379
    }

    fn default_database_number() -> i64 {
        0
    }

    fn build_connection_info(&self) -> ConnectionInfo {
        ConnectionInfo {
            addr: ConnectionAddr::Tcp(self.database_address.clone(), self.database_port),
            redis: RedisConnectionInfo {
                db: self.database_number,
                username: self.database_user.clone(),
                password: self.database_password.clone(),
            },
        }
    }

    pub fn build_db_pool(&self) -> Result<Pool> {
        let connection_info = self.build_connection_info();
        let cfg = Config {
            connection: Some(connection_info.into()),
            ..Default::default()
        };
        cfg.create_pool(Some(Runtime::Tokio1))
            .context("Failed to build redis connection pool")
    }
}

/// RedisRatelimitChecker 使用 Redis 计数器对 faucet 请求限流，不保存每次
/// 请求的完整记录。key 由 IP 或 Firebase UID 加当天 tap epoch 天数组成，
/// TTL 设置到下一天边界，保证每日窗口滚动。
///
/// 并发请求可能在边界附近同时通过初始读取，因此流程会先读当前计数，已超
/// 限则直接拒绝；未超限时原子递增，并再次检查递增后的值。如果第二次检查
/// 发现超过上限，当前请求也会被拒绝。这比完整 Redis transaction 简单，
/// 代价是多一次读，但避免了已超限时继续写入。
///
/// 500 响应不是调用方责任，`complete` 阶段会在 `response_is_500` 时递减
/// 当天计数。`dry_run` 模式只读不写，因此 `/is_eligible` 不会消耗额度。
pub struct RedisRatelimitChecker {
    args: RedisRatelimitCheckerConfig,
    db_pool: Pool,
    ratelimit_key_provider: RatelimitKeyProvider,
}

impl RedisRatelimitChecker {
    pub async fn new(args: RedisRatelimitCheckerConfig) -> Result<Self> {
        let db_pool = args.build_db_pool()?;

        // 启动时先探测 Redis 连接，避免服务带着不可用限流后端上线。
        db_pool
            .get()
            .await
            .context("Failed to connect to redis on startup")?;

        let ratelimit_key_provider = match args.ratelimit_key_provider_config.clone() {
            RatelimitKeyProviderConfig::Ip => RatelimitKeyProvider::Ip,
            RatelimitKeyProviderConfig::Jwt(config) => {
                RatelimitKeyProvider::Jwt(FirebaseJwtVerifier::new(config).await?)
            },
        };

        Ok(Self {
            args,
            db_pool,
            ratelimit_key_provider,
        })
    }

    pub async fn get_redis_connection(&self) -> Result<Connection, AptosTapError> {
        self.db_pool.get().await.map_err(|e| {
            AptosTapError::new_with_error_code(
                format!("Failed to connect to redis storage: {}", e),
                AptosTapErrorCode::StorageError,
            )
        })
    }

    fn get_key_and_secs_until_next_day(
        &self,
        ratelimit_key_prefix: &str,
        ratelimit_key_value: &str,
    ) -> (String, u64) {
        let now_secs = get_current_time_secs();
        let seconds_until_next_day = seconds_until_next_day(now_secs);
        let key = match &self.args.key_prefix {
            Some(prefix) => format!(
                "{}:{}:{}:{}",
                prefix,
                ratelimit_key_prefix,
                ratelimit_key_value,
                days_since_tap_epoch(now_secs)
            ),
            None => format!(
                "{}:{}:{}",
                ratelimit_key_prefix,
                ratelimit_key_value,
                days_since_tap_epoch(now_secs)
            ),
        };
        (key, seconds_until_next_day)
    }

    fn check_limit_value(
        &self,
        limit_value: Option<i64>,
        seconds_until_next_day: u64,
    ) -> Option<RejectionReason> {
        if limit_value.unwrap_or(0) > self.args.max_requests_per_day as i64 {
            Some(
                RejectionReason::new(
                    format!(
                        "You have reached the maximum allowed number of requests per day: {}",
                        self.args.max_requests_per_day
                    ),
                    RejectionReasonCode::UsageLimitExhausted,
                )
                .retry_after(seconds_until_next_day),
            )
        } else {
            None
        }
    }
}

#[async_trait]
impl CheckerTrait for RedisRatelimitChecker {
    async fn check(
        &self,
        data: CheckerData,
        dry_run: bool,
    ) -> Result<Vec<RejectionReason>, AptosTapError> {
        let mut conn = self
            .get_redis_connection()
            .await
            .map_err(|e| AptosTapError::new_with_error_code(e, AptosTapErrorCode::StorageError))?;

        // 为当前限流主体和当天窗口生成 Redis key。
        let key_prefix = self.ratelimit_key_provider.ratelimit_key_prefix();
        let key_value = self
            .ratelimit_key_provider
            .ratelimit_key_value(&data)
            .await?;
        let (key, seconds_until_next_day) =
            self.get_key_and_secs_until_next_day(key_prefix, &key_value);

        // 读取当天已服务的非 500 请求次数。
        let limit_value: Option<i64> = conn.get(&key).await.map_err(|e| {
            AptosTapError::new_with_error_code(
                format!("Failed to get value for redis key {}: {}", key, e),
                AptosTapErrorCode::StorageError,
            )
        })?;

        // 已超过每日上限时直接返回业务拒绝，并带上到下一天的 Retry-After。
        if let Some(rejection_reason) = self.check_limit_value(limit_value, seconds_until_next_day)
        {
            return Ok(vec![rejection_reason]);
        }

        // 非 dry_run 时原子递增计数；key 不存在时同时创建并设置过期时间。
        if !dry_run {
            let incremented_limit_value = match limit_value {
                Some(_) => conn.incr(&key, 1).await.map_err(|e| {
                    AptosTapError::new_with_error_code(
                        format!("Failed to increment redis key {}: {}", key, e),
                        AptosTapErrorCode::StorageError,
                    )
                })?,
                // key 不存在时创建计数器，并把过期时间设置到当天结束。
                None => {
                    let (incremented_limit_value,): (i64,) = redis::pipe()
                        .atomic()
                        .incr(&key, 1)
                        // 大致在当天结束时过期。
                        .expire(&key, seconds_until_next_day as usize)
                        // 理想情况下只在未设置过期时写 TTL；该 NX 语义需要 Redis 7。
                        // .arg("NX")
                        .ignore()
                        .query_async(&mut *conn)
                        .await
                        .map_err(|e| {
                            AptosTapError::new_with_error_code(
                                format!("Failed to increment value for redis key {}: {}", key, e),
                                AptosTapErrorCode::StorageError,
                            )
                        })?;
                    incremented_limit_value
                },
            };

            // 再次检查递增后的值，覆盖并发 get/set 竞争窗口。
            if let Some(rejection_reason) =
                self.check_limit_value(Some(incremented_limit_value), seconds_until_next_day)
            {
                return Ok(vec![rejection_reason]);
            }
        }

        Ok(vec![])
    }

    /// 如果请求因服务端问题返回 500，则回退当天计数；非 500 响应仍视为
    /// 已消耗用户额度。
    async fn complete(&self, data: CompleteData) -> Result<(), AptosTapError> {
        if !data.response_is_500 {
            return Ok(());
        }

        let mut conn = self
            .get_redis_connection()
            .await
            .map_err(|e| AptosTapError::new_with_error_code(e, AptosTapErrorCode::StorageError))?;

        // 重新生成当前限流主体和当天窗口的 Redis key。JWT 模式会再次验证
        // token，虽然有额外开销，但 500 回退路径很少发生。
        let key_prefix = self.ratelimit_key_provider.ratelimit_key_prefix();
        let key_value = self
            .ratelimit_key_provider
            .ratelimit_key_value(&data.checker_data)
            .await?;
        let (key, _) = self.get_key_and_secs_until_next_day(key_prefix, &key_value);

        let _: () = conn.decr(&key, 1).await.map_err(|e| {
            AptosTapError::new_with_error_code(
                format!("Failed to decrement value for redis key {}: {}", key, e),
                AptosTapErrorCode::StorageError,
            )
        })?;
        Ok(())
    }

    fn cost(&self) -> u8 {
        100
    }
}
