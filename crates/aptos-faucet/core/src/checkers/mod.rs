// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod auth_token;
mod google_captcha;
mod ip_blocklist;
mod magic_header;
mod memory_ratelimit;
mod redis_ratelimit;
mod referer_blocklist;
mod tap_captcha;

pub use self::tap_captcha::CaptchaManager;
use self::{
    auth_token::AuthTokenChecker,
    google_captcha::{CaptchaChecker as GoogleCaptchaChecker, GoogleCaptchaCheckerConfig},
    ip_blocklist::IpBlocklistChecker,
    magic_header::{MagicHeaderChecker, MagicHeaderCheckerConfig},
    memory_ratelimit::{MemoryRatelimitChecker, MemoryRatelimitCheckerConfig},
    redis_ratelimit::{RedisRatelimitChecker, RedisRatelimitCheckerConfig},
    referer_blocklist::RefererBlocklistChecker,
    tap_captcha::{TapCaptchaChecker, TapCaptchaCheckerConfig},
};
use crate::{
    common::{IpRangeManagerConfig, ListManagerConfig},
    endpoints::{AptosTapError, RejectionReason},
};
use anyhow::Result;
use aptos_sdk::types::account_address::AccountAddress;
use async_trait::async_trait;
use enum_dispatch::enum_dispatch;
use futures::lock::Mutex;
use poem::http::HeaderMap;
use serde::{Deserialize, Serialize};
use std::{net::IpAddr, sync::Arc};
use tokio::task::JoinSet;

/// Checker 负责在请求进入 Funder 之前做准入判断；每个实现只描述自己关心
/// 的失败原因，并通过 `RejectionReason` 返回业务拒绝。Checker 自身的 I/O
/// 或解析错误会在调用方被归类成服务侧错误，而不是用户可重试的普通拒绝。
/// `complete` 阶段会在注资流程结束后运行，用于清理或修正限流/存储状态。
#[async_trait]
#[enum_dispatch]
pub trait CheckerTrait: Sync + Send + 'static {
    /// 返回当前请求命中的拒绝原因。`dry_run` 为 true 时，Checker 只能判断
    /// 是否会拒绝，不应写入限流计数或其他状态；`/is_eligible` 依赖这个
    /// 行为来模拟 `/fund` 的前置检查。
    async fn check(
        &self,
        data: CheckerData,
        dry_run: bool,
    ) -> Result<Vec<RejectionReason>, AptosTapError>;

    /// 注资流程结束后给 Checker 的补偿/收尾钩子。例如限流类 Checker 会在
    /// 服务端 500 时回退计数，存储类 Checker 可在成功或失败后标记请求
    /// 完成，并记录 Funder 返回的交易哈希。这里没有 `dry_run`，因为干跑
    /// 请求不会进入真实收尾阶段。
    async fn complete(&self, _data: CompleteData) -> Result<(), AptosTapError> {
        Ok(())
    }

    /// Checker 的相对成本，数值越小越早运行。启动时会按该值排序，因此
    /// IP blocklist、auth token 等轻量检查会先于 captcha 或 Redis 限流。
    fn cost(&self) -> u8;

    /// 服务启动时调用一次，允许 Checker 注册周期任务，例如刷新外部列表或
    /// 探测后端存储。周期任务一旦返回就表示该 Checker 认为服务应被终止；
    /// 如果实现想容忍若干次失败，需要在任务内部自行重试和计数。
    // 当前还不能在这里使用 `!` 返回类型：https://github.com/rust-lang/rust/issues/35121。
    fn spawn_periodic_tasks(&self, _join_set: &mut JoinSet<anyhow::Result<()>>) {}
}

/// 配置文件中的 Checker 枚举；仅用于反序列化和启动期构造，运行期会转换成
/// `Checker` 并按 `cost()` 顺序执行。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "type")]
pub enum CheckerConfig {
    /// 要求 `Authorization` header 中带有允许的 auth token。
    AuthToken(ListManagerConfig),

    /// 要求请求携带可通过 Google ReCaptcha 校验的 token。
    GoogleCaptcha(GoogleCaptchaCheckerConfig),

    /// 如果源 IP 落在配置的 blocklist IP 段内则拒绝请求。
    IpBlocklist(IpRangeManagerConfig),

    /// 检查配置中指定的 magic header 键值是否存在且匹配。
    MagicHeader(MagicHeaderCheckerConfig),

    /// 基于内存的轻量限流器，按 IP 统计当天非 500 请求次数。
    MemoryRatelimit(MemoryRatelimitCheckerConfig),

    /// 使用 Redis 作为共享状态的限流器，可按 IP 或 Firebase UID 计数。
    RedisRatelimit(RedisRatelimitCheckerConfig),

    /// 如果 `Referer` 命中配置的 blocklist 则拒绝请求。
    RefererBlocklist(ListManagerConfig),

    /// faucet 自带的 captcha 方案，配合 `/request_captcha` 端点使用。
    TapCaptcha(TapCaptchaCheckerConfig),
}

impl CheckerConfig {
    pub async fn build(self, captcha_manager: Arc<Mutex<CaptchaManager>>) -> Result<Checker> {
        Ok(match self {
            CheckerConfig::AuthToken(config) => Checker::from(AuthTokenChecker::new(config)?),
            CheckerConfig::GoogleCaptcha(config) => {
                Checker::from(GoogleCaptchaChecker::new(config)?)
            },
            CheckerConfig::IpBlocklist(config) => Checker::from(IpBlocklistChecker::new(config)?),
            CheckerConfig::MagicHeader(config) => Checker::from(MagicHeaderChecker::new(config)?),
            CheckerConfig::MemoryRatelimit(config) => {
                Checker::from(MemoryRatelimitChecker::new(config))
            },
            CheckerConfig::RedisRatelimit(config) => {
                Checker::from(RedisRatelimitChecker::new(config).await?)
            },
            CheckerConfig::RefererBlocklist(config) => {
                Checker::from(RefererBlocklistChecker::new(config)?)
            },
            CheckerConfig::TapCaptcha(config) => {
                Checker::from(TapCaptchaChecker::new(config, captcha_manager)?)
            },
        })
    }
}

/// 运行期 Checker 分发枚举，包含所有 `CheckerTrait` 实现。
#[enum_dispatch(CheckerTrait)]
pub enum Checker {
    AuthTokenChecker,
    GoogleCaptchaChecker,
    IpBlocklistChecker,
    MagicHeaderChecker,
    MemoryRatelimitChecker,
    RedisRatelimitChecker,
    RefererBlocklistChecker,
    TapCaptchaChecker,
}

#[derive(Clone, Debug)]
pub struct CheckerData {
    pub time_request_received_secs: u64,
    pub receiver: AccountAddress,
    pub source_ip: IpAddr,
    pub headers: Arc<HeaderMap>,
}

#[derive(Clone, Debug)]
pub struct CompleteData {
    pub checker_data: CheckerData,
    pub txn_hashes: Vec<String>,
    pub response_is_500: bool,
}
