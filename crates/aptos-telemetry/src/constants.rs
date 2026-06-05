// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// telemetry 组件配置使用的常量和默认值。

// 环境变量名。
pub(crate) const ENV_APTOS_DISABLE_TELEMETRY: &str = "APTOS_DISABLE_TELEMETRY";
pub(crate) const ENV_APTOS_FORCE_ENABLE_TELEMETRY: &str = "APTOS_FORCE_ENABLE_TELEMETRY";
pub(crate) const ENV_APTOS_DISABLE_TELEMETRY_PUSH_METRICS: &str =
    "APTOS_DISABLE_TELEMETRY_PUSH_METRICS";
pub(crate) const ENV_APTOS_DISABLE_TELEMETRY_PUSH_LOGS: &str = "APTOS_DISABLE_TELEMETRY_PUSH_LOGS";
pub(crate) const ENV_APTOS_DISABLE_TELEMETRY_PUSH_EVENTS: &str =
    "APTOS_DISABLE_TELEMETRY_PUSH_EVENTS";
pub(crate) const ENV_APTOS_DISABLE_PROMETHEUS_NODE_METRICS: &str =
    "APTOS_DISABLE_PROMETHEUS_NODE_METRICS";
pub(crate) const ENV_APTOS_DISABLE_LOG_ENV_POLLING: &str = "APTOS_DISABLE_LOG_ENV_POLLING";

pub(crate) const ENV_GA_MEASUREMENT_ID: &str = "GA_MEASUREMENT_ID";
pub(crate) const ENV_GA_API_SECRET: &str = "GA_API_SECRET";
pub(crate) const ENV_TELEMETRY_SERVICE_URL: &str = "TELEMETRY_SERVICE_URL";

// Google Analytics 默认值。
// TODO: 定期轮换这些兼容路径凭据。
pub(crate) const APTOS_GA_MEASUREMENT_ID: &str = "G-ZX4L6WPCFZ";
pub(crate) const APTOS_GA_API_SECRET: &str = "ArtslKPTTjeiMi1n-IR39g";

// 常用 URL。
// measurement protocol 要求 HTTPS，参考：
// https://developers.google.com/analytics/devguides/collection/protocol/v1/reference#transport
pub(crate) const GA4_URL: &str = "https://www.google-analytics.com/mp/collect";
pub(crate) const TELEMETRY_SERVICE_URL: &str = "https://telemetry.aptoslabs.com";
pub(crate) const MAINNET_TELEMETRY_SERVICE_URL: &str = "https://telemetry.mainnet.aptoslabs.com";

// 各类 telemetry 事件和 push 任务的周期。
pub(crate) const NODE_BUILD_INFO_FREQ_SECS: u64 = 60 * 60; // 60 分钟。
pub(crate) const NODE_CORE_METRICS_FREQ_SECS: u64 = 30; // 30 秒。
pub(crate) const NODE_NETWORK_METRICS_FREQ_SECS: u64 = 60; // 1 分钟。
pub(crate) const NODE_SYS_INFO_FREQ_SECS: u64 = 5 * 60; // 5 分钟。
pub(crate) const NODE_CONFIG_FREQ_SECS: u64 = 60 * 60; // 60 分钟。

// TODO: 考虑把该间隔改为可配置。
pub(crate) const PROMETHEUS_PUSH_METRICS_FREQ_SECS: u64 = 15; // 15 秒。
pub(crate) const CHAIN_ACCESS_CHECK_FREQ_SECS: u64 = 30 * 60; // 30 分钟。
pub(crate) const LOG_ENV_POLL_FREQ_SECS: u64 = 5 * 60; // 5 分钟。
