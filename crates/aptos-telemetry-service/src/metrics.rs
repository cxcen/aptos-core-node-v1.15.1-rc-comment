// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    constants::{
        GCP_CLOUD_RUN_INSTANCE_ID_ENV, GCP_CLOUD_RUN_REVISION_ENV, GCP_CLOUD_RUN_SERVICE_ENV,
        GCP_SERVICE_PROJECT_ID_ENV,
    },
    context::MetricsIngestClient,
    debug, error,
};
use anyhow::anyhow;
use aptos_metrics_core::{
    register_histogram_vec, register_int_counter, register_int_counter_vec, register_int_gauge,
    register_int_gauge_vec, HistogramVec, IntCounter, IntCounterVec, IntGauge, IntGaugeVec,
};
use flate2::{write::GzEncoder, Compression};
use once_cell::sync::Lazy;
use std::{env, io::Write, time::Duration};
use tokio::time::{self, Instant};
use warp::hyper::body::Bytes;

const METRICS_EXPORT_FREQUENCY: Duration = Duration::from_secs(15);

// =============================================================================
// cache 操作枚举，用于类型安全地生成 metric labels。
// =============================================================================

/// challenge cache 操作类型，用于 metrics label。
#[derive(Debug, Clone, Copy)]
pub enum ChallengeCacheOp {
    Store,
    VerifySuccess,
    VerifyNotFound,
    VerifyExpired,
    Evicted,
}

impl ChallengeCacheOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Store => "store",
            Self::VerifySuccess => "verify_success",
            Self::VerifyNotFound => "verify_not_found",
            Self::VerifyExpired => "verify_expired",
            Self::Evicted => "evicted",
        }
    }
}

/// allowlist cache 操作类型，用于 metrics label。
#[derive(Debug, Clone, Copy)]
pub enum AllowlistCacheOp {
    Hit,
    Miss,
    Update,
}

impl AllowlistCacheOp {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Hit => "hit",
            Self::Miss => "miss",
            Self::Update => "update",
        }
    }
}

/// validator cache peer 类型，用于 metrics label。
#[derive(Debug, Clone, Copy)]
pub enum ValidatorCachePeerType {
    Validator,
    ValidatorFullnode,
}

impl ValidatorCachePeerType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Validator => "validator",
            Self::ValidatorFullnode => "validator_fullnode",
        }
    }
}

pub(crate) static SERVICE_ERROR_COUNTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_internal_error_counts",
        "Service errors returned by the telemety web service by error_code",
        &["error_code"]
    )
    .unwrap()
});

/// 带 contract_name label 的 custom contract endpoint 错误计数器。
///
/// 用于区分不同 custom contract 的错误，并与标准 telemetry endpoint 错误分开观测。
pub(crate) static CUSTOM_CONTRACT_ERROR_COUNTS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_custom_contract_error_counts",
        "Errors from custom contract endpoints by contract name and error type",
        &["contract_name", "endpoint", "error_type"]
    )
    .unwrap()
});

/// custom contract endpoint 类型，用于错误 metrics。
#[derive(Debug, Clone, Copy)]
pub enum CustomContractEndpoint {
    AuthChallenge,
    Auth,
    MetricsIngest,
    LogsIngest,
    EventsIngest,
}

impl CustomContractEndpoint {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::AuthChallenge => "auth_challenge",
            Self::Auth => "auth",
            Self::MetricsIngest => "metrics_ingest",
            Self::LogsIngest => "logs_ingest",
            Self::EventsIngest => "events_ingest",
        }
    }
}

/// custom contract 错误类型，用于 metrics；比 ServiceErrorCode 更适合作 label。
#[derive(Debug, Clone, Copy)]
pub enum CustomContractErrorType {
    ContractNotConfigured,
    ChallengeFailed,
    SignatureInvalid,
    NotInAllowlist,
    #[allow(dead_code)]
    TokenInvalid,
    TokenMismatch,
    IngestionFailed,
    InvalidPayload,
    RateLimitExceeded,
}

impl CustomContractErrorType {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::ContractNotConfigured => "contract_not_configured",
            Self::ChallengeFailed => "challenge_failed",
            Self::SignatureInvalid => "signature_invalid",
            Self::NotInAllowlist => "not_in_allowlist",
            Self::TokenInvalid => "token_invalid",
            Self::TokenMismatch => "token_mismatch",
            Self::IngestionFailed => "ingestion_failed",
            Self::InvalidPayload => "invalid_payload",
            Self::RateLimitExceeded => "rate_limit_exceeded",
        }
    }
}

/// 记录 custom contract 错误，并填充所有相关 labels。
pub fn record_custom_contract_error(
    contract_name: &str,
    endpoint: CustomContractEndpoint,
    error_type: CustomContractErrorType,
) {
    CUSTOM_CONTRACT_ERROR_COUNTS
        .with_label_values(&[contract_name, endpoint.as_str(), error_type.as_str()])
        .inc();
}

pub(crate) static LOG_INGEST_BACKEND_REQUEST_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "telemetry_web_service_log_ingest_backend_request_duration",
        "Number of log ingest backend requests by response code",
        &["response_code"]
    )
    .unwrap()
});

pub(crate) static METRICS_INGEST_BACKEND_REQUEST_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "telemetry_web_service_metrics_ingest_backend_request_duration",
        "Number of metrics ingest backend requests by response code",
        &["peer_id", "endpoint_name", "response_code"]
    )
    .unwrap()
});

pub(crate) static BIG_QUERY_BACKEND_REQUEST_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "telemetry_web_service_big_query_backend_request_duration",
        "Number of big query backend requests by response kind",
        &["kind"]
    )
    .unwrap()
});

pub(crate) static BIG_QUERY_REQUEST_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "big_query_request_total",
        "Total number of big query requests"
    )
    .unwrap()
});

pub(crate) static BIG_QUERY_REQUEST_FAILURES_TOTAL: Lazy<IntCounter> = Lazy::new(|| {
    register_int_counter!(
        "big_query_request_failures_total",
        "Total number of big query request failures"
    )
    .unwrap()
});

pub(crate) static METRICS_EXPORT_DURATION: Lazy<HistogramVec> = Lazy::new(|| {
    register_histogram_vec!(
        "telemetry_web_service_metrics_export_duration",
        "Number of metrics export requests by response code",
        &["response_code"]
    )
    .unwrap()
});

pub(crate) static VALIDATOR_SET_UPDATE_SUCCESS_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_validator_set_update_success_count",
        "Number of metrics validator set update successes",
        &["chain_id"]
    )
    .unwrap()
});

pub(crate) static VALIDATOR_SET_UPDATE_FAILED_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_validator_set_update_failed_count",
        "Number of metrics validator set update failures",
        &["chain_id", "error_code"]
    )
    .unwrap()
});

// =============================================================================
// cache 观测指标。
// =============================================================================
// 这些指标只提供 cache 健康度和 staleness 可见性，不参与鉴权正确性判定。
// 可用 now() - last_update_timestamp > threshold 检测后台刷新是否卡住。

/// validator set cache 的最后更新时间，按 chain_id 标记，单位 Unix 秒。
pub(crate) static VALIDATOR_CACHE_LAST_UPDATE_TIMESTAMP: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_validator_cache_last_update_timestamp_seconds",
        "Unix timestamp of last successful validator cache update (use now() - value for staleness)",
        &["chain_id"]
    )
    .unwrap()
});

/// validator cache 大小，表示每个 chain_id 下的 peer 数。
pub(crate) static VALIDATOR_CACHE_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_validator_cache_size",
        "Number of peers in validator cache",
        &["chain_id", "peer_type"]
    )
    .unwrap()
});

/// challenge cache 大小指标，按 contract 统计 pending challenge 数。
pub(crate) static CHALLENGE_CACHE_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_challenge_cache_size",
        "Total number of pending challenges in cache",
        &["contract_name"]
    )
    .unwrap()
});

pub(crate) static CHALLENGE_CACHE_KEYS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_challenge_cache_keys",
        "Number of unique keys (contract/chain/address combinations) in challenge cache",
        &["contract_name"]
    )
    .unwrap()
});

pub(crate) static CHALLENGE_CACHE_OPERATIONS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_challenge_cache_operations_total",
        "Challenge cache operations by type and contract",
        &["contract_name", "operation"] // operation 使用 ChallengeCacheOp enum。
    )
    .unwrap()
});

/// 每个 contract 最近一次存储 challenge 的时间，用于发现签发路径卡住。
pub(crate) static CHALLENGE_CACHE_LAST_STORE_TIMESTAMP: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_challenge_cache_last_store_timestamp_seconds",
        "Unix timestamp of last challenge store operation",
        &["contract_name"]
    )
    .unwrap()
});

/// allowlist cache 大小和操作计数指标。
pub(crate) static ALLOWLIST_CACHE_SIZE: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_allowlist_cache_size",
        "Number of addresses in allowlist cache",
        &["contract_name", "chain_id"]
    )
    .unwrap()
});

pub(crate) static ALLOWLIST_CACHE_ENTRIES: Lazy<IntGauge> = Lazy::new(|| {
    register_int_gauge!(
        "telemetry_web_service_allowlist_cache_entries",
        "Total number of contract/chain entries in allowlist cache"
    )
    .unwrap()
});

pub(crate) static ALLOWLIST_CACHE_OPERATIONS: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_allowlist_cache_operations_total",
        "Allowlist cache operations by type and contract",
        &["contract_name", "chain_id", "operation"] // operation 使用 AllowlistCacheOp enum。
    )
    .unwrap()
});

/// allowlist cache 最近更新时间，按 contract/chain 统计。
pub(crate) static ALLOWLIST_CACHE_LAST_UPDATE_TIMESTAMP: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!(
        "telemetry_web_service_allowlist_cache_last_update_timestamp_seconds",
        "Unix timestamp of last allowlist cache update (use now() - value for staleness)",
        &["contract_name", "chain_id"]
    )
    .unwrap()
});

/// allowlist cache 刷新成功计数器，语义类似 validator set 刷新计数。
pub(crate) static ALLOWLIST_CACHE_UPDATE_SUCCESS_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_allowlist_cache_update_success_count",
        "Number of successful allowlist cache updates by contract",
        &["contract_name"]
    )
    .unwrap()
});

/// allowlist cache 刷新失败计数器，语义类似 validator set 刷新计数。
pub(crate) static ALLOWLIST_CACHE_UPDATE_FAILED_COUNT: Lazy<IntCounterVec> = Lazy::new(|| {
    register_int_counter_vec!(
        "telemetry_web_service_allowlist_cache_update_failed_count",
        "Number of failed allowlist cache updates by contract and error type",
        &["contract_name", "error_type"]
    )
    .unwrap()
});

pub struct PrometheusExporter {
    project_id: String,
    service: String,
    revision: String,
    instance_id: String,
    client: MetricsIngestClient,
}

impl PrometheusExporter {
    /// 创建 telemetry service 自身 metrics exporter。
    ///
    /// 这里读取 Cloud Run 环境变量作为额外 labels；缺失时使用 "Unknown" 保持导出不中断。
    pub fn new(client: MetricsIngestClient) -> Self {
        let service = env::var(GCP_CLOUD_RUN_SERVICE_ENV).unwrap_or_else(|_| "Unknown".into());
        let revision = env::var(GCP_CLOUD_RUN_REVISION_ENV).unwrap_or_else(|_| "Unknown".into());
        let instance_id =
            env::var(GCP_CLOUD_RUN_INSTANCE_ID_ENV).unwrap_or_else(|_| "Unknown".into());
        let project_id = env::var(GCP_SERVICE_PROJECT_ID_ENV).unwrap_or_else(|_| "Unknown".into());

        Self {
            project_id,
            service,
            revision,
            instance_id,
            client,
        }
    }

    /// 启动周期性导出任务。
    ///
    /// 该任务被 spawn 后通常存活到进程退出；导出失败只记录日志，不会停止服务或影响 ingest。
    pub fn run(self) {
        tokio::spawn(async move {
            let mut interval = time::interval(METRICS_EXPORT_FREQUENCY);
            loop {
                interval.tick().await;
                match self.gather_and_send().await {
                    Ok(()) => debug!("service metrics exported successfully"),
                    Err(err) => error!("error exporting metrics {}", err),
                }
            }
        });
    }

    /// 收集默认 Prometheus registry、gzip 压缩并写入配置的 metrics backend。
    ///
    /// 非 2xx 或传输错误会作为本轮导出失败返回；下一轮定时任务会再次尝试。
    async fn gather_and_send(&self) -> Result<(), anyhow::Error> {
        let scraped_metrics = prometheus::TextEncoder::new()
            .encode_to_string(&prometheus::default_registry().gather())
            .map_err(|e| anyhow!("text encoding error {}", e))?;

        let mut gzip_encoder = GzEncoder::new(Vec::new(), Compression::default());
        gzip_encoder
            .write_all(scraped_metrics.as_bytes())
            .map_err(|e| anyhow!("gzip encoding error {}", e))?;
        let metrics_body = gzip_encoder.finish()?;

        let extra_labels = vec![
            "namespace=telemetry-web-service".into(),
            format!("cloud_run_revision={}", self.revision),
            format!("cloud_run_service={}", self.service),
            format!("cloud_run_container_id={}", self.instance_id),
            format!("gcp_project_id={}", self.project_id),
        ];

        let start_timer = Instant::now();

        let res = self
            .client
            .post_prometheus_metrics(Bytes::from(metrics_body), extra_labels, "gzip".into())
            .await;

        match res {
            Ok(res) => {
                METRICS_EXPORT_DURATION
                    .with_label_values(&[res.status().as_str()])
                    .observe(start_timer.elapsed().as_millis() as f64);
                if !res.status().is_success() {
                    return Err(anyhow!(
                        "remote write failed to victoria_metrics: {}",
                        res.error_for_status().err().unwrap()
                    ));
                }
            },
            Err(err) => {
                METRICS_EXPORT_DURATION
                    .with_label_values(&["Unknown"])
                    .observe(start_timer.elapsed().as_millis() as f64);
                return Err(anyhow!("error sending remote write request: {}", err));
            },
        }

        Ok(())
    }
}
