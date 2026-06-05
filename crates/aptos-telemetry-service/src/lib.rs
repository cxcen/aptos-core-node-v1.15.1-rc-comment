// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    allowlist_cache::AllowlistCacheUpdater,
    clients::{big_query, humio, loki, prometheus_remote_write, victoria_metrics},
    context::{
        ClientTuple, Context, JsonWebTokenService, LogIngestClients, MetricsIngestClient,
        PeerStoreTuple,
    },
    index::routes,
    metrics::PrometheusExporter,
    peer_location::PeerLocationUpdater,
    rate_limiter::ContractRateLimiters,
    validator_cache::PeerSetCacheUpdater,
};
use aptos_crypto::{x25519, ValidCryptoMaterialStringExt};
use aptos_types::{chain_id::ChainId, PeerId};
use clap::Parser;
use context::GroupedMetricsClients;
use gcp_bigquery_client::Client as BigQueryClient;
use reqwest::Url;
use serde::{Deserialize, Serialize};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    env,
    fs::File,
    io::Read,
    net::SocketAddr,
    path::PathBuf,
    sync::Arc,
    time::Duration,
};
use types::common::ChainCommonName;
use warp::{Filter, Reply};

mod allowlist_cache;
mod auth;
mod challenge_cache;
mod clients;
mod constants;
mod context;
mod custom_contract_auth;
mod custom_contract_ingest;
mod custom_event;
mod errors;
mod gcp_logger;
mod index;
mod jwt_auth;
mod log_ingest;
mod metrics;
mod peer_location;
mod prometheus_push_metrics;
mod rate_limiter;
mod remote_config;
#[cfg(test)]
pub(crate) mod tests;
pub mod types;
mod validator_cache;

#[derive(Clone, Debug, Parser)]
#[clap(name = "Aptos Telemetry Service", author, version)]
pub struct AptosTelemetryServiceArgs {
    #[clap(short = 'f', long, value_parser)]
    config_path: PathBuf,
}

impl AptosTelemetryServiceArgs {
    pub async fn run(self) {
        // 读取 YAML 配置文件；字段校验由 TelemetryServiceConfig 的反序列化和 validate 完成。
        let config =
            TelemetryServiceConfig::load(self.config_path.clone()).unwrap_or_else(|error| {
                panic!(
                    "Failed to load config file: {:?}. Error: {:?}",
                    self.config_path, error
                )
            });
        info!("Using config {:?}", &config);

        let server_private_key = x25519::PrivateKey::from_encoded_string(
            env::var("SERVER_PRIVATE_KEY")
                .expect("environment variable SERVER_PRIVATE_KEY must be set")
                .as_str(),
        )
        .expect("unable to form x25519::Private key from environment variable SERVER_PRIVATE_KEY");

        // BigQuery 是可选依赖；GOOGLE_APPLICATION_CREDENTIALS 缺失或无效时禁用相关写入。
        let bigquery_client: Option<BigQueryClient> =
            match env::var("GOOGLE_APPLICATION_CREDENTIALS") {
                Ok(creds_path) if !creds_path.is_empty() && creds_path != "/dev/null" => {
                    match BigQueryClient::from_service_account_key_file(&creds_path).await {
                        Ok(client) => {
                            info!("BigQuery client initialized successfully");
                            Some(client)
                        },
                        Err(e) => {
                            warn!(
                                "Failed to create BigQuery client (BigQuery features disabled): {}",
                                e
                            );
                            None
                        },
                    }
                },
                _ => {
                    warn!("GOOGLE_APPLICATION_CREDENTIALS not set - BigQuery features disabled");
                    None
                },
            };

        // 标准 custom event 的 BigQuery table client 需要 BigQuery client 和 custom_event_config 同时存在。
        let bigquery_table_client = bigquery_client
            .as_ref()
            .zip(config.custom_event_config.as_ref())
            .map(|(client, event_config)| {
                big_query::TableWriteClient::new(
                    client.clone(),
                    event_config.project_id.clone(),
                    event_config.dataset_id.clone(),
                    event_config.table_id.clone(),
                )
            });

        // 标准节点 metrics clients 可选；custom-contract-only 部署不需要它们。
        let (metrics_clients, telemetry_metrics_client) = if let Some(metrics_config) =
            config.metrics_endpoints_config.clone()
        {
            let clients: GroupedMetricsClients = metrics_config.into();
            let telemetry_client = clients
                .telemetry_service_metrics_clients
                .values()
                .next()
                .cloned();
            (Some(clients), telemetry_client)
        } else {
            info!("Standard metrics endpoints not configured - standard node metrics ingestion disabled");
            (None, None)
        };

        // 标准节点 log ingest clients 可选；custom-contract-only 部署不需要它们。
        let log_ingest_clients = config.humio_ingest_config.clone().map(|cfg| {
            let clients: LogIngestClients = cfg.into();
            clients
        });
        if log_ingest_clients.is_none() {
            info!("Standard log ingestion not configured - standard node log ingestion disabled");
        }

        // 根据 custom_contract_configs 构建每个 contract 的鉴权状态和 sinks。
        let custom_contract_clients = if !config.custom_contract_configs.is_empty() {
            let mut instances = HashMap::new();

            for cc_config in &config.custom_contract_configs {
                // contract name 是路由和 JWT 防串用的隔离键，必须唯一。
                if instances.contains_key(&cc_config.name) {
                    panic!(
                        "Duplicate custom contract name '{}' found in configuration. \
                         Each custom contract must have a unique name.",
                        cc_config.name
                    );
                }

                // 配置无效时直接启动失败，避免服务以不明确的信任边界运行。
                cc_config.validate();

                // 合并 metrics_sink 和 metrics_sinks，兼容单 sink 和多 sink 配置。
                let metrics_clients = cc_config.make_metrics_clients();
                let untrusted_metrics_clients = cc_config.make_untrusted_metrics_clients();

                let logs_client = cc_config.logs_sink.as_ref().map(|s| s.make_client());
                let untrusted_logs_client = cc_config
                    .untrusted_logs_sink
                    .as_ref()
                    .map(|s| s.make_client());

                let cc_bigquery_client = cc_config.events_sink.as_ref().and_then(|ec| {
                    bigquery_client.as_ref().map(|client| {
                        big_query::TableWriteClient::new(
                            client.clone(),
                            ec.project_id.clone(),
                            ec.dataset_id.clone(),
                            ec.table_id.clone(),
                        )
                    })
                });

                // 记录 contract 信任模式，便于启动日志确认是否进入 open/untrusted 模式。
                if cc_config.on_chain_auth.is_none() {
                    info!(
                        "Custom contract '{}' in open telemetry mode (no on_chain_auth, all nodes treated as unknown)",
                        cc_config.name
                    );
                } else if cc_config.allow_unknown_nodes {
                    info!(
                        "Custom contract '{}' allows unknown/untrusted nodes",
                        cc_config.name
                    );
                }

                instances.insert(cc_config.name.clone(), context::CustomContractInstance {
                    config: cc_config.on_chain_auth.clone(),
                    static_allowlist: cc_config.static_allowlist.clone(),
                    node_type_name: cc_config.effective_node_type_name(),
                    allow_unknown_nodes: cc_config.allow_unknown_nodes,
                    metrics_clients,
                    untrusted_metrics_clients,
                    logs_client,
                    untrusted_logs_client,
                    bigquery_client: cc_bigquery_client,
                    peer_identities: cc_config.peer_identities.clone(),
                    blacklist_peers: cc_config.blacklist_peers.clone(),
                    extra_labels: cc_config.extra_labels.clone(),
                });
            }

            Some(context::CustomContractClients { instances })
        } else {
            None
        };

        let jwt_service = JsonWebTokenService::from_base64_secret(
            env::var("JWT_SIGNING_KEY")
                .expect("environment variable JWT_SIGNING_KEY must be set")
                .as_str(),
        );

        let validators = Arc::new(aptos_infallible::RwLock::new(HashMap::new()));
        let validator_fullnodes = Arc::new(aptos_infallible::RwLock::new(HashMap::new()));
        let peer_locations = Arc::new(aptos_infallible::RwLock::new(HashMap::new()));
        let public_fullnodes = config.pfn_allowlist.clone();

        // 为配置了 untrusted rate limit 的 contract 创建 per-contract limiter。
        let contract_metrics_rate_limiters = Arc::new(ContractRateLimiters::new());
        let contract_logs_rate_limiters = Arc::new(ContractRateLimiters::new());
        for cc_config in &config.custom_contract_configs {
            // 这里在 async 初始化流程中同步等待 limiter 注册完成，避免请求先于 limiter 状态到达。
            tokio::task::block_in_place(|| {
                tokio::runtime::Handle::current().block_on(async {
                    if let Some(ref rate_limit) = cc_config.untrusted_metrics_rate_limit {
                        info!(
                            "Custom contract '{}' has untrusted metrics rate limit: {} rps, {} burst",
                            cc_config.name, rate_limit.requests_per_second, rate_limit.burst_capacity
                        );
                        contract_metrics_rate_limiters
                            .add_limiter(cc_config.name.clone(), rate_limit.clone())
                            .await;
                    }
                    if let Some(ref rate_limit) = cc_config.untrusted_logs_rate_limit {
                        info!(
                            "Custom contract '{}' has untrusted logs rate limit: {} rps, {} burst",
                            cc_config.name, rate_limit.requests_per_second, rate_limit.burst_capacity
                        );
                        contract_logs_rate_limiters
                            .add_limiter(cc_config.name.clone(), rate_limit.clone())
                            .await;
                    }
                })
            });
        }

        let context = Context::new(
            server_private_key,
            PeerStoreTuple::new(
                validators.clone(),
                validator_fullnodes.clone(),
                public_fullnodes,
            ),
            ClientTuple::new(
                bigquery_table_client,
                metrics_clients,
                log_ingest_clients,
                custom_contract_clients,
            ),
            jwt_service,
            config.log_env_map.clone(),
            config.peer_identities.clone(),
            peer_locations.clone(),
            config.unknown_metrics_rate_limit.clone(),
            config.unknown_logs_rate_limit.clone(),
            contract_metrics_rate_limiters,
            contract_logs_rate_limiters,
        );

        // 只有配置了 trusted_full_node_addresses 时才启动 validator/VFN peer set 刷新。
        if !config.trusted_full_node_addresses.is_empty() {
            PeerSetCacheUpdater::new(
                validators,
                validator_fullnodes,
                config.trusted_full_node_addresses.clone(),
                Duration::from_secs(config.update_interval),
            )
            .run();
        } else {
            info!("No trusted_full_node_addresses configured - validator cache updates disabled");
        }

        // PeerLocationUpdater 依赖 BigQuery，缺失时禁用地理位置 label 刷新。
        if let Some(bq_client) = bigquery_client.as_ref() {
            if let Err(err) =
                PeerLocationUpdater::new(bq_client.clone(), peer_locations.clone()).run()
            {
                error!("Failed to start PeerLocationUpdater: {:?}", err);
            }
        } else {
            info!("PeerLocationUpdater disabled - BigQuery client not available");
        }

        // PrometheusExporter 只导出 telemetry service 自身指标；缺少 endpoint 时不启动。
        if let Some(telemetry_client) = telemetry_metrics_client {
            PrometheusExporter::new(telemetry_client).run();
        } else {
            info!("PrometheusExporter disabled - no telemetry service metrics endpoint configured");
        }

        // 为 custom contracts 启动 AllowlistCacheUpdater。它在后台刷新链上 allowlist，
        // 前台 auth 请求只读取本地 cache。
        if !config.custom_contract_configs.is_empty() {
            info!(
                "Starting AllowlistCacheUpdater for {} custom contracts (interval: {}s)",
                config.custom_contract_configs.len(),
                config.allowlist_cache_ttl_secs
            );
            AllowlistCacheUpdater::new(
                context.allowlist_cache().clone(),
                config.custom_contract_configs.clone(),
                Duration::from_secs(config.allowlist_cache_ttl_secs),
            )
            .run();
        }

        Self::serve(&config, routes(context)).await;
    }

    async fn serve<F>(config: &TelemetryServiceConfig, routes: F)
    where
        F: Filter<Error = Infallible> + Clone + Sync + Send + 'static,
        F::Extract: Reply,
    {
        match &config.tls_cert_path {
            None => warp::serve(routes).bind(config.address).await,
            Some(cert_path) => {
                warp::serve(routes)
                    .tls()
                    .cert_path(cert_path)
                    .key_path(config.tls_key_path.as_ref().unwrap())
                    .bind(config.address)
                    .await
            },
        };
    }
}

/// 单组 metrics endpoint 配置。
///
/// 支持多个具名 endpoint，可用于 failover 或 multi-region 写入；backend type 可选，
/// 认证可以是 bearer token、basic auth 或 none。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsEndpoint {
    /// endpoint name 到 URL 的映射，例如 {"default": "http://vm:8428/..."}。
    endpoint_urls: HashMap<String, Url>,

    /// 认证类型：bearer、basic 或 none；默认 bearer。
    #[serde(default)]
    auth_type: SinkAuthType,

    /// 保存 endpoint name 到 bearer token JSON map 的环境变量名。
    /// auth_type 为 "bearer" 时使用，保持默认兼容性。
    keys_env_var: String,

    /// 保存 endpoint name 到 basic auth credentials JSON map 的环境变量名。
    /// 格式：{"endpoint_name": "username:password", ...}；auth_type 为 "basic" 时使用。
    #[serde(default)]
    basic_auth_env_var: Option<String>,

    /// backend 类型：victoria_metrics 或 prometheus_remote_write；默认 victoria_metrics。
    #[serde(default)]
    backend_type: MetricsBackendType,
}

impl MetricsEndpoint {
    #[cfg(test)]
    fn default_for_test() -> Self {
        Self {
            endpoint_urls: HashMap::new(),
            auth_type: SinkAuthType::Bearer,
            keys_env_var: "".into(),
            basic_auth_env_var: None,
            backend_type: MetricsBackendType::VictoriaMetrics,
        }
    }

    fn make_client(&self) -> HashMap<String, MetricsIngestClient> {
        self.endpoint_urls
            .iter()
            .map(|(name, url)| {
                let auth_token = self.get_auth_token(name);
                let client = match self.backend_type {
                    MetricsBackendType::VictoriaMetrics => MetricsIngestClient::VictoriaMetrics(
                        victoria_metrics::VictoriaMetricsClient::new(url.clone(), auth_token),
                    ),
                    MetricsBackendType::PrometheusRemoteWrite => {
                        MetricsIngestClient::PrometheusRemoteWrite(
                            prometheus_remote_write::PrometheusRemoteWriteClient::new(
                                url.clone(),
                                auth_token,
                            ),
                        )
                    },
                };
                (name.clone(), client)
            })
            .collect()
    }

    /// 根据 auth_type 读取指定 endpoint 的认证信息。
    fn get_auth_token(&self, endpoint_name: &str) -> victoria_metrics::AuthToken {
        match self.auth_type {
            SinkAuthType::Bearer => {
                let secrets: HashMap<String, String> =
                    serde_json::from_str(&env::var(&self.keys_env_var).unwrap_or_else(|_| {
                        panic!(
                            "environment variable {} must be set for bearer auth",
                            self.keys_env_var
                        )
                    }))
                    .unwrap_or_else(|_| {
                        panic!(
                            "environment variable {} must be a JSON map of name to secret",
                            self.keys_env_var
                        )
                    });
                let secret = secrets.get(endpoint_name).unwrap_or_else(|| {
                    panic!(
                        "environment variable {} is missing secret for {}",
                        self.keys_env_var, endpoint_name
                    )
                });
                victoria_metrics::AuthToken::Bearer(secret.clone())
            },
            SinkAuthType::Basic => {
                let creds: HashMap<String, String> = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .and_then(|json_str| serde_json::from_str(&json_str).ok())
                    .expect("basic_auth_env_var must be set and contain valid JSON for basic auth");
                let cred = creds.get(endpoint_name).unwrap_or_else(|| {
                    panic!(
                        "basic_auth_env_var is missing credentials for {}",
                        endpoint_name
                    )
                });
                let parts: Vec<&str> = cred.splitn(2, ':').collect();
                if parts.len() == 2 {
                    victoria_metrics::AuthToken::Basic(parts[0].to_string(), parts[1].to_string())
                } else {
                    panic!(
                        "basic auth for {} must be in 'username:password' format",
                        endpoint_name
                    )
                }
            },
            SinkAuthType::None => victoria_metrics::AuthToken::None,
        }
    }
}

/// 不同数据源的 metrics endpoint 配置，仅用于节点 telemetry。
///
/// 每个 endpoint 可通过 `backend_type` 选择 victoria_metrics 或 prometheus_remote_write。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsEndpointsConfig {
    /// telemetry service 自身 metrics 的 endpoint，用于 self-monitoring。
    pub telemetry_service_metrics: MetricsEndpoint,

    /// known/trusted 节点（validator、allowlisted 节点）metrics endpoint。
    pub ingest_metrics: MetricsEndpoint,

    /// unknown/untrusted 节点 metrics endpoint。
    pub untrusted_ingest_metrics: MetricsEndpoint,
}

impl MetricsEndpointsConfig {
    #[cfg(test)]
    fn default_for_test() -> Self {
        Self {
            telemetry_service_metrics: MetricsEndpoint::default_for_test(),
            ingest_metrics: MetricsEndpoint::default_for_test(),
            untrusted_ingest_metrics: MetricsEndpoint::default_for_test(),
        }
    }
}

/// 日志 backend 类型。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogBackendType {
    #[default]
    Humio,
    Loki,
}

/// metrics backend 类型。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum MetricsBackendType {
    /// VictoriaMetrics，通过 /api/v1/import/prometheus 接收 text format（默认）。
    #[default]
    VictoriaMetrics,
    /// Prometheus Remote Write，通过 /api/v1/write 接收 protobuf+snappy。
    PrometheusRemoteWrite,
}

/// sink endpoint 认证类型。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum SinkAuthType {
    /// Bearer token 认证（默认）。
    #[default]
    Bearer,
    /// Basic authentication，格式为 username:password。
    Basic,
    /// 不使用认证。
    None,
}

/// 链上 allowlist 校验方法。
#[derive(Clone, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum OnChainAuthMethod {
    /// 使用 get_account_resource API，主要用于旧配置。
    Resource,
    /// 使用 view function API，推荐用于新配置。
    #[default]
    ViewFunction,
}

/// custom contract auth 默认 node type name。
fn default_node_type_name() -> String {
    "custom".to_string()
}

/// 基于链上 contract 的鉴权配置。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OnChainAuthConfig {
    /// contract 部署所在 Chain ID。
    /// 用于 cache key 和启动预热；未指定时默认 1（mainnet）。
    #[serde(default = "default_chain_id")]
    pub chain_id: u8,

    /// 鉴权方法：resource 或 view_function。
    #[serde(default)]
    pub method: OnChainAuthMethod,

    /// ViewFunction 方法下是完整 function path，例如 "0x123::module::get_members"。
    /// Resource 方法下是完整 resource path，例如 "0x123::module::ResourceName"。
    /// 支持 ${ENV_VAR} 语法做环境变量替换。
    pub resource_path: String,

    /// 传给 view function 的参数，仅 ViewFunction 方法使用。
    /// 每个参数按字符串原样传入，并支持 ${ENV_VAR} 替换。
    /// 示例：["0x1234...", "100"]。
    #[serde(default)]
    pub view_function_args: Vec<String>,

    /// response/resource 中 address 列表所在的 JSON path。
    /// 示例："providers"、"members"、"data.allowlist"、"[0].address"。
    pub address_list_field: String,

    /// 可选的链专属 REST API URL。
    /// 未提供时使用默认 URL 或 APTOS_REST_URL_CHAIN_<id> 环境变量。
    #[serde(default)]
    pub rest_api_url: Option<Url>,

    /// 鉴权成功客户端使用的自定义 node type name。
    /// 示例："ShelbyStorageProvider"、"CustomStorageNode"、"DataProvider"。
    /// 未指定时默认 "custom"。
    #[serde(default = "default_node_type_name")]
    pub node_type_name: String,
}

/// 默认 Chain ID（mainnet）。
fn default_chain_id() -> u8 {
    1
}

/// custom contract metrics sink 配置。
///
/// 同一个 MetricsSinkConfig 中的多个 endpoint 共享 backend_type。
/// 认证可配置为 bearer token、basic auth 或 none。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSinkConfig {
    /// sink name 到 endpoint URL 的映射。
    #[serde(alias = "endpoints")]
    pub endpoint_urls: HashMap<String, String>,

    /// 认证类型：bearer、basic 或 none；默认 bearer。
    #[serde(default)]
    pub auth_type: SinkAuthType,

    /// 保存 sink name 到 bearer token JSON map 的环境变量名。
    /// auth_type 为 "bearer" 时使用。
    #[serde(default, alias = "keys_env")]
    pub keys_env_var: Option<String>,

    /// 保存 sink name 到 basic auth credentials JSON map 的环境变量名。
    /// 格式：{"sink_name": "username:password", ...}；auth_type 为 "basic" 时使用。
    #[serde(default)]
    pub basic_auth_env_var: Option<String>,

    /// backend 类型：victoria_metrics 或 prometheus_remote_write；默认 victoria_metrics。
    #[serde(default)]
    pub backend_type: MetricsBackendType,
}

impl MetricsSinkConfig {
    /// 转换成 MetricsIngestClient 实例集合。
    pub fn make_clients(&self) -> HashMap<String, MetricsIngestClient> {
        self.endpoint_urls
            .iter()
            .map(|(name, url)| {
                let auth_token = self.get_auth_token(name);
                let parsed_url = Url::parse(url).expect("valid URL in metrics sink config");
                let client = match self.backend_type {
                    MetricsBackendType::VictoriaMetrics => MetricsIngestClient::VictoriaMetrics(
                        victoria_metrics::VictoriaMetricsClient::new(parsed_url, auth_token),
                    ),
                    MetricsBackendType::PrometheusRemoteWrite => {
                        MetricsIngestClient::PrometheusRemoteWrite(
                            prometheus_remote_write::PrometheusRemoteWriteClient::new(
                                parsed_url, auth_token,
                            ),
                        )
                    },
                };
                (name.clone(), client)
            })
            .collect()
    }

    /// 根据 auth_type 获取指定 sink 的认证信息。
    fn get_auth_token(&self, sink_name: &str) -> victoria_metrics::AuthToken {
        match self.auth_type {
            SinkAuthType::Bearer => {
                let keys: HashMap<String, String> = self
                    .keys_env_var
                    .as_ref()
                    .and_then(|env_var| std::env::var(env_var).ok())
                    .and_then(|json_str| serde_json::from_str(&json_str).ok())
                    .unwrap_or_default();
                keys.get(sink_name)
                    .map(|k| victoria_metrics::AuthToken::Bearer(k.clone()))
                    // 缺失 secret 时降级为 None，避免发送格式错误的 Authorization header。
                    .unwrap_or(victoria_metrics::AuthToken::None)
            },
            SinkAuthType::Basic => {
                let creds: HashMap<String, String> = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| std::env::var(env_var).ok())
                    .and_then(|json_str| serde_json::from_str(&json_str).ok())
                    .unwrap_or_default();
                creds
                    .get(sink_name)
                    .and_then(|cred| {
                        let parts: Vec<&str> = cred.splitn(2, ':').collect();
                        if parts.len() == 2 {
                            Some(victoria_metrics::AuthToken::Basic(
                                parts[0].to_string(),
                                parts[1].to_string(),
                            ))
                        } else {
                            None
                        }
                    })
                    // 缺失或格式错误时降级为 None，避免发送格式错误的 Authorization header。
                    .unwrap_or(victoria_metrics::AuthToken::None)
            },
            SinkAuthType::None => victoria_metrics::AuthToken::None,
        }
    }
}

/// custom contract log sink 配置。
///
/// 为保持配置一致性与 MetricsSinkConfig 对齐，但日志目前只支持单 endpoint。
/// 认证可配置为 bearer token、basic auth 或 none。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogSinkConfig {
    /// log ingestion endpoint URL。
    #[serde(alias = "endpoint")]
    pub endpoint_url: String,

    /// 认证类型：bearer、basic 或 none；默认 bearer。
    #[serde(default)]
    pub auth_type: SinkAuthType,

    /// 保存 bearer token 的环境变量名；auth_type 为 "bearer" 时使用。
    #[serde(default, alias = "key_env")]
    pub key_env_var: Option<String>,

    /// 保存 basic auth credentials 的环境变量名。
    /// 格式："username:password"；auth_type 为 "basic" 时使用。
    #[serde(default)]
    pub basic_auth_env_var: Option<String>,

    /// backend 类型：humio 或 loki；默认 humio。
    #[serde(default)]
    pub backend_type: LogBackendType,
}

impl LogSinkConfig {
    /// 转换成 LogIngestClient。
    pub fn make_client(&self) -> context::LogIngestClient {
        use crate::clients::{humio, loki};

        let parsed_url = Url::parse(&self.endpoint_url).expect("valid URL in log sink config");

        match self.backend_type {
            LogBackendType::Humio => {
                let auth = self.get_humio_auth();
                context::LogIngestClient::Humio(humio::IngestClient::with_auth(parsed_url, auth))
            },
            LogBackendType::Loki => {
                let auth = self.get_loki_auth();
                context::LogIngestClient::Loki(loki::LokiIngestClient::with_auth(parsed_url, auth))
            },
        }
    }

    /// 根据 auth_type 构造 Humio 认证配置。
    fn get_humio_auth(&self) -> humio::HumioAuth {
        use crate::clients::humio;

        match self.auth_type {
            SinkAuthType::Bearer | SinkAuthType::None => {
                let token = self
                    .key_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .unwrap_or_else(|| {
                        if matches!(self.auth_type, SinkAuthType::Bearer) {
                            panic!("key_env_var must be set for Humio with bearer auth")
                        }
                        "".to_string()
                    });
                humio::HumioAuth::Bearer(token)
            },
            SinkAuthType::Basic => {
                let creds = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .expect("basic_auth_env_var must be set for basic auth");
                humio::HumioAuth::from_basic_auth_string(&creds)
                    .expect("basic_auth_env_var must be in 'username:password' format")
            },
        }
    }

    /// 根据 auth_type 构造 Loki 认证配置。
    fn get_loki_auth(&self) -> loki::LokiAuth {
        use crate::clients::loki;

        match self.auth_type {
            SinkAuthType::None => loki::LokiAuth::None,
            SinkAuthType::Bearer => {
                let token = self
                    .key_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok());
                loki::LokiAuth::from_bearer_token(token)
            },
            SinkAuthType::Basic => {
                let creds = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .expect("basic_auth_env_var must be set for basic auth");
                loki::LokiAuth::from_basic_auth_string(&creds)
                    .expect("basic_auth_env_var must be in 'username:password' format")
            },
        }
    }
}

/// custom contract 配置，集中描述鉴权和所有数据 sinks。
///
/// sink 配置遵循统一模式：
/// - `metrics_sink`：单个 MetricsSinkConfig，用于向后兼容；
/// - `metrics_sinks`：MetricsSinkConfig 数组，用于多个 backend type；
/// - `logs_sink`：LogSinkConfig，单 endpoint 且可选 backend_type；
/// - `events_sink`：CustomEventConfig，写入 BigQuery。
///
/// 多个不同 backend type 的 metrics sinks（例如同时使用 victoria_metrics 和
/// prometheus_remote_write）应放在 `metrics_sinks` 数组中。`metrics_sink` 和
/// `metrics_sinks` 可同时使用，最终会合并。
///
/// ## Open Telemetry Mode（无 on_chain_auth）
///
/// 省略 `on_chain_auth` 时，`allow_unknown_nodes` 必须为 true。
/// 在该模式下，所有节点都视为 unknown/untrusted。签名验证仍然必需，节点必须证明
/// address 所有权，但不会进行链上 allowlist 校验。该模式适合无链上 registry 的社区节点采集。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomContractConfig {
    /// 该 custom contract 配置的唯一标识，用于路由、日志和 JWT contract_name。
    pub name: String,

    /// 可选的链上鉴权配置。
    /// 提供时节点需要通过链上 allowlist；省略时 `allow_unknown_nodes` 必须为 true，
    /// 且所有节点都视为 unknown。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub on_chain_auth: Option<OnChainAuthConfig>,

    /// 静态 allowlist，命中的 address 无需链上校验即可视为 trusted。
    /// 映射为 chain_id -> address set，适合已知 operator 但不希望引入链上读取开销的场景。
    ///
    /// trust 判定优先级：
    /// 1. 链上 allowlist（配置 `on_chain_auth` 时）→ trusted；
    /// 2. static allowlist → trusted；
    /// 3. `allow_unknown_nodes: true` → untrusted；
    /// 4. 其他情况 → rejected。
    ///
    /// 这允许通过配置授予 known address trusted 状态，使其 telemetry 进入 trusted sinks。
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub static_allowlist: HashMap<ChainId, HashSet<PeerId>>,

    /// 该 contract telemetry 使用的自定义 node type name。
    /// metrics label 中使用 `node_type={node_type_name}`。
    /// 未指定时优先使用 `on_chain_auth.node_type_name`，否则默认 "custom"。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_type_name: Option<String>,

    /// 是否允许 unknown/untrusted 节点通过该 custom contract endpoint 鉴权。
    /// 为 true 时，不在链上 allowlist 的节点仍可获得 NodeType::CustomUnknown JWT 并发送 telemetry。
    /// 数据会优先路由到 `untrusted_metrics_sinks` 和 `untrusted_logs_sink`。
    /// 默认 false，即只允许 allowlisted 节点鉴权。
    #[serde(default)]
    pub allow_unknown_nodes: bool,

    /// 单个 metrics sink，可选且用于向后兼容。
    /// 需要多个不同 backend type 时使用 `metrics_sinks` 数组。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_sink: Option<MetricsSinkConfig>,

    /// 多个 metrics sinks，可选。
    /// 需要不同 backend type（例如 victoria_metrics 和 prometheus_remote_write）时使用。
    /// 可与 `metrics_sink` 同时配置，最终合并。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_sinks: Option<Vec<MetricsSinkConfig>>,

    /// 该 custom contract 的 log sink，可选。
    /// 支持单 endpoint，并可选择 humio 或 loki backend。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub logs_sink: Option<LogSinkConfig>,

    /// 该 custom contract 的 BigQuery events sink，可选。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub events_sink: Option<CustomEventConfig>,

    // ========================================================================
    // Untrusted/Unknown 节点 sinks，仅 allow_unknown_nodes: true 时使用。
    // ========================================================================
    /// unknown/untrusted 节点 metrics sinks，可选。
    /// 当 `allow_unknown_nodes: true` 且节点未命中 allowlist 时使用。
    /// 未指定时 unknown 节点会 fallback 到常规 `metrics_sinks`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_metrics_sinks: Option<Vec<MetricsSinkConfig>>,

    /// unknown/untrusted 节点 log sink，可选。
    /// 当 `allow_unknown_nodes: true` 且节点未命中 allowlist 时使用。
    /// 未指定时 unknown 节点会 fallback 到常规 `logs_sink`。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_logs_sink: Option<LogSinkConfig>,

    /// untrusted 节点 metrics ingest 的 per-contract rate limit，可选。
    /// 指定后会覆盖该 contract 的全局 `unknown_metrics_rate_limit` fallback。
    /// 只作用于 allowlist 校验未通过的节点（is_trusted: false）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_metrics_rate_limit: Option<UnknownTelemetryRateLimitConfig>,

    /// untrusted 节点 logs ingest 的 per-contract rate limit，可选。
    /// 指定后会覆盖该 contract 的全局 `unknown_logs_rate_limit` fallback。
    /// 只作用于 allowlist 校验未通过的节点（is_trusted: false）。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub untrusted_logs_rate_limit: Option<UnknownTelemetryRateLimitConfig>,

    // ========================================================================
    // Per-peer 配置，可选，用于细粒度标签和阻断。
    // ========================================================================
    /// per-peer identity 映射，可选，用于 metrics label。
    /// 映射为 chain_id -> peer_id -> identity/common name。
    /// 用来添加 `kubernetes_pod_name=peer_id:{identity}//{peer_id}`，
    /// 与标准 telemetry label 行为保持一致。未指定时使用 `kubernetes_pod_name=peer_id:{peer_id}`。
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub peer_identities: HashMap<ChainId, HashMap<PeerId, String>>,

    /// 该 contract 禁止 ingest 的 peer IDs，可选。
    /// 命中的 peer 会收到 403 Forbidden；作用于该 contract 的 metrics、logs 和 events endpoints。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blacklist_peers: Option<HashSet<PeerId>>,

    /// 附加到该 contract 所有 telemetry 的额外 labels。
    /// 映射为 label name 到 label value，例如 chain_name: "testnet"。
    /// 会追加到 metrics extra_labels、log tags 和 BigQuery event params。
    #[serde(default, skip_serializing_if = "HashMap::is_empty")]
    pub extra_labels: HashMap<String, String>,
}

impl CustomContractConfig {
    /// 校验 custom contract 配置。
    ///
    /// 配置无效时 panic，使服务启动失败，避免以错误信任边界接收 telemetry。
    pub fn validate(&self) {
        // 同时缺少 on_chain_auth 和 static_allowlist 时，必须显式允许 unknown 节点。
        let has_on_chain = self.on_chain_auth.is_some();
        let has_static = !self.static_allowlist.is_empty();
        if !has_on_chain && !has_static && !self.allow_unknown_nodes {
            panic!(
                "Custom contract '{}' has no on_chain_auth or static_allowlist configured but \
                 allow_unknown_nodes is false. When both allowlists are omitted, \
                 allow_unknown_nodes MUST be true (open telemetry mode).",
                self.name
            );
        }
    }

    /// 检查 address 是否在指定 chain 的 static allowlist 中。
    pub fn is_in_static_allowlist(&self, chain_id: &ChainId, address: &PeerId) -> bool {
        self.static_allowlist
            .get(chain_id)
            .map(|addrs| addrs.contains(address))
            .unwrap_or(false)
    }

    /// 获取该 contract 的有效 node type name。
    ///
    /// 优先级：1. 显式 node_type_name；2. on_chain_auth.node_type_name；3. "custom"。
    pub fn effective_node_type_name(&self) -> String {
        self.node_type_name
            .clone()
            .or_else(|| {
                self.on_chain_auth
                    .as_ref()
                    .map(|auth| auth.node_type_name.clone())
            })
            .unwrap_or_else(|| "custom".to_string())
    }

    /// 从 `metrics_sink` 和 `metrics_sinks` 两个字段合并所有 metrics clients。
    ///
    /// 这样既兼容旧的单 sink 配置，也支持多个 backend type。
    pub fn make_metrics_clients(&self) -> HashMap<String, MetricsIngestClient> {
        let mut clients = HashMap::new();

        // 先加入单数 metrics_sink，保持向后兼容。
        if let Some(ref sink) = self.metrics_sink {
            clients.extend(sink.make_clients());
        }

        // 再加入 metrics_sinks 数组中的 clients。
        if let Some(ref sinks) = self.metrics_sinks {
            for sink in sinks {
                clients.extend(sink.make_clients());
            }
        }

        clients
    }

    /// 获取 untrusted/unknown 节点使用的 metrics clients。
    ///
    /// 未配置 untrusted sinks 时 fallback 到常规 metrics clients。
    pub fn make_untrusted_metrics_clients(&self) -> HashMap<String, MetricsIngestClient> {
        // 配置了 untrusted sinks 时优先使用它们。
        if let Some(ref sinks) = self.untrusted_metrics_sinks {
            let mut clients = HashMap::new();
            for sink in sinks {
                clients.extend(sink.make_clients());
            }
            if !clients.is_empty() {
                return clients;
            }
        }

        // 未配置或为空时回退到常规 metrics clients。
        self.make_metrics_clients()
    }
}

impl OnChainAuthConfig {
    /// 解析字符串中的环境变量，语法为 ${ENV_VAR}。
    ///
    /// 注意：只替换原始字符串中出现的 pattern。若某个环境变量的值里再次包含 ${VAR}，
    /// 不会递归替换。这样可以避免自引用（FOO=abc${FOO}def）或循环引用
    ///（FOO=${BAR}, BAR=${FOO}）导致无限循环。
    fn resolve_env_vars(input: &str) -> Result<String, String> {
        let mut resolved = input.to_string();
        let mut search_start = 0;

        // 查找并替换 ${ENV_VAR} pattern；每次替换后跳过替换值，避免递归展开。
        while let Some(rel_start) = resolved[search_start..].find("${") {
            let start = search_start + rel_start;
            if let Some(rel_end) = resolved[start..].find('}') {
                let end = start + rel_end;
                let env_var = &resolved[start + 2..end];
                let value = std::env::var(env_var)
                    .map_err(|_| format!("Environment variable {} not set", env_var))?;
                let value_len = value.len();
                resolved = format!("{}{}{}", &resolved[..start], value, &resolved[end + 1..]);
                // 从替换值之后继续搜索，避免展开替换值内部的 ${...}。
                search_start = start + value_len;
            } else {
                return Err("Malformed environment variable substitution".to_string());
            }
        }

        Ok(resolved)
    }

    /// 解析 resource path 中的环境变量。
    pub fn resolve_resource_path(&self) -> Result<String, String> {
        Self::resolve_env_vars(&self.resource_path)
    }

    /// 解析 view function arguments 中的环境变量。
    pub fn resolve_view_function_args(&self) -> Result<Vec<String>, String> {
        self.view_function_args
            .iter()
            .map(|arg| Self::resolve_env_vars(arg))
            .collect()
    }
}

/// 主 telemetry service 的 log ingestion endpoint 配置。
///
/// 支持 bearer token、basic auth 或 none，通过 `auth_type` 选择。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogIngestEndpoint {
    /// log ingestion endpoint URL。
    pub endpoint_url: Url,

    /// 认证类型：bearer、basic 或 none；默认 bearer。
    #[serde(default)]
    pub auth_type: SinkAuthType,

    /// 保存 bearer token 的环境变量名。
    /// auth_type 为 "bearer" 时使用；Loki backend 可在无 auth 时运行。
    pub key_env_var: String,

    /// 保存 basic auth credentials 的环境变量名。
    /// 格式："username:password"；auth_type 为 "basic" 时使用。
    #[serde(default)]
    pub basic_auth_env_var: Option<String>,

    /// backend 类型：humio 或 loki；为向后兼容默认 humio。
    #[serde(default)]
    pub backend_type: LogBackendType,
}

impl LogIngestEndpoint {
    #[cfg(test)]
    fn default_for_test() -> Self {
        Self {
            endpoint_url: Url::parse("test://test").unwrap(),
            auth_type: SinkAuthType::Bearer,
            key_env_var: "".into(),
            basic_auth_env_var: None,
            backend_type: LogBackendType::Humio,
        }
    }

    fn make_client(&self) -> context::LogIngestClient {
        match self.backend_type {
            LogBackendType::Humio => {
                let auth = self.get_humio_auth();
                context::LogIngestClient::Humio(humio::IngestClient::with_auth(
                    self.endpoint_url.clone(),
                    auth,
                ))
            },
            LogBackendType::Loki => {
                let auth = self.get_loki_auth();
                context::LogIngestClient::Loki(loki::LokiIngestClient::with_auth(
                    self.endpoint_url.clone(),
                    auth,
                ))
            },
        }
    }

    /// 根据 auth_type 构造 Humio 认证配置。
    fn get_humio_auth(&self) -> humio::HumioAuth {
        match self.auth_type {
            SinkAuthType::Bearer | SinkAuthType::None => {
                let token = env::var(&self.key_env_var).unwrap_or_else(|_| {
                    if matches!(self.auth_type, SinkAuthType::Bearer)
                        && !self.key_env_var.is_empty()
                    {
                        panic!(
                            "environment variable {} must be set for Humio with bearer auth",
                            self.key_env_var
                        )
                    }
                    "".to_string()
                });
                humio::HumioAuth::Bearer(token)
            },
            SinkAuthType::Basic => {
                let creds = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .expect("basic_auth_env_var must be set for basic auth");
                humio::HumioAuth::from_basic_auth_string(&creds)
                    .expect("basic_auth_env_var must be in 'username:password' format")
            },
        }
    }

    /// 根据 auth_type 构造 Loki 认证配置。
    fn get_loki_auth(&self) -> loki::LokiAuth {
        match self.auth_type {
            SinkAuthType::None => loki::LokiAuth::None,
            SinkAuthType::Bearer => {
                let token = env::var(&self.key_env_var).ok();
                loki::LokiAuth::from_bearer_token(token)
            },
            SinkAuthType::Basic => {
                let creds = self
                    .basic_auth_env_var
                    .as_ref()
                    .and_then(|env_var| env::var(env_var).ok())
                    .expect("basic_auth_env_var must be set for basic auth");
                loki::LokiAuth::from_basic_auth_string(&creds)
                    .expect("basic_auth_env_var must be in 'username:password' format")
            },
        }
    }
}

/// 不同来源的 log ingest 配置。
///
/// 每个 endpoint 可通过 `backend_type` 选择 humio 或 loki，便于在保持兼容的同时迁移日志 backend。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LogIngestConfig {
    /// known/trusted 节点（validator、allowlisted 节点等）的 log endpoint。
    pub known_logs_endpoint: LogIngestEndpoint,

    /// unknown/untrusted 节点的 log endpoint。
    pub unknown_logs_endpoint: LogIngestEndpoint,

    /// 禁止 log ingestion 的 peer IDs，可选。
    #[serde(default)]
    pub blacklist_peers: Option<HashSet<PeerId>>,
}
impl LogIngestConfig {
    #[cfg(test)]
    pub(crate) fn default_for_test() -> LogIngestConfig {
        Self {
            known_logs_endpoint: LogIngestEndpoint::default_for_test(),
            unknown_logs_endpoint: LogIngestEndpoint::default_for_test(),
            blacklist_peers: None,
        }
    }
}

/// telemetry service 主配置。
///
/// 配置字段遵循统一命名：
/// - 嵌套配置结构使用 `*_config` 后缀；
/// - `backend_type` 字段选择 backend（例如 victoria_metrics/prometheus、humio/loki）；
/// - 字段更名时使用 alias 保持向后兼容。
///
/// ## Custom-Contract-Only Mode
///
/// 只需要 custom contract telemetry、无需标准节点鉴权的部署，应设置
/// `custom_contract_configs`，并让标准鉴权字段保持默认：
/// - `trusted_full_node_addresses`：空，表示不拉取 validator set；
/// - `pfn_allowlist`：空，表示没有 public fullnode allowlist；
/// - `metrics_endpoints_config`：None，表示不启用标准 metrics ingest；
/// - `humio_ingest_config`：None，表示不启用标准 log ingest；
/// - `custom_event_config`：None，可选，仅 BigQuery events 使用。
///
/// 最小配置示例：
/// ```yaml
/// address: "0.0.0.0:8080"
/// custom_contract_configs:
///   - name: "my_provider"
///     allow_unknown_nodes: true
///     node_type_name: "MyProvider"
///     metrics_sinks:
///       - endpoint_urls: {vm: "http://metrics:8428/api/v1/import/prometheus"}
/// ```
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TelemetryServiceConfig {
    /// 服务绑定的 Socket address，例如 "0.0.0.0:8080"。
    pub address: SocketAddr,

    /// HTTPS TLS certificate path，可选。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_cert_path: Option<String>,

    /// HTTPS TLS key path，可选；设置 tls_cert_path 时必须提供。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_key_path: Option<String>,

    /// chain name 到 full node REST API URL 的映射，用于拉取 validator set。
    /// 标准节点鉴权需要该字段；custom-contract-only 模式可为空。
    #[serde(default)]
    pub trusted_full_node_addresses: HashMap<ChainCommonName, String>,

    /// peer/validator caches 刷新间隔，单位秒；默认 60 秒。
    #[serde(default = "default_update_interval")]
    pub update_interval: u64,

    /// Public full node allowlist：chain_id -> peer_id -> public_key。
    /// 标准节点鉴权需要该字段；custom-contract-only 模式可为空。
    #[serde(default)]
    pub pfn_allowlist: HashMap<ChainId, HashMap<PeerId, x25519::PublicKey>>,

    /// custom events 的 BigQuery 配置，可选。
    /// 标准 `/ingest/custom-event` endpoint 需要该字段；custom-contract-only 模式可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_event_config: Option<CustomEventConfig>,

    /// known/unknown 节点的 log ingestion 配置，可选。
    /// endpoint 可通过 `backend_type` 选择 humio 或 loki。
    /// 标准 `/ingest/logs` endpoint 需要该字段；custom-contract-only 模式可省略。
    /// 字段名保留为 `humio_ingest_config` 以向后兼容，新配置可使用 alias `log_ingest_config`。
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        alias = "log_ingest_config"
    )]
    pub humio_ingest_config: Option<LogIngestConfig>,

    /// chain_id -> peer_id -> environment name 的映射，用于 log routing。
    /// custom-contract-only 模式可为空。
    #[serde(default)]
    pub log_env_map: HashMap<ChainId, HashMap<PeerId, String>>,

    /// chain_id -> peer_id -> identity string 的映射，用于 peer identification。
    /// custom-contract-only 模式可为空。
    #[serde(default)]
    pub peer_identities: HashMap<ChainId, HashMap<PeerId, String>>,

    /// telemetry service、trusted nodes 和 untrusted nodes 的 metrics endpoints 配置，可选。
    /// 可通过 `backend_type` 选择 victoria_metrics 或 prometheus_remote_write。
    /// 标准 `/ingest/metrics` endpoint 需要该字段；custom-contract-only 模式可省略。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metrics_endpoints_config: Option<MetricsEndpointsConfig>,

    /// custom contract 配置列表，可选。
    /// 每个条目定义一种 custom contract client type 的鉴权和 data sinks。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_contract_configs: Vec<CustomContractConfig>,

    /// allowlist cache 刷新间隔，单位秒，可选。
    /// 控制后台多久重新拉取链上 allowlist 数据；默认 300 秒（5 分钟）。
    /// 测试可设置更低，例如 10 秒。
    #[serde(default = "default_allowlist_cache_ttl_secs")]
    pub allowlist_cache_ttl_secs: u64,

    /// unknown/untrusted 节点 metrics ingestion 的全局限流配置。
    /// 作用于标准 unknown 节点（UnknownValidator、UnknownFullNode）。
    /// 默认 100 requests/second，burst capacity 为 200。
    #[serde(default)]
    pub unknown_metrics_rate_limit: UnknownTelemetryRateLimitConfig,

    /// unknown/untrusted 节点 logs ingestion 的全局限流配置。
    /// 作用于标准 unknown 节点（Unknown、UnknownValidator、UnknownFullNode）。
    /// 默认 100 requests/second，burst capacity 为 200。
    #[serde(default)]
    pub unknown_logs_rate_limit: UnknownTelemetryRateLimitConfig,
}

fn default_update_interval() -> u64 {
    60 // 默认 60 秒。
}

fn default_allowlist_cache_ttl_secs() -> u64 {
    300 // 默认 5 分钟。
}

/// unknown/untrusted telemetry 的限流配置。
///
/// 控制 unknown/untrusted 节点在时间窗口内允许的请求数量。
/// 底层使用 token bucket 算法，允许短时间 burst，但不参与业务正确性判定。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct UnknownTelemetryRateLimitConfig {
    /// unknown/untrusted 节点每秒最大请求数。
    /// 设为 0 表示关闭限流并允许无限请求；默认 100 requests per second。
    #[serde(default = "default_unknown_rps")]
    pub requests_per_second: u32,

    /// burst capacity，即短时间突发可消费的最大 token 数。
    /// 允许短时超过持续速率；默认 200 requests，为每秒速率的 2 倍。
    #[serde(default = "default_unknown_burst")]
    pub burst_capacity: u32,

    /// 是否启用 unknown/untrusted 节点限流；默认 true。
    #[serde(default = "default_rate_limit_enabled")]
    pub enabled: bool,
}

fn default_unknown_rps() -> u32 {
    100 // 默认 100 requests per second。
}

fn default_unknown_burst() -> u32 {
    200 // 默认每秒速率的 2 倍。
}

fn default_rate_limit_enabled() -> bool {
    true
}

impl Default for UnknownTelemetryRateLimitConfig {
    fn default() -> Self {
        Self {
            requests_per_second: default_unknown_rps(),
            burst_capacity: default_unknown_burst(),
            enabled: default_rate_limit_enabled(),
        }
    }
}

impl TelemetryServiceConfig {
    pub fn load(path: PathBuf) -> Result<Self, anyhow::Error> {
        let mut file = File::open(&path).map_err(|e| {
            anyhow::anyhow!(
                "Unable to open file {}. Error: {}",
                path.to_str().unwrap(),
                e
            )
        })?;
        let mut contents = String::new();
        file.read_to_string(&mut contents).map_err(|e| {
            anyhow::anyhow!(
                "Unable to read file {}. Error: {}",
                path.to_str().unwrap(),
                e
            )
        })?;

        serde_yaml::from_str(&contents).map_err(|e| {
            anyhow::anyhow!(
                "Unable to read yaml {}. Error: {}",
                path.to_str().unwrap(),
                e
            )
        })
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomEventConfig {
    pub project_id: String,
    pub dataset_id: String,
    pub table_id: String,
}

#[test]
fn verify_tool() {
    use clap::CommandFactory;
    AptosTelemetryServiceArgs::command().debug_assert()
}

#[cfg(test)]
mod resolve_env_vars_tests {
    use super::OnChainAuthConfig;

    // SAFETY: 这些测试会修改进程环境变量，多线程上下文中天然不安全。
    // 测试应使用 --test-threads=1 运行，或确保变量名唯一以避免冲突。

    #[test]
    fn test_basic_substitution() {
        // SAFETY: 仅测试使用，并且变量名唯一。
        unsafe { std::env::set_var("TEST_VAR_BASIC", "hello") };
        let result = OnChainAuthConfig::resolve_env_vars("prefix_${TEST_VAR_BASIC}_suffix");
        assert_eq!(result.unwrap(), "prefix_hello_suffix");
        unsafe { std::env::remove_var("TEST_VAR_BASIC") };
    }

    #[test]
    fn test_multiple_substitutions() {
        // SAFETY: 仅测试使用，并且变量名唯一。
        unsafe { std::env::set_var("TEST_VAR_A", "aaa") };
        unsafe { std::env::set_var("TEST_VAR_B", "bbb") };
        let result = OnChainAuthConfig::resolve_env_vars("${TEST_VAR_A}_${TEST_VAR_B}");
        assert_eq!(result.unwrap(), "aaa_bbb");
        unsafe { std::env::remove_var("TEST_VAR_A") };
        unsafe { std::env::remove_var("TEST_VAR_B") };
    }

    #[test]
    fn test_self_referential_no_infinite_loop() {
        // 设置包含 ${VAR} pattern 的环境变量值，验证不会递归展开。
        // SAFETY: 仅测试使用，并且变量名唯一。
        unsafe { std::env::set_var("TEST_SELF_REF", "value_with_${TEST_SELF_REF}_inside") };
        let result = OnChainAuthConfig::resolve_env_vars("${TEST_SELF_REF}");
        // 内部 ${TEST_SELF_REF} 不应再被替换，从而避免无限循环。
        assert_eq!(result.unwrap(), "value_with_${TEST_SELF_REF}_inside");
        unsafe { std::env::remove_var("TEST_SELF_REF") };
    }

    #[test]
    fn test_cyclical_no_infinite_loop() {
        // 设置循环引用：FOO -> ${BAR}, BAR -> ${FOO}。
        // SAFETY: 仅测试使用，并且变量名唯一。
        unsafe { std::env::set_var("TEST_CYCLE_FOO", "${TEST_CYCLE_BAR}") };
        unsafe { std::env::set_var("TEST_CYCLE_BAR", "${TEST_CYCLE_FOO}") };
        let result = OnChainAuthConfig::resolve_env_vars("${TEST_CYCLE_FOO}");
        // 只应替换一次并停止，结果中的 ${TEST_CYCLE_BAR} 不应继续展开。
        assert_eq!(result.unwrap(), "${TEST_CYCLE_BAR}");
        unsafe { std::env::remove_var("TEST_CYCLE_FOO") };
        unsafe { std::env::remove_var("TEST_CYCLE_BAR") };
    }

    #[test]
    fn test_missing_env_var() {
        let result = OnChainAuthConfig::resolve_env_vars("${NONEXISTENT_VAR_12345}");
        assert!(result.is_err());
        assert!(result
            .unwrap_err()
            .contains("NONEXISTENT_VAR_12345 not set"));
    }

    #[test]
    fn test_malformed_pattern() {
        let result = OnChainAuthConfig::resolve_env_vars("${UNCLOSED");
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("Malformed"));
    }

    #[test]
    fn test_no_substitution_needed() {
        let result = OnChainAuthConfig::resolve_env_vars("plain_string");
        assert_eq!(result.unwrap(), "plain_string");
    }
}
