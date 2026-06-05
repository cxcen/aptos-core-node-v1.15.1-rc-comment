// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    allowlist_cache::AllowlistCache,
    challenge_cache::ChallengeCache,
    clients::{big_query::TableWriteClient, humio, prometheus_remote_write, victoria_metrics},
    peer_location::PeerLocation,
    rate_limiter::{ContractRateLimiters, GlobalRateLimiter},
    types::common::EpochedPeerStore,
    LogIngestConfig, MetricsEndpointsConfig, UnknownTelemetryRateLimitConfig,
};
use aptos_crypto::{noise, x25519};
use aptos_infallible::RwLock;
use aptos_types::{chain_id::ChainId, PeerId};
use jsonwebtoken::{Algorithm, DecodingKey, EncodingKey, TokenData, Validation};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    sync::Arc,
};
use warp::Filter;

/// metrics backend client，屏蔽 VictoriaMetrics 和 Prometheus Remote Write 的写入差异。
#[derive(Clone, Debug)]
pub enum MetricsIngestClient {
    /// VictoriaMetrics client，通过 /api/v1/import/prometheus 使用 text format。
    VictoriaMetrics(victoria_metrics::VictoriaMetricsClient),
    /// Prometheus Remote Write client，通过 /api/v1/write 使用 protobuf+snappy。
    PrometheusRemoteWrite(prometheus_remote_write::PrometheusRemoteWriteClient),
}

impl MetricsIngestClient {
    /// 将 Prometheus text-format metrics 写入后端。
    ///
    /// - VictoriaMetrics：直接发送 text format；
    /// - PrometheusRemoteWrite：解析 text 后转换成 protobuf+snappy。
    pub async fn post_prometheus_metrics(
        &self,
        raw_metrics_body: warp::hyper::body::Bytes,
        extra_labels: Vec<String>,
        encoding: String,
    ) -> Result<reqwest::Response, anyhow::Error> {
        match self {
            MetricsIngestClient::VictoriaMetrics(client) => {
                client
                    .post_prometheus_metrics(raw_metrics_body, extra_labels, encoding)
                    .await
            },
            MetricsIngestClient::PrometheusRemoteWrite(client) => {
                client
                    .post_prometheus_metrics(raw_metrics_body, extra_labels, encoding)
                    .await
            },
        }
    }

    /// 判断该 client 是否指向 self-hosted VM/Prometheus。
    pub fn is_selfhosted_vm_client(&self) -> bool {
        match self {
            MetricsIngestClient::VictoriaMetrics(client) => client.is_selfhosted_vm_client(),
            MetricsIngestClient::PrometheusRemoteWrite(client) => client.is_selfhosted_vm_client(),
        }
    }

    /// 返回用于日志和 metrics label 的 backend name。
    pub fn backend_name(&self) -> &'static str {
        match self {
            MetricsIngestClient::VictoriaMetrics(_) => "victoria_metrics",
            MetricsIngestClient::PrometheusRemoteWrite(_) => "prometheus_remote_write",
        }
    }

    /// 返回 client base URL，供日志和调试使用。
    pub fn base_url(&self) -> &url::Url {
        match self {
            MetricsIngestClient::VictoriaMetrics(client) => client.base_url(),
            MetricsIngestClient::PrometheusRemoteWrite(client) => client.base_url(),
        }
    }
}

/// 节点 telemetry 使用的 metrics client 分组。
///
/// 分组只决定观测数据写入哪个 backend，不影响节点共识或执行结果。
#[derive(Clone, Default)]
pub struct GroupedMetricsClients {
    /// 导出 telemetry service 自身 metrics 的 clients。
    pub telemetry_service_metrics_clients: HashMap<String, MetricsIngestClient>,
    /// 已鉴权 known/trusted 节点 metrics 的 clients。
    pub ingest_metrics_client: HashMap<String, MetricsIngestClient>,
    /// 已鉴权 unknown/untrusted 节点 metrics 的 clients。
    pub untrusted_ingest_metrics_clients: HashMap<String, MetricsIngestClient>,
}

impl GroupedMetricsClients {
    #[cfg(test)]
    pub fn new_empty() -> Self {
        Self {
            telemetry_service_metrics_clients: HashMap::new(),
            ingest_metrics_client: HashMap::new(),
            untrusted_ingest_metrics_clients: HashMap::new(),
        }
    }
}

impl From<MetricsEndpointsConfig> for GroupedMetricsClients {
    fn from(config: MetricsEndpointsConfig) -> GroupedMetricsClients {
        GroupedMetricsClients {
            telemetry_service_metrics_clients: config.telemetry_service_metrics.make_client(),
            ingest_metrics_client: config.ingest_metrics.make_client(),
            untrusted_ingest_metrics_clients: config.untrusted_ingest_metrics.make_client(),
        }
    }
}

/// 日志 backend client 类型。
#[derive(Clone, Debug)]
pub enum LogIngestClient {
    Humio(humio::IngestClient),
    Loki(crate::clients::loki::LokiIngestClient),
}

impl LogIngestClient {
    /// 写入 UnstructuredLog，适配 Humio 和 Loki。
    pub async fn ingest_unstructured_log(
        &self,
        log: crate::types::humio::UnstructuredLog,
    ) -> Result<reqwest::Response, anyhow::Error> {
        match self {
            LogIngestClient::Humio(client) => client.ingest_unstructured_log(log).await,
            LogIngestClient::Loki(client) => client.ingest_unstructured_log(log).await,
        }
    }
}

#[derive(Clone)]
pub struct LogIngestClients {
    pub known_logs_ingest_client: LogIngestClient,
    pub unknown_logs_ingest_client: LogIngestClient,
    pub blacklist: Option<HashSet<PeerId>>,
}

impl From<LogIngestConfig> for LogIngestClients {
    fn from(config: LogIngestConfig) -> Self {
        Self {
            known_logs_ingest_client: config.known_logs_endpoint.make_client(),
            unknown_logs_ingest_client: config.unknown_logs_endpoint.make_client(),
            blacklist: config.blacklist_peers,
        }
    }
}

#[derive(Clone, Default)]
pub struct PeerStoreTuple {
    validators: Arc<RwLock<EpochedPeerStore>>,
    validator_fullnodes: Arc<RwLock<EpochedPeerStore>>,
    public_fullnodes: HashMap<ChainId, HashMap<PeerId, x25519::PublicKey>>,
}

impl PeerStoreTuple {
    pub fn new(
        validators: Arc<RwLock<EpochedPeerStore>>,
        validator_fullnodes: Arc<RwLock<EpochedPeerStore>>,
        public_fullnodes: HashMap<ChainId, HashMap<PeerId, x25519::PublicKey>>,
    ) -> Self {
        Self {
            validators,
            validator_fullnodes,
            public_fullnodes,
        }
    }

    pub fn validators(&self) -> &Arc<RwLock<EpochedPeerStore>> {
        &self.validators
    }

    pub fn validator_fullnodes(&self) -> &Arc<RwLock<EpochedPeerStore>> {
        &self.validator_fullnodes
    }

    pub fn public_fullnodes(&self) -> &HashMap<ChainId, HashMap<PeerId, x25519::PublicKey>> {
        &self.public_fullnodes
    }
}

/// 单个 custom contract 的运行态配置和已构造 clients。
#[derive(Clone)]
pub struct CustomContractInstance {
    /// 链上鉴权配置，可选。
    /// 为 None 时进入 open telemetry mode，所有节点按 unknown 处理。
    pub config: Option<crate::OnChainAuthConfig>,
    /// 静态 allowlist，命中 address 无需链上验证即可视为 trusted。
    /// 映射为 chain_id -> address set。
    pub static_allowlist: HashMap<ChainId, HashSet<PeerId>>,
    /// 该 contract telemetry 的自定义 node type name，用于 `node_type={node_type_name}`。
    pub node_type_name: String,
    /// 是否允许 unknown/untrusted 节点通过该 contract 鉴权。
    pub allow_unknown_nodes: bool,
    /// trusted（allowlisted）节点使用的 metrics clients。
    pub metrics_clients: HashMap<String, MetricsIngestClient>,
    /// untrusted/unknown 节点使用的 metrics clients；为空时 fallback 到 metrics_clients。
    pub untrusted_metrics_clients: HashMap<String, MetricsIngestClient>,
    /// trusted（allowlisted）节点使用的 logs client。
    pub logs_client: Option<LogIngestClient>,
    /// untrusted/unknown 节点使用的 logs client；为 None 时 fallback 到 logs_client。
    pub untrusted_logs_client: Option<LogIngestClient>,
    pub bigquery_client: Option<TableWriteClient>,
    /// per-peer identity 映射，用于 metrics labeling。
    /// 映射为 chain_id -> peer_id -> identity/common name。
    pub peer_identities: HashMap<ChainId, HashMap<PeerId, String>>,
    /// 该 contract telemetry ingestion 的 peer blacklist，可选。
    pub blacklist_peers: Option<HashSet<PeerId>>,
    /// 附加到该 contract 所有 telemetry 的额外 labels。
    /// 映射为 label name -> label value，例如 chain_name -> "testnet"。
    pub extra_labels: HashMap<String, String>,
}

impl CustomContractInstance {
    /// 根据节点是否 trusted 选择 metrics clients。
    pub fn get_metrics_clients(&self, is_trusted: bool) -> &HashMap<String, MetricsIngestClient> {
        if is_trusted || self.untrusted_metrics_clients.is_empty() {
            &self.metrics_clients
        } else {
            &self.untrusted_metrics_clients
        }
    }

    /// 根据节点是否 trusted 选择 logs client。
    pub fn get_logs_client(&self, is_trusted: bool) -> Option<&LogIngestClient> {
        if is_trusted {
            self.logs_client.as_ref()
        } else {
            // 未配置 untrusted logs client 时回退到 trusted logs client。
            self.untrusted_logs_client
                .as_ref()
                .or(self.logs_client.as_ref())
        }
    }

    /// 获取指定 chain_id/peer_id 的 identity/common name。
    ///
    /// 未配置该 peer 时返回 None。
    pub fn get_peer_identity(&self, chain_id: &ChainId, peer_id: &PeerId) -> Option<&String> {
        self.peer_identities
            .get(chain_id)
            .and_then(|peers| peers.get(peer_id))
    }

    /// 检查 peer_id 是否被该 contract 禁止 telemetry ingestion。
    pub fn is_peer_blacklisted(&self, peer_id: &PeerId) -> bool {
        self.blacklist_peers
            .as_ref()
            .map(|bl| bl.contains(peer_id))
            .unwrap_or(false)
    }

    /// 检查 address 是否在指定 chain 的 static allowlist 中。
    ///
    /// 命中时无需链上验证即可授予 trusted 状态。
    pub fn is_in_static_allowlist(&self, chain_id: &ChainId, address: &PeerId) -> bool {
        self.static_allowlist
            .get(chain_id)
            .map(|addrs| addrs.contains(address))
            .unwrap_or(false)
    }
}

/// 所有 custom contract runtime 配置的容器。
#[derive(Clone, Default)]
pub struct CustomContractClients {
    /// custom contract name 到 runtime instance 的映射。
    pub instances: HashMap<String, CustomContractInstance>,
}

#[derive(Clone)]
pub struct ClientTuple {
    bigquery_client: Option<TableWriteClient>,
    victoria_metrics_clients: Option<GroupedMetricsClients>,
    log_ingest_clients: Option<LogIngestClients>,
    custom_contract_clients: Option<CustomContractClients>,
}

impl ClientTuple {
    pub(crate) fn new(
        bigquery_client: Option<TableWriteClient>,
        victoria_metrics_clients: Option<GroupedMetricsClients>,
        log_ingest_clients: Option<LogIngestClients>,
        custom_contract_clients: Option<CustomContractClients>,
    ) -> ClientTuple {
        Self {
            bigquery_client,
            victoria_metrics_clients,
            log_ingest_clients,
            custom_contract_clients,
        }
    }
}

#[derive(Clone)]
pub struct JsonWebTokenService {
    encoding_key: EncodingKey,
    decoding_key: DecodingKey,
}

impl JsonWebTokenService {
    pub fn from_base64_secret(secret: &str) -> Self {
        let encoding_key = jsonwebtoken::EncodingKey::from_base64_secret(secret)
            .expect("jsonwebtoken key should be in base64 format.");
        let decoding_key = jsonwebtoken::DecodingKey::from_base64_secret(secret)
            .expect("jsonwebtoken key should be in base64 format.");
        Self {
            encoding_key,
            decoding_key,
        }
    }

    pub fn encode<T: Serialize>(&self, claims: T) -> Result<String, jsonwebtoken::errors::Error> {
        let header = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS512);
        jsonwebtoken::encode(&header, &claims, &self.encoding_key)
    }

    pub fn decode<T: DeserializeOwned>(
        &self,
        token: &str,
    ) -> Result<TokenData<T>, jsonwebtoken::errors::Error> {
        jsonwebtoken::decode::<T>(
            token,
            &self.decoding_key,
            &Validation::new(Algorithm::HS512),
        )
    }
}

#[derive(Clone)]
pub struct Context {
    noise_config: Arc<noise::NoiseConfig>,
    peers: PeerStoreTuple,
    clients: ClientTuple,
    jwt_service: JsonWebTokenService,
    log_env_map: HashMap<ChainId, HashMap<PeerId, String>>,
    peer_identities: HashMap<ChainId, HashMap<PeerId, String>>,
    peer_locations: Arc<RwLock<HashMap<PeerId, PeerLocation>>>,
    allowlist_cache: AllowlistCache,
    challenge_cache: ChallengeCache,
    /// 标准 unknown/untrusted 节点 metrics 的全局限流器。
    unknown_metrics_rate_limiter: Arc<GlobalRateLimiter>,
    /// 标准 unknown/untrusted 节点 logs 的全局限流器。
    unknown_logs_rate_limiter: Arc<GlobalRateLimiter>,
    /// custom contract untrusted 节点 metrics 的 per-contract 限流器集合。
    contract_metrics_rate_limiters: Arc<ContractRateLimiters>,
    /// custom contract untrusted 节点 logs 的 per-contract 限流器集合。
    contract_logs_rate_limiters: Arc<ContractRateLimiters>,
}

impl Context {
    pub fn new(
        private_key: x25519::PrivateKey,
        peers: PeerStoreTuple,
        clients: ClientTuple,
        jwt_service: JsonWebTokenService,
        log_env_map: HashMap<ChainId, HashMap<PeerId, String>>,
        peer_identities: HashMap<ChainId, HashMap<PeerId, String>>,
        peer_locations: Arc<RwLock<HashMap<PeerId, PeerLocation>>>,
        unknown_metrics_rate_limit_config: UnknownTelemetryRateLimitConfig,
        unknown_logs_rate_limit_config: UnknownTelemetryRateLimitConfig,
        contract_metrics_rate_limiters: Arc<ContractRateLimiters>,
        contract_logs_rate_limiters: Arc<ContractRateLimiters>,
    ) -> Self {
        Self {
            noise_config: Arc::new(noise::NoiseConfig::new(private_key)),
            peers,
            clients,
            jwt_service,
            log_env_map,
            peer_identities,
            peer_locations,
            // allowlist cache 由后台 AllowlistCacheUpdater 刷新。
            allowlist_cache: AllowlistCache::new(),
            // challenge cache 使用 300 秒 TTL，与 challenge 模块默认值保持一致。
            challenge_cache: ChallengeCache::new(),
            unknown_metrics_rate_limiter: Arc::new(GlobalRateLimiter::new(
                unknown_metrics_rate_limit_config,
            )),
            unknown_logs_rate_limiter: Arc::new(GlobalRateLimiter::new(
                unknown_logs_rate_limit_config,
            )),
            contract_metrics_rate_limiters,
            contract_logs_rate_limiters,
        }
    }

    pub fn filter(self) -> impl Filter<Extract = (Context,), Error = Infallible> + Clone {
        warp::any().map(move || self.clone())
    }

    pub fn noise_config(&self) -> Arc<noise::NoiseConfig> {
        self.noise_config.clone()
    }

    pub fn peers(&self) -> &PeerStoreTuple {
        &self.peers
    }

    pub fn jwt_service(&self) -> &JsonWebTokenService {
        &self.jwt_service
    }

    /// 获取标准节点 metrics clients；custom-contract-only 模式下可能不存在。
    pub fn metrics_client(&self) -> Option<&GroupedMetricsClients> {
        self.clients.victoria_metrics_clients.as_ref()
    }

    #[cfg(test)]
    pub fn metrics_client_mut(&mut self) -> Option<&mut GroupedMetricsClients> {
        self.clients.victoria_metrics_clients.as_mut()
    }

    /// 获取标准节点 log ingest clients；custom-contract-only 模式下可能不存在。
    pub fn log_ingest_clients(&self) -> Option<&LogIngestClients> {
        self.clients.log_ingest_clients.as_ref()
    }

    pub(crate) fn bigquery_client(&self) -> Option<&TableWriteClient> {
        self.clients.bigquery_client.as_ref()
    }

    pub(crate) fn peer_identities(&self) -> &HashMap<ChainId, HashMap<PeerId, String>> {
        &self.peer_identities
    }

    pub(crate) fn peer_locations(&self) -> &Arc<RwLock<HashMap<PeerId, PeerLocation>>> {
        &self.peer_locations
    }

    pub fn chain_set(&self) -> HashSet<ChainId> {
        self.peers.validators.read().keys().cloned().collect()
    }

    pub fn log_env_map(&self) -> &HashMap<ChainId, HashMap<PeerId, String>> {
        &self.log_env_map
    }

    #[cfg(test)]
    pub fn log_env_map_mut(&mut self) -> &mut HashMap<ChainId, HashMap<PeerId, String>> {
        &mut self.log_env_map
    }

    /// 获取 custom contract clients；未配置时返回空容器。
    pub fn custom_contract_clients(&self) -> &CustomContractClients {
        self.clients
            .custom_contract_clients
            .as_ref()
            .unwrap_or_else(|| {
                // 未配置 custom contract 时返回静态空容器，避免调用方额外处理 Option。
                static EMPTY: once_cell::sync::Lazy<CustomContractClients> =
                    once_cell::sync::Lazy::new(CustomContractClients::default);
                &EMPTY
            })
    }

    /// 按 name 获取指定 custom contract instance。
    pub fn get_custom_contract(&self, name: &str) -> Option<&CustomContractInstance> {
        self.custom_contract_clients().instances.get(name)
    }

    /// 获取 allowlist cache。
    pub fn allowlist_cache(&self) -> &AllowlistCache {
        &self.allowlist_cache
    }

    /// 获取 custom contract authentication 使用的 challenge cache。
    pub fn challenge_cache(&self) -> &ChallengeCache {
        &self.challenge_cache
    }

    /// 获取标准 unknown/untrusted 节点 metrics 的全局限流器。
    pub fn unknown_metrics_rate_limiter(&self) -> &GlobalRateLimiter {
        &self.unknown_metrics_rate_limiter
    }

    /// 获取标准 unknown/untrusted 节点 logs 的全局限流器。
    pub fn unknown_logs_rate_limiter(&self) -> &GlobalRateLimiter {
        &self.unknown_logs_rate_limiter
    }

    /// 获取 custom contract untrusted 节点 metrics 的 per-contract 限流器集合。
    pub fn contract_metrics_rate_limiters(&self) -> &ContractRateLimiters {
        &self.contract_metrics_rate_limiters
    }

    /// 获取 custom contract untrusted 节点 logs 的 per-contract 限流器集合。
    pub fn contract_logs_rate_limiters(&self) -> &ContractRateLimiters {
        &self.contract_logs_rate_limiters
    }
}
