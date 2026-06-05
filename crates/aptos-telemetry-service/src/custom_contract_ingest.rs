// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// custom contract 数据写入入口。
///
/// 模块接收已经通过 custom contract JWT 鉴权的客户端数据，并按 contract 配置写入独立 sinks。
/// 这些 sinks 与标准节点 telemetry 分离，避免 trusted/untrusted 或不同 contract 的数据混入。
use crate::{
    clients::humio::{PEER_ID_FIELD_NAME, PEER_ROLE_TAG_NAME},
    constants::MAX_DECOMPRESSED_LENGTH,
    context::Context,
    custom_contract_auth::with_custom_contract_auth,
    debug, error,
    errors::{CustomEventIngestError, LogIngestError, ServiceError, ServiceErrorCode},
    metrics::{record_custom_contract_error, CustomContractEndpoint, CustomContractErrorType},
    types::{
        common::EventIdentity, common::NodeType, humio::UnstructuredLog, telemetry::TelemetryDump,
    },
    warn,
};
use aptos_types::{chain_id::ChainId, PeerId};
use flate2::read::GzDecoder;
use gcp_bigquery_client::model::table_data_insert_all_request::TableDataInsertAllRequest;
use std::{
    collections::{HashMap, HashSet},
    io::Read,
};
use uuid::Uuid;
use warp::{filters::BoxedFilter, hyper::body::Bytes, reject, reply, Filter, Rejection, Reply};

/// custom contract metrics ingest HTTP 端点。
pub fn metrics_ingest(context: Context) -> BoxedFilter<(impl Reply,)> {
    warp::path!("custom-contract" / String / "ingest" / "metrics")
        .and(warp::post())
        .and(context.clone().filter())
        .and(with_custom_contract_auth(context.clone()))
        .and(warp::header::optional("content-encoding"))
        .and(warp::body::bytes())
        .and_then(handle_metrics_ingest)
        .boxed()
}

/// 处理 custom contract metrics ingest。
async fn handle_metrics_ingest(
    contract_name: String,
    context: Context,
    (jwt_contract_name, peer_id, chain_id, is_trusted): (String, PeerId, ChainId, bool),
    content_encoding: Option<String>,
    body: Bytes,
) -> Result<impl Reply, Rejection> {
    // JWT 必须由同一个 contract 签发，防止跨 contract token 复用。
    if jwt_contract_name != contract_name {
        error!(
            "contract name mismatch: JWT issued for '{}', request for '{}'",
            jwt_contract_name, contract_name
        );
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::MetricsIngest,
            CustomContractErrorType::TokenMismatch,
        );
        return Err(reject::custom(ServiceError::forbidden(
            ServiceErrorCode::CustomContractAuthError(
                format!(
                    "token issued for '{}' cannot be used for '{}'",
                    jwt_contract_name, contract_name
                ),
                chain_id,
            ),
        )));
    }

    // contract 维度 blacklist 优先于 trusted/untrusted sink 路由。
    if let Some(instance) = context.get_custom_contract(&contract_name) {
        if instance.is_peer_blacklisted(&peer_id) {
            debug!(
                "peer_id {} is blacklisted from custom contract '{}' metrics",
                peer_id, contract_name
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::MetricsIngest,
                CustomContractErrorType::NotInAllowlist,
            );
            return Err(reject::custom(ServiceError::forbidden(
                ServiceErrorCode::CustomContractAuthError(
                    format!("peer_id {} is blacklisted from this contract", peer_id),
                    chain_id,
                ),
            )));
        }
    }

    // untrusted metrics 先检查 per-contract limiter；没有专属 limiter 时回退到全局 metrics limiter。
    if !is_trusted {
        let contract_rate_limited = !context
            .contract_metrics_rate_limiters()
            .check_rate_limit(&contract_name)
            .await;

        // 没有 per-contract limiter 时才使用全局 limiter，避免重复扣 token。
        let use_global = !context
            .contract_metrics_rate_limiters()
            .has_limiter(&contract_name)
            .await;
        let global_rate_limited = use_global
            && !context
                .unknown_metrics_rate_limiter()
                .check_rate_limit()
                .await;

        if contract_rate_limited || global_rate_limited {
            debug!(
                "rate limit exceeded for untrusted custom contract '{}' metrics: peer_id={}",
                contract_name, peer_id
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::MetricsIngest,
                CustomContractErrorType::RateLimitExceeded,
            );
            return Err(reject::custom(ServiceError::too_many_requests(
                ServiceErrorCode::CustomContractAuthError(
                    "rate limit exceeded for untrusted telemetry".to_string(),
                    chain_id,
                ),
            )));
        }
    }

    debug!(
        "received custom contract '{}' metrics from peer_id: {}, chain_id: {}, is_trusted: {}, body length: {}",
        contract_name,
        peer_id,
        chain_id,
        is_trusted,
        body.len()
    );

    // 获取 custom contract 配置；缺失时说明路由配置与鉴权配置不一致。
    let instance = context.get_custom_contract(&contract_name).ok_or_else(|| {
        error!("custom contract '{}' not configured", contract_name);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::MetricsIngest,
            CustomContractErrorType::ContractNotConfigured,
        );
        reject::custom(ServiceError::internal(
            LogIngestError::IngestionError.into(),
        ))
    })?;

    // 根据 allowlist 结果选择 metrics sinks。unknown/untrusted 节点优先写入
    // untrusted_metrics_sinks；未配置时按 instance 的 fallback 规则使用常规 sinks。
    let metrics_clients = instance.get_metrics_clients(is_trusted);

    // 构造 VictoriaMetrics extra_label 格式：name=value，不加引号。
    // label 中包含 contract、node_type_name 和 trust_status，便于下游隔离查询。
    let node_type = &instance.node_type_name;
    let trust_label = if is_trusted { "trusted" } else { "untrusted" };

    // 构造与标准 telemetry 一致的 kubernetes_pod_name label：
    // - 配置 peer_identity 时为 "peer_id:{identity}//{peer_id_hex}"；
    // - 否则为 "peer_id:{peer_id_hex}"。
    let pod_name = if let Some(identity) = instance.get_peer_identity(&chain_id, &peer_id) {
        format!(
            "kubernetes_pod_name=peer_id:{}//{}",
            identity,
            peer_id.to_hex_literal()
        )
    } else {
        format!("kubernetes_pod_name=peer_id:{}", peer_id.to_hex_literal())
    };

    let mut extra_labels = vec![
        format!("peer_id={}", peer_id),
        format!("node_type={}", node_type),
        format!("contract_name={}", contract_name),
        format!("trust_status={}", trust_label),
        pod_name,
    ];
    extra_labels.extend(
        instance
            .extra_labels
            .iter()
            .map(|(k, v)| format!("{}={}", k, v)),
    );

    // 未声明 content-encoding 时按 identity 透传。
    let encoding = content_encoding.unwrap_or_else(|| "identity".to_string());

    // 将同一批 metrics best-effort 转发到该 contract 的所有 sinks。
    // 单个 sink 失败只记录 warn，不会让整个请求失败；失败 sink 的该批数据在本层丢弃。
    for (name, client) in metrics_clients {
        debug!(
            "forwarding custom contract '{}' metrics to {} sink '{}' (url: {})",
            contract_name,
            trust_label,
            name,
            client.base_url()
        );
        match client
            .post_prometheus_metrics(body.clone(), extra_labels.clone(), encoding.clone())
            .await
        {
            Ok(resp) => {
                let status = resp.status();
                if !status.is_success() {
                    let body = resp.text().await.unwrap_or_default();
                    warn!(
                        "metrics sink '{}' returned non-success status: {} body: '{}' for contract '{}'",
                        name, status, body, contract_name
                    );
                } else {
                    debug!(
                        "metrics sink '{}' returned success status: {} for contract '{}'",
                        name, status, contract_name
                    );
                }
            },
            Err(e) => {
                warn!("failed to forward metrics to sink '{}': {}", name, e);
            },
        }
    }

    Ok(reply::reply())
}

/// custom contract logs ingest HTTP 端点。
pub fn log_ingest(context: Context) -> BoxedFilter<(impl Reply,)> {
    warp::path!("custom-contract" / String / "ingest" / "logs")
        .and(warp::post())
        .and(context.clone().filter())
        .and(with_custom_contract_auth(context.clone()))
        .and(warp::header::optional("content-encoding"))
        .and(warp::body::bytes())
        .and_then(handle_log_ingest)
        .boxed()
}

/// 处理 custom contract logs ingest。
async fn handle_log_ingest(
    contract_name: String,
    context: Context,
    (jwt_contract_name, peer_id, chain_id, is_trusted): (String, PeerId, ChainId, bool),
    content_encoding: Option<String>,
    body: Bytes,
) -> Result<impl Reply, Rejection> {
    // JWT 必须由同一个 contract 签发，防止跨 contract token 复用。
    if jwt_contract_name != contract_name {
        error!(
            "contract name mismatch: JWT issued for '{}', request for '{}'",
            jwt_contract_name, contract_name
        );
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::LogsIngest,
            CustomContractErrorType::TokenMismatch,
        );
        return Err(reject::custom(ServiceError::forbidden(
            ServiceErrorCode::CustomContractAuthError(
                format!(
                    "token issued for '{}' cannot be used for '{}'",
                    jwt_contract_name, contract_name
                ),
                chain_id,
            ),
        )));
    }

    // contract 维度 blacklist 优先于 trusted/untrusted sink 路由。
    if let Some(instance) = context.get_custom_contract(&contract_name) {
        if instance.is_peer_blacklisted(&peer_id) {
            debug!(
                "peer_id {} is blacklisted from custom contract '{}' logs",
                peer_id, contract_name
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::LogsIngest,
                CustomContractErrorType::NotInAllowlist,
            );
            return Err(reject::custom(ServiceError::forbidden(
                ServiceErrorCode::CustomContractAuthError(
                    format!("peer_id {} is blacklisted from this contract", peer_id),
                    chain_id,
                ),
            )));
        }
    }

    // untrusted logs 先检查 per-contract limiter；没有专属 limiter 时回退到全局 logs limiter。
    if !is_trusted {
        let contract_rate_limited = !context
            .contract_logs_rate_limiters()
            .check_rate_limit(&contract_name)
            .await;

        let use_global = !context
            .contract_logs_rate_limiters()
            .has_limiter(&contract_name)
            .await;
        let global_rate_limited =
            use_global && !context.unknown_logs_rate_limiter().check_rate_limit().await;

        if contract_rate_limited || global_rate_limited {
            debug!(
                "rate limit exceeded for untrusted custom contract '{}' logs: peer_id={}",
                contract_name, peer_id
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::LogsIngest,
                CustomContractErrorType::RateLimitExceeded,
            );
            return Err(reject::custom(ServiceError::too_many_requests(
                ServiceErrorCode::CustomContractAuthError(
                    "rate limit exceeded for untrusted telemetry".to_string(),
                    chain_id,
                ),
            )));
        }
    }

    debug!(
        "received custom contract '{}' logs from peer_id: {}, chain_id: {}, is_trusted: {}, body length: {}",
        contract_name,
        peer_id,
        chain_id,
        is_trusted,
        body.len()
    );

    // gzip 编码时先解压，并限制解压后大小以防止 decompression bomb。
    let log_data = if content_encoding.as_deref() == Some("gzip") {
        let decoder = GzDecoder::new(&body[..]);
        // take 限制读取上限，超过部分不会进入内存。
        let mut limited_decoder = decoder.take(MAX_DECOMPRESSED_LENGTH as u64);
        let mut decompressed = Vec::new();
        limited_decoder
            .read_to_end(&mut decompressed)
            .map_err(|_| {
                record_custom_contract_error(
                    &contract_name,
                    CustomContractEndpoint::LogsIngest,
                    CustomContractErrorType::InvalidPayload,
                );
                reject::custom(ServiceError::bad_request(
                    LogIngestError::UnexpectedContentEncoding.into(),
                ))
            })?;
        decompressed
    } else {
        body.to_vec()
    };

    // 请求体必须是 JSON 字符串数组，每个元素是一条日志文本。
    let log_batch: Vec<String> = serde_json::from_slice(&log_data).map_err(|_| {
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::LogsIngest,
            CustomContractErrorType::InvalidPayload,
        );
        reject::custom(ServiceError::bad_request(
            LogIngestError::UnexpectedPayloadBody.into(),
        ))
    })?;

    debug!(
        "custom contract '{}' log batch size: {} from peer_id: {}, is_trusted: {}",
        contract_name,
        log_batch.len(),
        peer_id,
        is_trusted
    );

    // 获取 custom contract 配置；缺失时说明路由配置与鉴权配置不一致。
    let instance = context.get_custom_contract(&contract_name).ok_or_else(|| {
        error!("custom contract '{}' not configured", contract_name);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::LogsIngest,
            CustomContractErrorType::ContractNotConfigured,
        );
        reject::custom(ServiceError::internal(
            LogIngestError::IngestionError.into(),
        ))
    })?;

    // 根据 allowlist 结果选择 log sink。unknown/untrusted 节点优先写入
    // untrusted_logs_sink；未配置时按 instance 的 fallback 规则使用常规 sink。
    let log_client = instance.get_logs_client(is_trusted).ok_or_else(|| {
        debug!(
            "custom contract '{}' log client not configured",
            contract_name
        );
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::LogsIngest,
            CustomContractErrorType::IngestionFailed,
        );
        reject::custom(ServiceError::internal(
            LogIngestError::IngestionError.into(),
        ))
    })?;

    // 构造带 custom contract metadata 的 UnstructuredLog。
    let mut fields = HashMap::new();
    fields.insert(PEER_ID_FIELD_NAME.into(), peer_id.to_string());

    // 根据 trust 状态选择 Custom 或 CustomUnknown，供下游日志标签区分。
    let node_type = if is_trusted {
        NodeType::Custom(instance.node_type_name.clone())
    } else {
        NodeType::CustomUnknown(instance.node_type_name.clone())
    };

    let trust_label = if is_trusted { "trusted" } else { "untrusted" };

    let mut tags = HashMap::new();
    tags.insert(PEER_ROLE_TAG_NAME.into(), node_type.as_str());
    tags.insert("contract_name".into(), contract_name.clone());
    tags.insert("trust_status".into(), trust_label.into());
    for (key, value) in &instance.extra_labels {
        tags.insert(key.clone(), value.clone());
    }

    let unstructured_log = UnstructuredLog {
        fields,
        tags,
        messages: log_batch,
    };

    // 写入所选 sink；失败时该批日志不会在本层重试。
    log_client
        .ingest_unstructured_log(unstructured_log)
        .await
        .map_err(|e| {
            debug!(
                "failed to ingest custom contract '{}' logs: {}",
                contract_name, e
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::LogsIngest,
                CustomContractErrorType::IngestionFailed,
            );
            reject::custom(ServiceError::internal(
                LogIngestError::IngestionError.into(),
            ))
        })?;

    Ok(reply::reply())
}

/// custom contract custom event ingest HTTP 端点。
pub fn custom_event_ingest(context: Context) -> BoxedFilter<(impl Reply,)> {
    warp::path!("custom-contract" / String / "ingest" / "custom-event")
        .and(warp::post())
        .and(context.clone().filter())
        .and(with_custom_contract_auth(context.clone()))
        .and(warp::body::json())
        .and_then(handle_custom_event_ingest)
        .boxed()
}

/// 处理 custom contract custom event ingest。
async fn handle_custom_event_ingest(
    contract_name: String,
    context: Context,
    (jwt_contract_name, peer_id, chain_id, is_trusted): (String, PeerId, ChainId, bool),
    body: TelemetryDump,
) -> Result<impl Reply, Rejection> {
    // JWT 必须由同一个 contract 签发，防止跨 contract token 复用。
    if jwt_contract_name != contract_name {
        error!(
            "contract name mismatch: JWT issued for '{}', request for '{}'",
            jwt_contract_name, contract_name
        );
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::TokenMismatch,
        );
        return Err(reject::custom(ServiceError::forbidden(
            ServiceErrorCode::CustomContractAuthError(
                format!(
                    "token issued for '{}' cannot be used for '{}'",
                    jwt_contract_name, contract_name
                ),
                chain_id,
            ),
        )));
    }

    // contract 维度 blacklist 优先于 trusted/untrusted sink 路由。
    if let Some(instance) = context.get_custom_contract(&contract_name) {
        if instance.is_peer_blacklisted(&peer_id) {
            debug!(
                "peer_id {} is blacklisted from custom contract '{}' events",
                peer_id, contract_name
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::EventsIngest,
                CustomContractErrorType::NotInAllowlist,
            );
            return Err(reject::custom(ServiceError::forbidden(
                ServiceErrorCode::CustomContractAuthError(
                    format!("peer_id {} is blacklisted from this contract", peer_id),
                    chain_id,
                ),
            )));
        }
    }

    // custom event 按 logs 类流量限流：先检查 per-contract logs limiter，
    // 没有专属 limiter 时回退到全局 logs limiter。
    if !is_trusted {
        let contract_rate_limited = !context
            .contract_logs_rate_limiters()
            .check_rate_limit(&contract_name)
            .await;

        let use_global = !context
            .contract_logs_rate_limiters()
            .has_limiter(&contract_name)
            .await;
        let global_rate_limited =
            use_global && !context.unknown_logs_rate_limiter().check_rate_limit().await;

        if contract_rate_limited || global_rate_limited {
            debug!(
                "rate limit exceeded for untrusted custom contract '{}' events: peer_id={}",
                contract_name, peer_id
            );
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::EventsIngest,
                CustomContractErrorType::RateLimitExceeded,
            );
            return Err(reject::custom(ServiceError::too_many_requests(
                ServiceErrorCode::CustomContractAuthError(
                    "rate limit exceeded for untrusted telemetry".to_string(),
                    chain_id,
                ),
            )));
        }
    }

    debug!(
        "received custom contract '{}' custom event from peer_id: {}, chain_id: {}, is_trusted: {}, events: {}",
        contract_name,
        peer_id,
        chain_id,
        is_trusted,
        body.events.len()
    );

    // user_id 必须能解析为 peer_id，并与 JWT claims 中的 peer_id 一致。
    let body_peer_id = PeerId::from_hex_literal(&body.user_id).map_err(|_| {
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::InvalidPayload,
        );
        reject::custom(ServiceError::bad_request(
            CustomEventIngestError::InvalidEvent(body.user_id.clone(), peer_id).into(),
        ))
    })?;
    if body_peer_id != peer_id {
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::InvalidPayload,
        );
        return Err(reject::custom(ServiceError::bad_request(
            CustomEventIngestError::InvalidEvent(body.user_id.clone(), peer_id).into(),
        )));
    }

    // payload 至少要包含一个 event。
    if body.events.is_empty() {
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::InvalidPayload,
        );
        return Err(reject::custom(ServiceError::bad_request(
            CustomEventIngestError::EmptyPayload.into(),
        )));
    }

    // timestamp_micros 必须是可解析的 u64。
    let event_timestamp: u64 = body.timestamp_micros.parse().map_err(|_| {
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::InvalidPayload,
        );
        reject::custom(ServiceError::bad_request(
            CustomEventIngestError::InvalidTimestamp(body.timestamp_micros.clone()).into(),
        ))
    })?;

    // 获取 custom contract 配置；缺失时说明路由配置与鉴权配置不一致。
    let instance = context.get_custom_contract(&contract_name).ok_or_else(|| {
        error!("custom contract '{}' not configured", contract_name);
        record_custom_contract_error(
            &contract_name,
            CustomContractEndpoint::EventsIngest,
            CustomContractErrorType::ContractNotConfigured,
        );
        reject::custom(ServiceError::internal(
            CustomEventIngestError::EmptyPayload.into(),
        ))
    })?;

    // 获取该 custom contract 的 BigQuery client。
    // 当前 BigQuery events 尚未拆分 trusted/untrusted sinks，因此通过 trust_status 参数区分。
    if let Some(bq_client) = &instance.bigquery_client {
        use crate::types::telemetry::BigQueryRow;

        // 根据 trust 状态选择 Custom 或 CustomUnknown，写入 event identity。
        let node_type = if is_trusted {
            NodeType::Custom(instance.node_type_name.clone())
        } else {
            NodeType::CustomUnknown(instance.node_type_name.clone())
        };

        let trust_label = if is_trusted { "trusted" } else { "untrusted" };

        // 使用 JWT claims 中的 chain_id 构造 custom contract event identity。
        let event_identity = EventIdentity {
            peer_id,
            chain_id,
            role_type: node_type,
            epoch: 0,
            uuid: Uuid::new_v4(),
        };

        // 将 events 转成 BigQuery rows，并构造批量 insert request。
        let mut insert_request = TableDataInsertAllRequest::new();

        // 收集服务端保留 key。客户端同名参数会被丢弃，由服务端标签优先生效。
        let mut reserved_keys: HashSet<&str> = HashSet::from(["contract_name", "trust_status"]);
        for key in instance.extra_labels.keys() {
            reserved_keys.insert(key.as_str());
        }

        for event in body.events {
            // 添加客户端 event params，同时过滤与服务端标签冲突的 key。
            let mut event_params: Vec<serde_json::Value> = event
                .params
                .into_iter()
                .filter(|(key, _)| !reserved_keys.contains(key.as_str()))
                .map(|(key, value)| {
                    serde_json::json!({
                        "key": key,
                        "value": {"string_value": value}
                    })
                })
                .collect();
            // 追加服务端参数，这些参数在语义上优先于客户端输入。
            event_params.push(serde_json::json!({
                "key": "contract_name",
                "value": {"string_value": contract_name.clone()}
            }));
            event_params.push(serde_json::json!({
                "key": "trust_status",
                "value": {"string_value": trust_label}
            }));
            for (key, value) in &instance.extra_labels {
                event_params.push(serde_json::json!({
                    "key": key,
                    "value": {"string_value": value}
                }));
            }

            let row = BigQueryRow {
                event_identity: event_identity.clone(),
                event_name: event.name,
                event_timestamp,
                event_params,
            };

            insert_request.add_row(None, &row).map_err(|e| {
                error!("unable to create BigQuery row: {}", e);
                record_custom_contract_error(
                    &contract_name,
                    CustomContractEndpoint::EventsIngest,
                    CustomContractErrorType::IngestionFailed,
                );
                reject::custom(ServiceError::internal(
                    CustomEventIngestError::from(e).into(),
                ))
            })?;
        }

        // 批量写入 BigQuery；失败时整个 custom event ingest 返回错误。
        bq_client.insert_all(insert_request).await.map_err(|e| {
            error!("BigQuery insert failed: {}", e);
            record_custom_contract_error(
                &contract_name,
                CustomContractEndpoint::EventsIngest,
                CustomContractErrorType::IngestionFailed,
            );
            reject::custom(ServiceError::internal(
                CustomEventIngestError::from(e).into(),
            ))
        })?;
    }

    Ok(reply::reply())
}
