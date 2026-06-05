// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    context::{api_spawn_blocking, Context},
    generate_error_response, generate_success_response,
    response::{InternalError, ServiceUnavailableError},
    ApiTags,
};
use anyhow::Context as AnyhowContext;
use aptos_api_types::AptosErrorCode;
use aptos_config::config::NodeType;
use poem_openapi::{
    param::Query,
    payload::{Html, Json},
    Object, OpenApi,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ops::Sub,
    sync::Arc,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const OPEN_API_HTML: &str = include_str!("../doc/spec.html");

// 生成健康检查专用的成功/错误响应类型，状态码集合会反映到 OpenAPI spec。
generate_success_response!(HealthCheckResponse, (200, Ok));
generate_error_response!(HealthCheckError, (503, ServiceUnavailable), (500, Internal));
pub type HealthCheckResult<T> = poem::Result<HealthCheckResponse<T>, HealthCheckError>;

/// 基础 API，负责暴露 OpenAPI 页面、节点信息和轻量健康检查。
///
/// 这些接口只读取本节点当前可见的 ledger info 与本地配置，不参与交易提交或
/// 共识流程；健康检查成功只说明 REST 服务能读到足够新的本地 ledger 信息。
pub struct BasicApi {
    pub context: Arc<Context>,
}

/// 健康检查成功时返回的简单 JSON/BCS 载荷。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize, Object)]
pub struct HealthCheckSuccess {
    message: String,
}

impl HealthCheckSuccess {
    pub fn new() -> Self {
        Self {
            message: "aptos-node:ok".to_string(),
        }
    }
}

#[OpenApi]
impl BasicApi {
    /// 展示 OpenAPI explorer。
    ///
    /// 这是浏览器调试入口；机器可读 spec 仍可直接通过 `/spec.yaml` 和
    /// `/spec.json` 获取。
    #[oai(
        path = "/spec",
        method = "get",
        operation_id = "spec",
        tag = "ApiTags::General"
    )]
    async fn spec(&self) -> Html<String> {
        Html(OPEN_API_HTML.to_string())
    }

    /// 展示节点本地配置和身份相关的基础信息。
    #[oai(
        path = "/info",
        method = "get",
        operation_id = "info",
        tag = "ApiTags::General"
    )]
    async fn info(&self) -> Json<HashMap<String, serde_json::Value>> {
        let mut info = HashMap::new();

        // 写入链 ID 和节点类型，用于客户端判断请求目标是否是预期网络。
        info.insert(
            "chain_id".to_string(),
            serde_json::to_value(format!("{:?}", self.context.chain_id())).unwrap(),
        );
        let node_type = NodeType::extract_from_config(&self.context.node_config);
        info.insert(
            "node_type".to_string(),
            serde_json::to_value(node_type).unwrap(),
        );

        // 写入 state sync 配置，帮助区分启动同步和持续同步模式。
        info.insert(
            "bootstrapping_mode".to_string(),
            serde_json::to_value(
                self.context
                    .node_config
                    .state_sync
                    .state_sync_driver
                    .bootstrapping_mode,
            )
            .unwrap(),
        );
        info.insert(
            "continuous_syncing_mode".to_string(),
            serde_json::to_value(
                self.context
                    .node_config
                    .state_sync
                    .state_sync_driver
                    .continuous_syncing_mode,
            )
            .unwrap(),
        );

        // 写入 storage/indexer 相关配置，只反映本节点本地设置。
        info.insert(
            "new_storage_format".to_string(),
            serde_json::to_value(
                self.context
                    .node_config
                    .storage
                    .rocksdb_configs
                    .enable_storage_sharding,
            )
            .unwrap(),
        );
        info.insert(
            "internal_indexer_config".to_string(),
            serde_json::to_value(&self.context.node_config.indexer_db_config).unwrap(),
        );

        // 写入网络身份信息；这些字段来自配置，不代表当前 peer 连接状态。
        if let Some(validator_network) = &self.context.node_config.validator_network {
            info.insert(
                "validator_network_peer_id".to_string(),
                serde_json::to_value(validator_network.peer_id()).unwrap(),
            );
        }
        for fullnode_network in &self.context.node_config.full_node_networks {
            info.insert(
                format!("fullnode_network_peer_id_{}", fullnode_network.network_id),
                serde_json::to_value(fullnode_network.peer_id()).unwrap(),
            );
        }

        Json(info)
    }

    /// 检查基础节点健康状态。
    ///
    /// 默认只验证本节点可以读取最新 ledger info，然后返回 200。
    ///
    /// 如果提供 `duration_secs`，只有满足下面条件才返回 200：
    ///
    /// `server_latest_ledger_info_timestamp >= server_current_time_timestamp - duration_secs`
    #[oai(
        path = "/-/healthy",
        method = "get",
        operation_id = "healthy",
        tag = "ApiTags::General"
    )]
    async fn healthy(
        &self,
        accept_type: AcceptType,
        /// 节点允许落后当前时间的秒数阈值。
        ///
        /// 未提供时，只要能读取 ledger info 就认为健康。
        duration_secs: Query<Option<u32>>,
    ) -> HealthCheckResult<HealthCheckSuccess> {
        let context = self.context.clone();
        let ledger_info = api_spawn_blocking(move || context.get_latest_ledger_info()).await?;

        // 如果调用方给了阈值，就把 ledger timestamp 与本机时间比较；否则只做可读性检查。
        if let Some(max_skew) = duration_secs.0 {
            let ledger_timestamp = Duration::from_micros(ledger_info.timestamp());
            let skew_threshold = SystemTime::now()
                .sub(Duration::from_secs(max_skew as u64))
                .duration_since(UNIX_EPOCH)
                .context("Failed to determine absolute unix time based on given duration")
                .map_err(|err| {
                    HealthCheckError::internal_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &ledger_info,
                    )
                })?;

            if ledger_timestamp < skew_threshold {
                return Err(HealthCheckError::service_unavailable_with_code(
                    format!("The latest ledger info timestamp is {:?}, which is beyond the allowed skew ({}s).", ledger_timestamp, max_skew),
                    AptosErrorCode::HealthCheckFailed,
                    &ledger_info,
                ));
            }
        }
        HealthCheckResponse::try_from_rust_value((
            HealthCheckSuccess::new(),
            &ledger_info,
            HealthCheckResponseStatus::Ok,
            &accept_type,
        ))
    }
}
