// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::server::utils::CONTENT_TYPE_TEXT;
use aptos_config::config::NodeConfig;
use hyper::{Body, StatusCode};

// 该 configuration endpoint 禁用时显示的消息
pub const CONFIGURATION_DISABLED_MESSAGE: &str =
    "This endpoint is disabled! Enable it in the node config at inspection_service.expose_configuration: true";

/// 处理新的 configuration request
pub fn handle_configuration_request(node_config: &NodeConfig) -> (StatusCode, Body, String) {
    // 仅当 endpoint 启用时返回 configuration
    let (status_code, body) = if node_config.inspection_service.expose_configuration {
        // 使用 debug formatting 格式化 configuration。
        // 这对防止 secret/private key 被序列化并泄漏很重要
        // （即所有 secret key 都标记为 SilentDisplay 和 SilentDebug）。
        let encoded_configuration = format!("{:?}", node_config);
        (StatusCode::OK, Body::from(encoded_configuration))
    } else {
        (
            StatusCode::FORBIDDEN,
            Body::from(CONFIGURATION_DISABLED_MESSAGE),
        )
    };

    (status_code, body, CONTENT_TYPE_TEXT.into())
}
