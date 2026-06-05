// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::server::utils::{CONTENT_TYPE_JSON, CONTENT_TYPE_TEXT};
use aptos_build_info::build_information;
use aptos_config::config::NodeConfig;
use hyper::{Body, StatusCode};

// 该 system information endpoint 禁用时显示的消息
pub const SYS_INFO_DISABLED_MESSAGE: &str =
    "This endpoint is disabled! Enable it in the node config at inspection_service.expose_system_information: true";

/// 处理新的 system information request
pub fn handle_system_information_request(node_config: NodeConfig) -> (StatusCode, Body, String) {
    // 仅当 endpoint 启用时返回 system information
    if node_config.inspection_service.expose_system_information {
        (
            StatusCode::OK,
            Body::from(get_system_information_json()),
            CONTENT_TYPE_JSON.into(),
        )
    } else {
        (
            StatusCode::FORBIDDEN,
            Body::from(SYS_INFO_DISABLED_MESSAGE),
            CONTENT_TYPE_TEXT.into(),
        )
    }
}

/// 返回包含 system information 的简单 JSON 格式字符串
fn get_system_information_json() -> String {
    // 获取 system 和 build information
    let mut system_information = aptos_telemetry::system_information::get_system_information();
    system_information.extend(build_information!());

    // 将 system information 作为 JSON string 返回
    match serde_json::to_string(&system_information) {
        Ok(system_information) => system_information,
        Err(error) => format!("Failed to get system information! Error: {}", error),
    }
}
