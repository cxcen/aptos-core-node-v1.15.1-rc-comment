// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    server::utils::CONTENT_TYPE_TEXT, CONFIGURATION_PATH, CONSENSUS_HEALTH_CHECK_PATH,
    FORGE_METRICS_PATH, IDENTITY_INFORMATION_PATH, JSON_METRICS_PATH, METRICS_PATH,
    PEER_INFORMATION_PATH, SYSTEM_INFORMATION_PATH,
};
use hyper::{Body, StatusCode};

/// 处理新的 index request
pub fn handle_index_request() -> (StatusCode, Body, String) {
    (
        StatusCode::OK,
        Body::from(get_index_response()),
        CONTENT_TYPE_TEXT.into(),
    )
}

/// 返回 index page 的 response。
/// 该 response 只列出欢迎消息和所有可用 endpoint。
fn get_index_response() -> String {
    let mut index_response: Vec<String> = Vec::new();

    // 添加可用 endpoint 列表
    index_response.push("Welcome to the Aptos Inspection Service!".into());
    index_response.push("The following endpoints are available:".into());
    index_response.push(format!("\t- {}", CONFIGURATION_PATH));
    index_response.push(format!("\t- {}", CONSENSUS_HEALTH_CHECK_PATH));
    index_response.push(format!("\t- {}", FORGE_METRICS_PATH));
    index_response.push(format!("\t- {}", IDENTITY_INFORMATION_PATH));
    index_response.push(format!("\t- {}", JSON_METRICS_PATH));
    index_response.push(format!("\t- {}", METRICS_PATH));
    index_response.push(format!("\t- {}", PEER_INFORMATION_PATH));
    index_response.push(format!("\t- {}", SYSTEM_INFORMATION_PATH));

    index_response.join("\n") // 使用换行符分隔每个 entry
}
