// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::errors::AptosTapErrorResponse;
use crate::endpoints::{AptosTapError, AptosTapErrorCode};
use poem::{IntoResponse, Response};

/// OpenAPI spec 声明错误响应都应是 `AptosTapError` JSON。业务代码产生的错误
/// 已经符合该格式，但 Poem 框架错误可能不是，因此这里在路由 catch-all 阶段
/// 统一转换框架错误，同时保留原始 HTTP status。
pub async fn convert_error(error: poem::Error) -> impl poem::IntoResponse {
    // 业务错误没有 source，而框架错误有 source；借此区分两类错误。
    let is_framework_error = error.has_source();
    if is_framework_error {
        // 先构造统一错误响应，再把状态码改回框架错误原本想返回的状态码。
        let mut response = build_error_response(error.to_string()).into_response();
        response.set_status(error.status());
        response
    } else {
        error.into_response()
    }
}

fn build_error_response(error_string: String) -> Response {
    AptosTapErrorResponse::from(AptosTapError::new_with_error_code(
        error_string,
        AptosTapErrorCode::WebFrameworkError,
    ))
    .into_response()
}
