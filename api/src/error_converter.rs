// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_api_types::{mime_types::JSON, AptosError, AptosErrorCode};
use aptos_logger::error;
use poem::{
    http::header::{HeaderValue, CONTENT_TYPE},
    IntoResponse, Response,
};
use poem_openapi::payload::Json;
use std::any::Any;
// 这里识别 Poem framework error 的方式依赖 `source`，构造响应体也属于适配层
// workaround。这样做是为了把框架在路由、请求体大小、Content-Type 等接入阶段
// 产生的错误统一映射成 AptosError JSON，保持 REST API 对外错误格式一致。背景见：
// - https://github.com/poem-web/poem/issues/343

/// 将 Poem framework 产生的错误转换为 OpenAPI spec 承诺的 `AptosError` JSON。
///
/// API 自己返回的错误已经通过 `response` 模块带上 ledger header 和
/// `AptosErrorCode`；Poem 在解析 header、路由、请求体或 middleware 阶段抛出的
/// 错误不遵循这个格式。这里只做 HTTP 错误体规范化，不改变原始状态码，也不把
/// 业务拒绝伪装成执行结果。
pub async fn convert_error(error: poem::Error) -> impl poem::IntoResponse {
    // API 自己构造的错误没有 source，framework error 有 source。无法下钻为
    // framework error 时，说明它已经是本模块生成的 AptosError 响应，直接返回。
    let error_string = error.to_string();
    let is_framework_error = error.has_source();
    if is_framework_error {
        // 保留 framework 原本的状态码和 header，再替换 body。
        let mut response = error.into_response();
        // body 统一替换成 AptosError JSON，避免客户端收到非规范错误格式。
        response.set_body(build_error_response(error_string).take_body());
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(JSON));
        response
    } else {
        error.into_response()
    }
}

fn build_error_response(error_string: String) -> Response {
    Json(AptosError::new_with_error_code(
        error_string,
        AptosErrorCode::WebFrameworkError,
    ))
    .into_response()
}

pub fn panic_handler(err: Box<dyn Any + Send>) -> Response {
    error!("Panic captured: {:?}", err);
    build_panic_response("internal error".into())
}

fn build_panic_response(error_string: String) -> Response {
    Json(AptosError::new_with_error_code(
        error_string,
        AptosErrorCode::InternalError,
    ))
    .into_response()
}
