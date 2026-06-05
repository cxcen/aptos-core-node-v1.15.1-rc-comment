// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::metrics::{HISTOGRAM, POST_BODY_BYTES, REQUEST_SOURCE_CLIENT, RESPONSE_STATUS};
use aptos_api_types::{TRACEPARENT, X_APTOS_CLIENT};
use aptos_logger::{
    debug, info,
    prelude::{sample, SampleRate},
    warn, Schema,
};
use once_cell::sync::Lazy;
use poem::{
    http::{header, Method},
    Endpoint, Request, Response, Result,
};
use poem_openapi::OperationId;
use regex::Regex;
use std::time::Duration;

const REQUEST_SOURCE_CLIENT_UNKNOWN: &str = "unknown";
static REQUEST_SOURCE_CLIENT_REGEX: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"aptos-[a-zA-Z\-]+/[0-9A-Za-z\.\-]+").unwrap());

/// 从 `traceparent` header 提取 `trace_id` 和 `span_id`。
///
/// `traceparent` 使用 W3C Trace Context 格式：
/// `version-trace_id-parent_id-trace_flags`，例如
/// `00-0af7651916cd43dd8448eb211c80319c-b7ad6b7169203331-01`。格式缺失或
/// 非法时生成本地 fallback ID，保证请求生命周期日志仍可关联。
fn extract_trace_context(request: &Request) -> (Option<String>, Option<String>) {
    // 优先使用客户端传入的 traceparent，便于跨网关/SDK 串联追踪。
    if let Some(traceparent) = request.headers().get(TRACEPARENT) {
        if let Ok(traceparent_str) = traceparent.to_str() {
            // W3C Trace Context 格式：version-trace_id-parent_id-trace_flags。
            let parts: Vec<&str> = traceparent_str.split('-').collect();
            if parts.len() == 4 && parts[1].len() == 32 && parts[2].len() == 16 {
                return (Some(parts[1].to_string()), Some(parts[2].to_string()));
            }
        }
    }

    // 没有 traceparent 或格式非法时，用时间戳生成 fallback ID。
    // 这只用于日志关联，不参与请求正确性或去重。
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let trace_id = format!("{:032x}", nanos);
    let span_id = format!("{:016x}", nanos & 0xFFFFFFFFFFFFFFFF);
    (Some(trace_id), Some(span_id))
}

/// 记录请求/响应日志并更新 API 指标。
///
/// 5xx 会以更高优先级采样记录，因为通常代表服务端错误；4xx 更多是接入层解析、
/// 校验或业务拒绝。这里观察到的是 REST 生命周期的 HTTP 结果，不代表交易最终
/// 执行、提交或上链结果。
pub async fn middleware_log<E: Endpoint>(next: E, request: Request) -> Result<Response> {
    let start = std::time::Instant::now();

    let (trace_id, span_id) = extract_trace_context(&request);

    let mut log = HttpRequestLog {
        remote_addr: request.remote_addr().as_socket_addr().cloned(),
        method: request.method().clone(),
        path: request.uri().path().to_string(),
        status: 0,
        referer: request
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        user_agent: request
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        aptos_client: request
            .headers()
            .get(X_APTOS_CLIENT)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        elapsed: Duration::from_secs(0),
        forwarded: request
            .headers()
            .get(header::FORWARDED)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        content_length: request
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        trace_id,
        span_id,
    };

    let response = next.get_response(request).await;

    let elapsed = start.elapsed();

    log.status = response.status().as_u16();
    log.elapsed = elapsed;

    if log.status >= 500 {
        sample!(SampleRate::Duration(Duration::from_secs(1)), warn!(log));
    } else if log.status >= 400 {
        sample!(SampleRate::Duration(Duration::from_secs(60)), info!(log));
    } else {
        sample!(SampleRate::Duration(Duration::from_secs(1)), debug!(log));
    }

    // 记录仅按状态码聚合的请求耗时。
    RESPONSE_STATUS
        .with_label_values(&[log.status.to_string().as_str()])
        .observe(elapsed.as_secs_f64());

    let operation_id = response
        .data::<OperationId>()
        .map(|operation_id| operation_id.0)
        .unwrap_or("operation_id_not_set");

    // 按 endpoint、method 和状态码记录请求耗时。
    HISTOGRAM
        .with_label_values(&[
            log.method.as_str(),
            operation_id,
            log.status.to_string().as_str(),
        ])
        .observe(elapsed.as_secs_f64());

    // 按 SDK/client 来源、endpoint 和状态码累计请求数。
    REQUEST_SOURCE_CLIENT
        .with_label_values(&[
            determine_request_source_client(&log.aptos_client),
            operation_id,
            log.status.to_string().as_str(),
        ])
        .inc();

    if log.method == Method::POST {
        if let Some(length) = log.content_length.and_then(|l| l.parse::<u32>().ok()) {
            POST_BODY_BYTES
                .with_label_values(&[operation_id, log.status.to_string().as_str()])
                .observe(length as f64);
        }
    }

    Ok(response)
}

// Aptos 客户端会通过 X_APTOS_CLIENT header 标识 SDK/工具来源。约定格式为
// <identifier>/<version>，其中 <identifier> 以 `aptos-` 开头。这里用 regex
// 抽取最后一个合法片段，避免把任意 header 内容写入指标 label。
fn determine_request_source_client(aptos_client: &Option<String>) -> &str {
    // header 缺失时无法判断请求来源，统一归类为 unknown。
    let aptos_client = match aptos_client {
        Some(aptos_client) => aptos_client,
        None => return REQUEST_SOURCE_CLIENT_UNKNOWN,
    };

    // 没有匹配时归类为 unknown；如果异常地出现多个匹配，使用最后一个合法片段。
    match REQUEST_SOURCE_CLIENT_REGEX.find_iter(aptos_client).last() {
        Some(capture) => capture.as_str(),
        None => REQUEST_SOURCE_CLIENT_UNKNOWN,
    }
}

// TODO: 研究如何像旧实现一样让部分字段以借用形式保存，减少分配。
/// HTTP 请求日志结构，记录一次 REST 请求生命周期中的接入信息和响应摘要。
#[derive(Schema)]
pub struct HttpRequestLog {
    #[schema(display)]
    remote_addr: Option<std::net::SocketAddr>,
    #[schema(display)]
    method: Method,
    path: String,
    pub status: u16,
    referer: Option<String>,
    user_agent: Option<String>,
    aptos_client: Option<String>,
    #[schema(debug)]
    pub elapsed: std::time::Duration,
    forwarded: Option<String>,
    content_length: Option<String>,
    trace_id: Option<String>,
    span_id: Option<String>,
}
