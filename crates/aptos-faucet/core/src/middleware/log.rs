// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::metrics::{HISTOGRAM, RESPONSE_STATUS};
use aptos_logger::{
    error, info,
    prelude::{sample, SampleRate},
    warn, Schema,
};
use poem::{
    http::header, web::RealIp, Endpoint, FromRequest, Request, RequestBody, Response, Result,
};
use poem_openapi::OperationId;
use std::{net::IpAddr, time::Duration};

/// 记录 HTTP 请求和响应，并按状态码与 operation ID 选择日志级别。该中间件
/// 同时更新请求延迟和状态码 metrics。核心逻辑放在 DropLogger 中，以覆盖
/// 客户端中途断开导致 future 被丢弃的场景。
pub async fn middleware_log<E: Endpoint>(next: E, request: Request) -> Result<Response> {
    let start = std::time::Instant::now();

    let source_ip = RealIp::from_request(&request, &mut RequestBody::default())
        .await
        .map(|ip| ip.0)
        .unwrap_or(None);

    let request_log = HttpRequestLog {
        source_ip,
        method: request.method().to_string(),
        path: request.uri().path().to_string(),
        referer: request
            .headers()
            .get(header::REFERER)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        user_agent: request
            .headers()
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
        forwarded: request
            .headers()
            .get(header::FORWARDED)
            .and_then(|v| v.to_str().ok().map(|v| v.to_string())),
    };

    let mut drop_logger = DropLogger::new(request_log);

    let response = next.get_response(request).await;

    let elapsed = start.elapsed();
    let response_status = response.status().as_u16();
    let operation_id = response
        .data::<OperationId>()
        .map(|operation_id| operation_id.0)
        .unwrap_or("operation_id_not_set");

    drop_logger.attach_response_log(HttpResponseLog {
        response_status,
        operation_id,
        elapsed,
    });

    Ok(response)
}

// TODO: 研究如何像旧实现一样让部分字段使用借用，减少分配。
/// HTTP 请求日志结构，保存请求入口侧可观察到的信息。
#[derive(Schema)]
pub struct HttpRequestLog {
    #[schema(display)]
    source_ip: Option<IpAddr>,
    method: String,
    path: String,
    referer: Option<String>,
    user_agent: Option<String>,
    forwarded: Option<String>,
}

#[derive(Schema)]
pub struct HttpResponseLog<'a> {
    operation_id: &'a str,
    response_status: u16,
    #[schema(debug)]
    elapsed: std::time::Duration,
}

#[derive(Schema)]
pub struct ProcessInfo {
    pod_name: Option<String>,
}

/// Poem 中客户端在请求中途断开时，handler future 会停止轮询并被 drop。为了
/// 仍然记录这类请求，日志输出放在 Drop 实现中；如果 drop 时还没有响应日志，
/// 就说明命中了客户端 hangup。
pub struct DropLogger<'a> {
    request_log: HttpRequestLog,
    response_log: Option<HttpResponseLog<'a>>,
}

impl<'a> DropLogger<'a> {
    pub fn new(request_log: HttpRequestLog) -> Self {
        Self {
            request_log,
            response_log: None,
        }
    }

    pub fn attach_response_log(&mut self, response_log: HttpResponseLog<'a>) {
        self.response_log = Some(response_log);
    }
}

impl Drop for DropLogger<'_> {
    fn drop(&mut self) {
        // 读取进程上下文信息，例如 k8s 环境下的 POD_NAME。
        let process_info = ProcessInfo {
            pod_name: std::env::var("POD_NAME").ok(),
        };

        match &self.response_log {
            Some(response_log) => {
                // 按状态码聚合请求延迟。
                RESPONSE_STATUS
                    .with_label_values(&[response_log.response_status.to_string().as_str()])
                    .observe(response_log.elapsed.as_secs_f64());

                // 按 method、operation_id 和状态码聚合请求延迟。
                HISTOGRAM
                    .with_label_values(&[
                        self.request_log.method.as_str(),
                        response_log.operation_id,
                        response_log.response_status.to_string().as_str(),
                    ])
                    .observe(response_log.elapsed.as_secs_f64());

                // 除 `/` 健康检查外暂不采样，完整记录请求；5xx 使用 error 级别。
                if response_log.operation_id == "root" {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(60)),
                        info!(self.request_log, *response_log, process_info)
                    );
                } else if response_log.response_status >= 500 {
                    error!(self.request_log, *response_log, process_info);
                } else {
                    info!(self.request_log, *response_log, process_info);
                }
            },
            None => {
                // 没有响应日志表示客户端在请求中途断开。
                warn!(self.request_log, process_info, destiny = "hangup");
            },
        }
    }
}
