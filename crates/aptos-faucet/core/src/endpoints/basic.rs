// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::ApiTags;
use crate::funder::{Funder, FunderTrait};
use poem::http::StatusCode;
use poem_openapi::{
    payload::{Html, PlainText},
    OpenApi,
};
use std::sync::Arc;
use tokio::sync::Semaphore;

const OPEN_API_HTML: &str = include_str!("../../../doc/spec.html");

pub struct BasicApi {
    pub concurrent_requests_semaphore: Option<Arc<Semaphore>>,
    pub funder: Arc<Funder>,
}

#[OpenApi]
impl BasicApi {
    /// 展示 OpenAPI explorer。
    ///
    /// 提供可浏览 API 的 UI；也可直接请求 `/spec.yaml` 和 `/spec.json` 获取 spec。
    #[oai(
        path = "/spec",
        method = "get",
        operation_id = "spec",
        tag = "ApiTags::General"
    )]
    async fn spec(&self) -> Html<String> {
        Html(OPEN_API_HTML.to_string())
    }

    /// 检查 API 健康状态。
    ///
    /// 健康检查会同时看并发容量和 Funder 健康状态；任一不可用都会返回
    /// service unavailable。
    #[oai(
        path = "/",
        method = "get",
        operation_id = "root",
        tag = "ApiTags::General"
    )]
    async fn root(&self) -> poem::Result<PlainText<String>> {
        // 确认当前实例没有耗尽并发请求额度。
        if let Some(ref semaphore) = self.concurrent_requests_semaphore {
            if semaphore.available_permits() == 0 {
                return Err(poem::Error::from((
                    StatusCode::SERVICE_UNAVAILABLE,
                    anyhow::anyhow!("Server is overloaded"),
                )));
            }
        }

        // 确认 Funder 仍可处理请求。
        let funder_health = self.funder.is_healthy().await;
        if !funder_health.can_process_requests {
            return Err(poem::Error::from((
                StatusCode::SERVICE_UNAVAILABLE,
                anyhow::anyhow!(
                    "{}",
                    funder_health
                        .message
                        .unwrap_or_else(|| "Funder is unhealthy".to_string())
                ),
            )));
        }

        Ok(PlainText("tap:ok".to_string()))
    }
}
