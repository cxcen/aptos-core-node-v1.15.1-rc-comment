// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{anyhow, Result};
use debug_ignore::DebugIgnore;
use reqwest::{header::CONTENT_ENCODING, Client as ReqwestClient};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};
use url::Url;
use warp::hyper::body::Bytes;

#[derive(Clone, Debug)]
pub enum AuthToken {
    /// 不添加 Authorization header。
    None,
    /// Bearer token 认证。
    Bearer(String),
    /// Basic authentication，保存 username/password。
    Basic(String, String),
}

impl From<&String> for AuthToken {
    fn from(token: &String) -> Self {
        // TODO(ibalajiarun): 认证类型应从配置显式读取，目前用冒号数量兼容旧 token 格式。
        if token.split(':').count() == 2 {
            let mut parts = token.split(':');
            AuthToken::Basic(
                parts.next().unwrap().to_string(),
                parts.next().unwrap().to_string(),
            )
        } else {
            AuthToken::Bearer(token.to_string())
        }
    }
}

impl From<&str> for AuthToken {
    fn from(token: &str) -> Self {
        AuthToken::from(&token.to_string())
    }
}

/// 向 VictoriaMetrics endpoint 推送 Prometheus text format 指标的客户端。
///
/// HTTP client 带 3 次指数退避重试，只覆盖 reqwest_retry 认定的瞬时失败；
/// 非 2xx 响应会原样返回给调用方，由 ingest handler 统计、记录并决定是否丢弃该批指标。
#[derive(Clone, Debug)]
pub struct VictoriaMetricsClient {
    inner: DebugIgnore<ClientWithMiddleware>,
    base_url: Url,
    auth_token: AuthToken,
}

impl VictoriaMetricsClient {
    /// 创建 VictoriaMetrics client，`base_url` 应包含完整写入路径。
    pub fn new(base_url: Url, auth_token: AuthToken) -> Self {
        let retry_policy = ExponentialBackoff::builder().build_with_max_retries(3);
        let inner = ClientBuilder::new(ReqwestClient::new())
            .with(RetryTransientMiddleware::new_with_policy(retry_policy))
            .build();
        Self {
            inner: DebugIgnore(inner),
            base_url,
            auth_token,
        }
    }

    /// 判断该 endpoint 是否为 Aptos 自托管 VictoriaMetrics。
    pub fn is_selfhosted_vm_client(&self) -> bool {
        self.base_url
            .host_str()
            .unwrap_or_default()
            .contains("aptos-all.vm")
    }

    /// 推送原始 Prometheus text format 指标。
    ///
    /// `extra_labels` 通过 query 参数重复传入为 `extra_label=<name=value>`；
    /// body 和 Content-Encoding 由上层保留，客户端不解析指标内容。
    pub async fn post_prometheus_metrics(
        &self,
        raw_metrics_body: Bytes,
        extra_labels: Vec<String>,
        encoding: String,
    ) -> Result<reqwest::Response, anyhow::Error> {
        let labels: Vec<(String, String)> = extra_labels
            .iter()
            .map(|label| ("extra_label".into(), label.into()))
            .collect();

        // 直接使用 base_url；配置应包含完整 endpoint path。
        let req = self.inner.0.post(self.base_url.as_str());
        let req = match &self.auth_token {
            AuthToken::None => req,
            AuthToken::Bearer(token) => req.bearer_auth(token.clone()),
            AuthToken::Basic(username, password) => {
                req.basic_auth(username.clone(), Some(password.clone()))
            },
        };

        req.header(CONTENT_ENCODING, encoding)
            .query(&labels)
            .body(raw_metrics_body)
            .send()
            .await
            .map_err(|e| anyhow!("failed to post metrics: {}", e))
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }
}
