// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::types::humio::UnstructuredLog;
use anyhow::anyhow;
use debug_ignore::DebugIgnore;
use flate2::{write::GzEncoder, Compression};
use reqwest::{Client as ReqwestClient, Url};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};

pub const PEER_ID_FIELD_NAME: &str = "peer_id";
pub const EPOCH_FIELD_NAME: &str = "epoch";
pub const PEER_ROLE_TAG_NAME: &str = "peer_role";
pub const CHAIN_ID_TAG_NAME: &str = "chain_id";
pub const RUN_UUID_TAG_NAME: &str = "run_uuid";

/// Humio 写入端点的认证配置。
#[derive(Clone, Debug)]
pub enum HumioAuth {
    /// Bearer token 认证，Humio 默认路径使用该模式。
    Bearer(String),
    /// Basic authentication，保存 username/password。
    Basic(String, String),
}

impl HumioAuth {
    /// 从 "username:password" 字符串解析 Basic authentication。
    pub fn from_basic_auth_string(creds: &str) -> Option<Self> {
        let parts: Vec<&str> = creds.splitn(2, ':').collect();
        if parts.len() == 2 {
            Some(HumioAuth::Basic(parts[0].to_string(), parts[1].to_string()))
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct IngestClient {
    inner: DebugIgnore<ClientWithMiddleware>,
    base_url: Url,
    auth: HumioAuth,
}

impl IngestClient {
    /// 使用 bearer token 创建 Humio ingest client，保留旧配置兼容性。
    pub fn new(base_url: Url, auth_token: String) -> Self {
        Self::with_auth(base_url, HumioAuth::Bearer(auth_token))
    }

    /// 使用自定义认证配置创建 Humio ingest client。
    ///
    /// 内部 HTTP client 带 3 次指数退避重试，仅覆盖 reqwest_retry 认定的瞬时失败；
    /// 非 2xx 响应会原样返回给上层，由 log ingest handler 记录错误并决定是否丢弃该批日志。
    pub fn with_auth(base_url: Url, auth: HumioAuth) -> Self {
        let retry_policy = ExponentialBackoff::builder().build_with_max_retries(3);
        let inner = ClientBuilder::new(ReqwestClient::new())
            .with(RetryTransientMiddleware::new_with_policy(retry_policy))
            .build();
        Self {
            inner: DebugIgnore(inner),
            base_url,
            auth,
        }
    }

    pub async fn ingest_unstructured_log(
        &self,
        unstructured_log: UnstructuredLog,
    ) -> Result<reqwest::Response, anyhow::Error> {
        // Humio unstructured ingest 接收数组；这里每次只发送上层构造好的一个批次。
        let mut gzip_encoder = GzEncoder::new(Vec::new(), Compression::default());
        serde_json::to_writer(&mut gzip_encoder, &vec![unstructured_log])
            .map_err(|e| anyhow!("unable to serialize json: {}", e))?;
        let compressed_bytes = gzip_encoder.finish()?;

        let req = self
            .inner
            .0
            .post(self.base_url.join("api/v1/ingest/humio-unstructured")?)
            .header("Content-Encoding", "gzip")
            .body(compressed_bytes);

        // 根据配置添加 Authorization 信息；字段名和认证协议保持原文。
        let req = match &self.auth {
            HumioAuth::Bearer(token) => req.bearer_auth(token),
            HumioAuth::Basic(username, password) => req.basic_auth(username, Some(password)),
        };

        req.send()
            .await
            .map_err(|e| anyhow!("failed to post logs: {}", e))
    }
}
