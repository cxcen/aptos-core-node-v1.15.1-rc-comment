// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Loki 日志写入客户端。
//!
//! 客户端使用 Grafana Loki push API 发送日志，路径和请求格式遵循：
//! https://grafana.com/docs/loki/latest/api/#push-log-entries-to-loki 。
//! HTTP 非 2xx 响应不会在本层转换成错误，上层 ingest handler 负责判定该批日志是否失败。

use anyhow::anyhow;
use debug_ignore::DebugIgnore;
use reqwest::{Client as ReqwestClient, Url};
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Loki push API 请求体。
#[derive(Debug, Serialize, Deserialize)]
struct LokiPushRequest {
    streams: Vec<LokiStream>,
}

/// 带 label 集合的一条 Loki stream。
#[derive(Debug, Serialize, Deserialize)]
struct LokiStream {
    /// 该 stream 的 label 集合，例如 {"job": "aptos", "peer_id": "0x123"}。
    stream: HashMap<String, String>,
    /// 日志条目，格式为 [timestamp_ns, log_line]。
    values: Vec<[String; 2]>,
}

/// Loki 写入端点的认证配置。
#[derive(Clone, Debug)]
pub enum LokiAuth {
    /// 不添加 Authorization header。
    None,
    /// Bearer token 认证。
    Bearer(String),
    /// Basic authentication，保存 username/password。
    Basic(String, String),
}

impl LokiAuth {
    /// 从可选 bearer token 创建认证配置，保留旧配置兼容性。
    pub fn from_bearer_token(token: Option<String>) -> Self {
        match token {
            Some(t) if !t.is_empty() => LokiAuth::Bearer(t),
            _ => LokiAuth::None,
        }
    }

    /// 从 "username:password" 字符串解析 Basic authentication。
    pub fn from_basic_auth_string(creds: &str) -> Option<Self> {
        let parts: Vec<&str> = creds.splitn(2, ':').collect();
        if parts.len() == 2 {
            Some(LokiAuth::Basic(parts[0].to_string(), parts[1].to_string()))
        } else {
            None
        }
    }
}

#[derive(Clone, Debug)]
pub struct LokiIngestClient {
    inner: DebugIgnore<ClientWithMiddleware>,
    base_url: Url,
    auth: LokiAuth,
}

impl LokiIngestClient {
    /// 使用可选 bearer token 创建 Loki ingest client，保留旧配置兼容性。
    ///
    /// `base_url` 是 Loki base URL，例如 http://loki:3100；`auth_token` 为空时不认证。
    pub fn new(base_url: Url, auth_token: Option<String>) -> Self {
        Self::with_auth(base_url, LokiAuth::from_bearer_token(auth_token))
    }

    /// 使用自定义认证配置创建 Loki ingest client。
    ///
    /// 内部 HTTP client 带 3 次指数退避重试，只覆盖 reqwest_retry 认定的瞬时失败。
    /// 非 2xx 响应原样返回给上层，由调用方记录和丢弃失败批次。
    pub fn with_auth(base_url: Url, auth: LokiAuth) -> Self {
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

    /// 使用同一 label 集合写入一批日志消息。
    ///
    /// `messages` 中所有日志共享一个纳秒时间戳和同一 stream labels；该函数不做拆批。
    pub async fn ingest_logs(
        &self,
        messages: Vec<String>,
        labels: HashMap<String, String>,
    ) -> Result<reqwest::Response, anyhow::Error> {
        // Loki 要求时间戳为纳秒字符串。
        let now_ns = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|e| anyhow!("failed to get timestamp: {}", e))?
            .as_nanos()
            .to_string();

        // 转为 Loki values 格式：[[timestamp_ns, log_line], ...]。
        let values: Vec<[String; 2]> = messages
            .into_iter()
            .map(|msg| [now_ns.clone(), msg])
            .collect();

        let stream = LokiStream {
            stream: labels,
            values,
        };

        let request = LokiPushRequest {
            streams: vec![stream],
        };

        let json_body = serde_json::to_string(&request)
            .map_err(|e| anyhow!("unable to serialize json: {}", e))?;

        let req = self
            .inner
            .0
            .post(self.base_url.join("/loki/api/v1/push")?)
            .header("Content-Type", "application/json")
            .body(json_body);

        // 按认证配置添加 Authorization 信息。
        let req = match &self.auth {
            LokiAuth::None => req,
            LokiAuth::Bearer(token) => req.bearer_auth(token),
            LokiAuth::Basic(username, password) => req.basic_auth(username, Some(password)),
        };

        req.send()
            .await
            .map_err(|e| anyhow!("failed to post logs to Loki: {}", e))
    }

    /// 兼容 Humio UnstructuredLog 格式的写入入口。
    ///
    /// fields 和 tags 会合并为 Loki labels；字段基数过高会放大 Loki 索引成本，
    /// 因此调用方应控制传入字段集合。
    pub async fn ingest_unstructured_log(
        &self,
        unstructured_log: crate::types::humio::UnstructuredLog,
    ) -> Result<reqwest::Response, anyhow::Error> {
        // 将 Humio fields 和 tags 合并为 Loki label set。
        let mut labels = HashMap::new();

        // fields 全部作为 labels。
        for (key, value) in unstructured_log.fields {
            labels.insert(key, value);
        }

        // tags 全部作为 labels。
        for (key, value) in unstructured_log.tags {
            labels.insert(key, value);
        }

        // 未传入 job 时补一个默认 label，便于 Loki 查询。
        labels
            .entry("job".to_string())
            .or_insert_with(|| "aptos-telemetry".to_string());

        self.ingest_logs(unstructured_log.messages, labels).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_loki_request_format() {
        let mut labels = HashMap::new();
        labels.insert("peer_id".to_string(), "0x123".to_string());
        labels.insert("node_type".to_string(), "storage_provider".to_string());

        let stream = LokiStream {
            stream: labels,
            values: vec![
                ["1234567890000000000".to_string(), "log line 1".to_string()],
                ["1234567890000000001".to_string(), "log line 2".to_string()],
            ],
        };

        let request = LokiPushRequest {
            streams: vec![stream],
        };

        let json = serde_json::to_string_pretty(&request).unwrap();
        println!("Loki request format:\n{}", json);

        // 验证请求体能按 Loki push 格式序列化。
        assert!(json.contains("streams"));
        assert!(json.contains("peer_id"));
        assert!(json.contains("log line 1"));
    }
}
