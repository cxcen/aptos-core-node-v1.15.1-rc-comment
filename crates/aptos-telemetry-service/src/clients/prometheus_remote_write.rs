// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Prometheus Remote Write 客户端。
//!
//! 该模块把 Prometheus text format 指标转换成 Remote Write protobuf，并使用 snappy 压缩后
//! 推送到 Prometheus-compatible backend。HTTP 非成功状态会返回给上层处理，本客户端不自行
//! 认定该批指标已持久化。
//!
//! ## 协议
//!
//! - Endpoint: `/api/v1/write`
//! - Content-Type: `application/x-protobuf`
//! - Content-Encoding: `snappy`
//! - Protocol version: `0.1.0`
//!
//! ## 参考
//!
//! - Spec: <https://prometheus.io/docs/specs/remote_write_spec/>
//! - Proto: <https://github.com/prometheus/prometheus/blob/main/prompb/remote.proto>
//!
//! ## 示例
//!
//! ```ignore
//! let client = PrometheusRemoteWriteClient::new(url, auth_token);
//!
//! // 解析 Prometheus text format 指标并通过 Remote Write 推送。
//! client.push_metrics(metrics_text, extra_labels).await?;
//! ```

pub use super::victoria_metrics::AuthToken;
use anyhow::{anyhow, Result};
use debug_ignore::DebugIgnore;
use flate2::read::GzDecoder;
use prost::Message;
use reqwest::Client as ReqwestClient;
use reqwest_middleware::{ClientBuilder, ClientWithMiddleware};
use reqwest_retry::{policies::ExponentialBackoff, RetryTransientMiddleware};
use snap::raw::Encoder as SnappyEncoder;
use std::io::Read;
use url::Url;
use warp::hyper::body::Bytes;

// ============================================================================
// Prometheus Remote Write protobuf 消息。
// ============================================================================
// 下列结构与 prometheus/prometheus 的 prompb/types.proto 和 prompb/remote.proto 对齐。

/// label name-value 对。
#[derive(Clone, PartialEq, Message)]
pub struct Label {
    #[prost(string, tag = "1")]
    pub name: String,
    #[prost(string, tag = "2")]
    pub value: String,
}

/// 单个 metric sample，包含 timestamp 和 value。
#[derive(Clone, PartialEq, Message)]
pub struct Sample {
    /// sample 数值。
    #[prost(double, tag = "1")]
    pub value: f64,
    /// Unix epoch 毫秒时间戳。
    #[prost(int64, tag = "2")]
    pub timestamp: i64,
}

/// time series，由 metric name、labels 和 samples 组成。
#[derive(Clone, PartialEq, Message)]
pub struct TimeSeries {
    /// labels，其中 `__name__` 保存 metric name。
    #[prost(message, repeated, tag = "1")]
    pub labels: Vec<Label>,
    /// 该 time series 的 samples。
    #[prost(message, repeated, tag = "2")]
    pub samples: Vec<Sample>,
}

/// 包含多个 time series 的 Remote Write 请求。
#[derive(Clone, PartialEq, Message)]
pub struct WriteRequest {
    #[prost(message, repeated, tag = "1")]
    pub timeseries: Vec<TimeSeries>,
}

// ============================================================================
// 与 prometheus-reqwest-remote-write crate 兼容的常量。
// ============================================================================

/// Remote Write 请求使用的 Content-Type header 值。
pub const CONTENT_TYPE: &str = "application/x-protobuf";

/// Remote Write version header 名。
pub const HEADER_NAME_REMOTE_WRITE_VERSION: &str = "X-Prometheus-Remote-Write-Version";

/// Remote Write protocol version 0.1.0。
pub const REMOTE_WRITE_VERSION_01: &str = "0.1.0";

/// 保存 metric name 的特殊 label 名。
pub const LABEL_NAME: &str = "__name__";

// ============================================================================
// Prometheus Remote Write 客户端。
// ============================================================================

/// Prometheus Remote Write protocol 客户端。
///
/// 发送前会先解析 Prometheus text format，再编码为 protobuf 并 snappy 压缩。
/// client 内部配置 3 次指数退避重试；上层仍需处理超时、非 2xx 和最终失败后的丢弃语义。
#[derive(Clone, Debug)]
pub struct PrometheusRemoteWriteClient {
    inner: DebugIgnore<ClientWithMiddleware>,
    base_url: Url,
    auth_token: AuthToken,
}

impl PrometheusRemoteWriteClient {
    /// 创建 Remote Write client。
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

    /// 判断 host 是否看起来是 self-hosted Prometheus。
    pub fn is_selfhosted_prometheus_client(&self) -> bool {
        self.base_url
            .host_str()
            .unwrap_or_default()
            .contains("prometheus")
    }

    /// 为了与 VictoriaMetrics client 接口一致保留的别名。
    pub fn is_selfhosted_vm_client(&self) -> bool {
        self.is_selfhosted_prometheus_client()
    }

    /// 使用 Prometheus Remote Write protocol 推送指标。
    ///
    /// 函数会按需 gzip 解压、解析 text format、添加 extra labels、protobuf 编码并 snappy 压缩。
    /// 解析失败会返回错误；单条 metric value 非数字时会跳过该行。
    ///
    /// `raw_metrics_body` 是 Prometheus text format；`encoding` 为 "gzip" 时先解压；
    /// `extra_labels` 使用 "name=value" 格式并附加到所有 time series。
    pub async fn post_prometheus_metrics(
        &self,
        raw_metrics_body: Bytes,
        extra_labels: Vec<String>,
        encoding: String,
    ) -> Result<reqwest::Response, anyhow::Error> {
        // content encoding 为 gzip 时先解压，否则按原始字节解析。
        let decompressed = if encoding == "gzip" {
            let mut decoder = GzDecoder::new(&raw_metrics_body[..]);
            let mut decompressed = Vec::new();
            decoder
                .read_to_end(&mut decompressed)
                .map_err(|e| anyhow!("gzip decompression failed: {}", e))?;
            decompressed
        } else {
            raw_metrics_body.to_vec()
        };

        // 将 Prometheus text format 解析为 WriteRequest。
        let text = std::str::from_utf8(&decompressed)
            .map_err(|e| anyhow!("invalid UTF-8 in metrics body: {}", e))?;

        tracing::debug!(
            "Remote Write: parsing {} bytes of text: {:?}",
            text.len(),
            text
        );

        let write_request = self.parse_prometheus_text(text, &extra_labels)?;

        // 记录即将发送的 time series，便于诊断 label 转换问题。
        tracing::debug!(
            "Remote Write: sending {} timeseries to {}",
            write_request.timeseries.len(),
            self.base_url
        );
        for ts in &write_request.timeseries {
            let labels: Vec<_> = ts
                .labels
                .iter()
                .map(|l| format!("{}={}", l.name, l.value))
                .collect();
            tracing::debug!("  TimeSeries labels: [{}]", labels.join(", "));
        }

        // 编码为 Remote Write protobuf。
        let mut proto_buf = Vec::with_capacity(write_request.encoded_len());
        write_request
            .encode(&mut proto_buf)
            .map_err(|e| anyhow!("protobuf encoding failed: {}", e))?;

        // Remote Write 要求 snappy 压缩。
        let mut snappy_encoder = SnappyEncoder::new();
        let compressed = snappy_encoder
            .compress_vec(&proto_buf)
            .map_err(|e| anyhow!("snappy compression failed: {}", e))?;

        // 直接使用 base_url；配置应包含完整 remote write endpoint path。
        let req = self.inner.0.post(self.base_url.as_str());
        let req = match &self.auth_token {
            AuthToken::None => req,
            AuthToken::Bearer(token) => req.bearer_auth(token.clone()),
            AuthToken::Basic(username, password) => {
                req.basic_auth(username.clone(), Some(password.clone()))
            },
        };

        req.header("Content-Type", CONTENT_TYPE)
            .header("Content-Encoding", "snappy")
            .header(HEADER_NAME_REMOTE_WRITE_VERSION, REMOTE_WRITE_VERSION_01)
            .body(compressed)
            .send()
            .await
            .map_err(|e| anyhow!("failed to post metrics: {}", e))
    }

    /// 将 Prometheus text format 指标解析为 WriteRequest。
    ///
    /// HELP/TYPE 等 `#` 开头行会被忽略，metric 行按 label set 聚合为 time series。
    /// extra labels 会追加到所有 time series。
    pub fn parse_prometheus_text(
        &self,
        text: &str,
        extra_labels: &[String],
    ) -> Result<WriteRequest> {
        let mut timeseries_map: std::collections::HashMap<String, TimeSeries> =
            std::collections::HashMap::new();

        let timestamp = chrono::Utc::now().timestamp_millis();

        // 解析 extra labels，格式为 "name=value"；格式不合法的条目直接忽略。
        let extra_label_pairs: Vec<(String, String)> = extra_labels
            .iter()
            .filter_map(|s| {
                let mut parts = s.splitn(2, '=');
                match (parts.next(), parts.next()) {
                    (Some(name), Some(value)) => Some((name.to_string(), value.to_string())),
                    _ => None,
                }
            })
            .collect();

        for line in text.lines() {
            let line = line.trim();

            // 跳过空行和 Prometheus 注释行。
            if line.is_empty() || line.starts_with('#') {
                continue;
            }

            // 解析 metric 行：metric_name{labels} value [timestamp] 或 metric_name value [timestamp]。
            if let Some((metric_part, value_part)) = Self::split_metric_line(line) {
                let (metric_name, labels) = Self::parse_metric_name_and_labels(metric_part);
                // value 部分可能带 timestamp；这里只取第一个数值，时间戳统一使用接收时刻。
                let value_str = value_part.split_whitespace().next().unwrap_or("");
                let value: f64 = match value_str.parse() {
                    Ok(v) => v,
                    Err(_) => continue, // 非数字 value 跳过该 metric 行。
                };

                // 构造 labels，包含 __name__ 和所有 extra labels。
                let mut all_labels = vec![Label {
                    name: LABEL_NAME.to_string(),
                    value: metric_name.clone(),
                }];
                all_labels.extend(labels);
                for (name, value) in &extra_label_pairs {
                    all_labels.push(Label {
                        name: name.clone(),
                        value: value.clone(),
                    });
                }

                // Prometheus Remote Write 要求 labels 按 name 排序。
                all_labels.sort_by(|a, b| a.name.cmp(&b.name));

                // 使用完整 label set 构造聚合 key。
                let key = all_labels
                    .iter()
                    .map(|l| format!("{}={}", l.name, l.value))
                    .collect::<Vec<_>>()
                    .join(",");

                // 相同 label set 追加到同一个 time series。
                let ts = timeseries_map.entry(key).or_insert_with(|| TimeSeries {
                    labels: all_labels,
                    samples: Vec::new(),
                });
                ts.samples.push(Sample { value, timestamp });
            }
        }

        Ok(WriteRequest {
            timeseries: timeseries_map.into_values().collect(),
        })
    }

    /// 将 metric 行拆成 metric 部分和 value 部分。
    fn split_metric_line(line: &str) -> Option<(&str, &str)> {
        // 带 labels 时 value 从最后一个 `}` 后开始。
        if let Some(brace_end) = line.rfind('}') {
            let rest = &line[brace_end + 1..];
            Some((&line[..=brace_end], rest))
        } else {
            // 无 labels 格式："metric_name value"。
            let mut parts = line.splitn(2, char::is_whitespace);
            match (parts.next(), parts.next()) {
                (Some(name), Some(value)) => Some((name, value)),
                _ => None,
            }
        }
    }

    /// 从 metric 部分解析 metric name 和 labels。
    fn parse_metric_name_and_labels(metric_part: &str) -> (String, Vec<Label>) {
        if let Some(brace_start) = metric_part.find('{') {
            let name = metric_part[..brace_start].to_string();
            let labels_str = &metric_part[brace_start + 1..metric_part.len() - 1];

            let labels = Self::parse_labels(labels_str);
            (name, labels)
        } else {
            (metric_part.trim().to_string(), Vec::new())
        }
    }

    /// 将 label 字符串解析为 Label 结构。
    ///
    /// 格式：name="value",name2="value2"。
    ///
    /// 支持 Prometheus text format label value 转义序列：
    /// - `\"` -> `"`  (escaped double quote)
    /// - `\\` -> `\`  (escaped backslash)
    /// - `\n` -> newline
    pub fn parse_labels(labels_str: &str) -> Vec<Label> {
        let mut labels = Vec::new();
        let mut remaining = labels_str;

        while !remaining.is_empty() {
            // 查找 name=。
            if let Some(eq_pos) = remaining.find('=') {
                let name = remaining[..eq_pos].trim().to_string();
                remaining = &remaining[eq_pos + 1..];

                // 查找带引号的 value。
                if remaining.starts_with('"') {
                    remaining = &remaining[1..];

                    // 查找结束引号，并处理内部转义。
                    if let Some((value, rest)) = Self::extract_quoted_value(remaining) {
                        labels.push(Label { name, value });
                        remaining = rest.trim_start_matches(',').trim();
                    } else {
                        break;
                    }
                } else {
                    break;
                }
            } else {
                break;
            }
        }

        labels
    }

    /// 从输入中抽取一个带引号的 value，并处理转义序列。
    ///
    /// 返回 `(unescaped_value, remaining_input_after_closing_quote)`。
    fn extract_quoted_value(input: &str) -> Option<(String, &str)> {
        let mut value = String::new();
        let mut chars = input.char_indices().peekable();

        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => {
                    // 找到未转义的结束引号。
                    return Some((value, &input[idx + 1..]));
                },
                '\\' => {
                    // 处理 Prometheus label value 的转义序列。
                    if let Some((_, next_ch)) = chars.next() {
                        match next_ch {
                            '"' => value.push('"'),   // \" -> "
                            '\\' => value.push('\\'), // \\ -> \
                            'n' => value.push('\n'),  // \n -> newline
                            _ => {
                                // 未知转义保留原始反斜杠和字符，避免静默改写 label value。
                                value.push('\\');
                                value.push(next_ch);
                            },
                        }
                    } else {
                        // 末尾反斜杠没有后续字符时按原样保留。
                        value.push('\\');
                    }
                },
                _ => value.push(ch),
            }
        }

        // 没有找到结束引号，表示该 label value 无法解析。
        None
    }

    pub fn base_url(&self) -> &Url {
        &self.base_url
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_prometheus_text_simple() {
        let client = PrometheusRemoteWriteClient::new(
            Url::parse("http://localhost:9090/").unwrap(),
            AuthToken::Bearer("test".to_string()),
        );

        let text = r#"
# HELP test_metric A test metric
# TYPE test_metric gauge
test_metric 42
test_metric_with_labels{label1="value1",label2="value2"} 123.45
"#;

        let result = client.parse_prometheus_text(text, &[]).unwrap();
        assert_eq!(result.timeseries.len(), 2);
    }

    #[test]
    fn test_parse_prometheus_text_with_extra_labels() {
        let client = PrometheusRemoteWriteClient::new(
            Url::parse("http://localhost:9090/").unwrap(),
            AuthToken::Bearer("test".to_string()),
        );

        let text = "test_metric 42";
        let extra_labels = vec!["peer_id=abc123".to_string(), "chain_id=1".to_string()];

        let result = client.parse_prometheus_text(text, &extra_labels).unwrap();
        assert_eq!(result.timeseries.len(), 1);

        let ts = &result.timeseries[0];
        // 应包含 __name__、chain_id、peer_id，且解析函数会按名称排序。
        assert!(ts.labels.iter().any(|l| l.name == LABEL_NAME));
        assert!(ts
            .labels
            .iter()
            .any(|l| l.name == "peer_id" && l.value == "abc123"));
        assert!(ts
            .labels
            .iter()
            .any(|l| l.name == "chain_id" && l.value == "1"));
    }

    #[test]
    fn test_parse_labels() {
        let labels =
            PrometheusRemoteWriteClient::parse_labels(r#"label1="value1",label2="value2""#);
        assert_eq!(labels.len(), 2);
        assert_eq!(labels[0].name, "label1");
        assert_eq!(labels[0].value, "value1");
        assert_eq!(labels[1].name, "label2");
        assert_eq!(labels[1].value, "value2");
    }

    #[test]
    fn test_parse_labels_with_escaped_quotes() {
        // Prometheus text format 使用 \" 表示 label value 中的引号。
        let labels =
            PrometheusRemoteWriteClient::parse_labels(r#"msg="value with \"quotes\" inside""#);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].name, "msg");
        // 解析结果应还原成包含普通引号的 value。
        assert_eq!(labels[0].value, r#"value with "quotes" inside"#);
    }

    #[test]
    fn test_parse_labels_with_escaped_backslash() {
        // Prometheus text format 使用 \\ 表示反斜杠。
        let labels = PrometheusRemoteWriteClient::parse_labels(r#"path="C:\\Users\\test""#);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].name, "path");
        assert_eq!(labels[0].value, r#"C:\Users\test"#);
    }

    #[test]
    fn test_parse_labels_with_escaped_newline() {
        // Prometheus text format 使用 \n 表示换行。
        let labels = PrometheusRemoteWriteClient::parse_labels(r#"msg="line1\nline2""#);
        assert_eq!(labels.len(), 1);
        assert_eq!(labels[0].name, "msg");
        assert_eq!(labels[0].value, "line1\nline2");
    }

    #[test]
    fn test_parse_labels_multiple_with_escapes() {
        let labels = PrometheusRemoteWriteClient::parse_labels(
            r#"label1="normal",label2="has \"quotes\"",label3="also normal""#,
        );
        assert_eq!(labels.len(), 3);
        assert_eq!(labels[0].name, "label1");
        assert_eq!(labels[0].value, "normal");
        assert_eq!(labels[1].name, "label2");
        assert_eq!(labels[1].value, r#"has "quotes""#);
        assert_eq!(labels[2].name, "label3");
        assert_eq!(labels[2].value, "also normal");
    }
}
