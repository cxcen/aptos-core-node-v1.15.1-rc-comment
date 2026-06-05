// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::Result;
use reqwest::Url;
use std::collections::HashMap;

/// 简单的 metric value enum（用于表示不同 value 类型）
#[derive(Clone, Debug)]
pub enum MetricValue {
    I64(i64),
    F64(f64),
    I64orF64(i64, f64),
}

impl MetricValue {
    /// 将 value 转换为 i64
    pub fn to_i64(&self) -> Result<i64> {
        match self {
            MetricValue::I64(v) => Ok(*v),
            MetricValue::F64(v) => Err(anyhow::format_err!("Value not i64: {}", v)),
            MetricValue::I64orF64(v, _) => Ok(*v),
        }
    }

    /// 将 value 转换为 f64
    pub fn to_f64(&self) -> Result<f64> {
        match self {
            MetricValue::I64(v) => Err(anyhow::format_err!("Value not f64: {}", v)),
            MetricValue::F64(v) => Ok(*v),
            MetricValue::I64orF64(_, v) => Ok(*v),
        }
    }
}

/// 用于从 node 查询 metrics 的简单 inspection client
pub struct InspectionClient {
    client: reqwest::Client,
    url: Url,
}

impl InspectionClient {
    /// 从给定 url 创建新 client
    pub fn new(url: Url) -> Self {
        let client = reqwest::Client::new();
        Self { client, url }
    }

    /// 从 node 获取 i64 metric value
    pub async fn get_node_metric_i64<S: AsRef<str>>(&self, metric: S) -> Result<Option<i64>> {
        let node_metrics = self.get_forge_metrics().await?;
        node_metrics
            .get(metric.as_ref())
            .map_or(Ok(None), |v| v.to_i64().map(Some))
    }

    /// 读取给定 metric name 对应的所有 node metrics
    pub async fn get_node_metric_with_name(
        &self,
        metric_name: &str,
    ) -> Result<Option<HashMap<String, MetricValue>>> {
        let metrics = self.get_forge_metrics().await?;
        let search_string = format!("{}{{", metric_name);

        // 过滤掉不以 search string 开头的所有 metrics
        let result: HashMap<_, _> = metrics
            .iter()
            .filter_map(|(key, value)| {
                if key.starts_with(&search_string) {
                    Some((key.clone(), value.clone()))
                } else {
                    None
                }
            })
            .collect();

        // 如果结果为空则返回 None
        if result.is_empty() {
            Ok(None)
        } else {
            Ok(Some(result))
        }
    }

    /// 通过访问 forge_metrics endpoint 获取并返回所有 node metrics
    pub async fn get_forge_metrics(&self) -> Result<HashMap<String, MetricValue>> {
        let mut url = self.url.clone();
        url.set_path("forge_metrics");

        // 从 node 获取 metrics
        let response = self.client.get(url).send().await?;
        response
            .json::<HashMap<String, String>>()
            .await?
            .into_iter()
            .map(|(k, v)| match (v.parse::<i64>(), v.parse::<f64>()) {
                (Ok(v), Err(_)) => Ok((k, MetricValue::I64(v))),
                (Err(_), Ok(v)) => Ok((k, MetricValue::F64(v))),
                (Ok(iv), Ok(fv)) => Ok((k, MetricValue::I64orF64(iv, fv))),
                (Err(_), Err(_)) => Err(anyhow::format_err!(
                    "Failed to parse stat value to i64 or f64 {}: {}",
                    &k,
                    &v
                )),
            })
            .collect()
    }
}
