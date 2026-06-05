// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils::CONTENT_TYPE_JSON;
use aptos_logger::error;
use prometheus::{
    proto::{LabelPair, Metric, MetricFamily, MetricType},
    Encoder, Result,
};
use std::{collections::HashMap, io::Write};

// 待办：确认是否真的需要所有 metric endpoint...

/// [`Encoder`](::Encoder) 的实现，将 `MetricFamily` proto message 转换为 `fbagent` json。
///
/// 此实现会把 metric{dimensions,...} -> value 转换为带 value 的扁平 string。
/// 例如，将 `"requests{method="GET", service="accounts"} -> 8` 转为
/// `requests.GET.account -> 8`。目前会忽略 timestamp（如果 metric 上设置了它）。
#[derive(Debug, Default)]
pub struct JsonEncoder;

impl Encoder for JsonEncoder {
    fn encode<W: Write>(&self, metric_families: &[MetricFamily], writer: &mut W) -> Result<()> {
        let mut encoded_metrics: HashMap<String, f64> = HashMap::new();

        // 遍历每个 metric family 并进行编码
        for metric_family in metric_families {
            let name = metric_family.get_name();
            let metric_type = metric_family.get_field_type();
            for metric in metric_family.get_metric() {
                match metric_type {
                    MetricType::COUNTER => {
                        encoded_metrics.insert(
                            flatten_metric_with_labels(name, metric),
                            metric.get_counter().get_value(),
                        );
                    },
                    MetricType::GAUGE => {
                        encoded_metrics.insert(
                            flatten_metric_with_labels(name, metric),
                            metric.get_gauge().get_value(),
                        );
                    },
                    MetricType::HISTOGRAM => {
                        // 写入 sum 和 count
                        let h = metric.get_histogram();
                        encoded_metrics.insert(
                            flatten_metric_with_labels(&format!("{}_count", name), metric),
                            h.get_sample_count() as f64,
                        );
                        encoded_metrics.insert(
                            flatten_metric_with_labels(&format!("{}_sum", name), metric),
                            h.get_sample_sum(),
                        );
                    },
                    _ => {
                        // 不执行任何操作（不支持）
                    },
                }
            }
        }

        // 将编码后的 metrics 写入 writer
        match serde_json::to_string(&encoded_metrics) {
            Ok(json_encoded_metrics) => {
                writer.write_all(json_encoded_metrics.as_bytes())?;
            },
            Err(error) => {
                error!("Failed to JSON encode the metrics! Error: {}", error);
            },
        };

        Ok(())
    }

    fn format_type(&self) -> &str {
        CONTENT_TYPE_JSON
    }
}

/**
此方法接收带 dimension 的 Prometheus metrics（表示为 label:value tag），
并将其转换为点号分隔的 string。

示例：
Prometheus metric: error_count{method: "get_account", error="connection_error"}
结果：error_count.get_account.connection_error

如果 label 集为空，则只返回名称。
示例：
Prometheus metric: errors
结果：errors

导出 metric data 到扁平 time series 时，这会很有用。
*/
fn flatten_metric_with_labels(name: &str, metric: &Metric) -> String {
    // 如果 metric 没有 label，则返回名称
    let name_string = String::from(name);
    if metric.get_label().is_empty() {
        return name_string;
    }

    // 用 "." 拼接 label 的值
    let values: Vec<&str> = metric
        .get_label()
        .iter()
        .map(LabelPair::get_value)
        .filter(|&x| !x.is_empty())
        .collect();
    let values = values.join(".");

    // 如果 value 为空，则返回名称
    if values.is_empty() {
        return name_string;
    }

    // 否则，返回带 value 的名称
    format!("{}.{}", name_string, values)
}

#[cfg(test)]
mod tests {
    use super::*;
    use prometheus::{
        core::{Collector, Metric},
        IntCounter, IntCounterVec, Opts,
    };
    use serde_json::Value;

    #[test]
    fn test_flatten_labels() {
        // 生成用于测试的 counter
        let counter_name_1 = "counter_1";
        let counter_1 = IntCounter::new(counter_name_1, "Test counter 1").unwrap();

        // 展开 metric 并检查结果
        let flattened_metric = flatten_metric_with_labels(counter_name_1, &counter_1.metric());
        assert_eq!(flattened_metric, counter_name_1.to_string());

        // 再生成一个用于测试的 counter
        let counter_name_2 = "counter_2";
        let counter_2 =
            IntCounterVec::new(Opts::new(counter_name_2, "Test counter 2"), &["label_me"]).unwrap();

        // 展开 metric（不带 label）并检查结果
        let flattened_metric = flatten_metric_with_labels(
            counter_name_2,
            &counter_2.with_label_values(&[""]).metric(),
        );
        assert_eq!(flattened_metric, counter_name_2.to_string());

        // 展开 metric（带 label）并检查结果
        let flattened_metric = flatten_metric_with_labels(
            counter_name_2,
            &counter_2.with_label_values(&["hello"]).metric(),
        );
        assert_eq!(flattened_metric, "counter_2.hello".to_string());

        // 再生成一个用于测试的 counter
        let another_counter_2 =
            IntCounterVec::new(Opts::new(counter_name_2, "Example counter for testing"), &[
                "label_me",
                "label_me_too",
            ])
            .unwrap();

        // 展开不匹配的 metric（不带 label）并检查结果
        let counter_name_3 = "counter_3";
        let flattened_metric = flatten_metric_with_labels(
            counter_name_3,
            &another_counter_2.with_label_values(&["", ""]).metric(),
        );
        assert_eq!(flattened_metric, counter_name_3.to_string());

        // 展开不匹配的 metric（带 label）并检查结果
        let flattened_metric = flatten_metric_with_labels(
            counter_name_3,
            &another_counter_2
                .with_label_values(&["hello", "world"])
                .metric(),
        );
        assert_eq!(flattened_metric, "counter_3.hello.world");
    }

    #[test]
    fn test_encoder() {
        // 生成用于测试的 counter
        let counter = IntCounterVec::new(Opts::new("testing_count", "Test Counter"), &[
            "method", "result",
        ])
        .unwrap();

        // 向 counter 添加测试数据
        counter.with_label_values(&["get", "302"]).inc();
        counter.with_label_values(&["get", "302"]).inc();
        counter.with_label_values(&["get", "404"]).inc();
        counter.with_label_values(&["put", ""]).inc();

        // 获取 counter 数据并将其 JSON 编码
        let metric_family = counter.collect();
        let mut data_writer = Vec::<u8>::new();
        let res = JsonEncoder.encode(&metric_family, &mut data_writer);
        assert!(res.is_ok());

        // 解码 JSON 并检查结果
        let decoded_value: Value = serde_json::from_slice(&data_writer).unwrap();
        let expected_json: &str = r#"
        {
            "testing_count.get.302": 2.0,
            "testing_count.get.404": 1.0,
            "testing_count.put": 1.0
        }"#;
        let expected_value: Value = serde_json::from_str(expected_json).unwrap();
        assert_eq!(decoded_value, expected_value);
    }
}
