// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::types::common::EventIdentity;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// telemetry custom event 的外部序列化结构。
///
/// 这是 ingest API payload 的表示层，不等价于 Aptos 内部 VM event 或 storage event。
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TelemetryEvent {
    /// 事件名称，保持客户端提交原文。
    pub name: String,
    /// 客户端事件参数，后续写入 BigQuery 时可能被服务端保留字段过滤。
    pub params: BTreeMap<String, String>,
}

/// 客户端一次上报的 telemetry dump。
#[derive(Debug, Serialize, Deserialize, Clone)]
pub struct TelemetryDump {
    /// 客户端标识，保留外部 payload 字段。
    pub client_id: String,
    /// 用户/节点标识；custom contract ingest 会要求其与 JWT peer_id 一致。
    pub user_id: String,
    /// 客户端提供的微秒时间戳字符串，handler 会解析成 u64。
    pub timestamp_micros: String,
    /// 本次上报包含的事件列表。
    pub events: Vec<TelemetryEvent>,
}

#[derive(Debug, Serialize, Clone)]
pub(crate) struct BigQueryRow {
    /// 展开后的 telemetry 来源身份。
    #[serde(flatten)]
    pub event_identity: EventIdentity,
    /// 写入 BigQuery 的事件名称。
    pub event_name: String,
    /// 写入 BigQuery 的事件时间戳，单位微秒。
    pub event_timestamp: u64,
    /// BigQuery event_params 数组，包含客户端参数和服务端追加标签。
    pub event_params: Vec<serde_json::Value>,
}
