// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::error::Error;
use aptos_config::network_id::PeerNetworkId;
use aptos_logger::Schema;
use aptos_storage_service_types::requests::StorageServiceRequest;
use serde::Serialize;

/// data client 统一日志 schema。
///
/// 字段保持可选是为了让请求、响应、peer 选择和延迟监控共享同一个结构；具体日志点只填充
/// 当前事件需要的字段，不改变请求发送或 peer 评分逻辑。
#[derive(Schema)]
pub struct LogSchema<'a> {
    name: LogEntry,
    #[schema(debug)]
    error: Option<&'a Error>,
    event: Option<LogEvent>,
    message: Option<&'a str>,
    #[schema(display)]
    peer: Option<&'a PeerNetworkId>,
    #[schema(debug)]
    request_data: Option<&'a StorageServiceRequest>,
    request_id: Option<u64>,
    request_type: Option<&'a str>,
}

impl LogSchema<'_> {
    pub fn new(name: LogEntry) -> Self {
        Self {
            name,
            error: None,
            event: None,
            message: None,
            peer: None,
            request_data: None,
            request_id: None,
            request_type: None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// data client 子组件的日志入口名。
pub enum LogEntry {
    DataSummaryPoller,
    LatencyMonitor,
    PeerStates,
    StorageServiceRequest,
    StorageServiceResponse,
    StorageSummaryResponse,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// data client 日志事件类型。
pub enum LogEvent {
    AggregateSummary,
    CaughtUpToLatest,
    NoPeersToPoll,
    PeerIgnored,
    PeerNoLongerIgnored,
    PeerPollingError,
    PeerRequestResponseCounts,
    PeerSelectionError,
    PriorityAndRegularPeers,
    PriorityPeerCategories,
    ResponseError,
    ResponseSuccess,
    SendRequest,
    StorageReadFailed,
    UnexpectedError,
    WaitingForCatchup,
}
