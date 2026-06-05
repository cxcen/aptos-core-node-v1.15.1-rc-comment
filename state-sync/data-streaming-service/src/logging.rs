// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::error::Error;
use aptos_logger::Schema;
use serde::Serialize;

/// data streaming service 统一日志 schema。
///
/// `stream_id` 用于关联同一条数据流中的请求、响应、retry 和终止事件；错误字段只记录流控
/// 或取数失败，不代表数据已经提交失败。
#[derive(Schema)]
pub struct LogSchema<'a> {
    name: LogEntry,
    error: Option<&'a Error>,
    event: Option<LogEvent>,
    message: Option<&'a str>,
    stream_id: Option<u64>,
}

impl LogSchema<'_> {
    pub fn new(name: LogEntry) -> Self {
        Self {
            name,
            error: None,
            event: None,
            message: None,
            stream_id: None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// streaming service 的日志入口名。
pub enum LogEntry {
    AptosDataClient,
    CheckStreamProgress,
    CreatedSubscriptionStream,
    EndOfStreamNotification,
    HandleStreamRequest,
    HandleTerminateRequest,
    InitializeStream,
    ReceivedDataResponse,
    RefreshGlobalData,
    RequestError,
    RespondToStreamRequest,
    RetryDataRequest,
    SendDataRequests,
    StreamNotification,
    TerminateStream,
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// streaming service 的简化事件状态。
pub enum LogEvent {
    Error,
    Pending,
    Success,
}
