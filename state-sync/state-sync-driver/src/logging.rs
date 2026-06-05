// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error::Error, notification_handlers::ErrorNotification};
use aptos_logger::Schema;
use serde::Serialize;

/// state sync driver 统一日志 schema。
///
/// driver、bootstrapper、continuous syncer 和 notification handler 共享该结构；字段保持可选
/// 以便每个阶段只记录自己的错误或补充信息。
#[derive(Schema)]
pub struct LogSchema<'a> {
    name: LogEntry,
    error: Option<&'a Error>,
    error_notification: Option<ErrorNotification>,
    message: Option<&'a str>,
}

impl LogSchema<'_> {
    pub fn new(name: LogEntry) -> Self {
        Self {
            name,
            error: None,
            error_notification: None,
            message: None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// state sync driver 的日志入口名。
pub enum LogEntry {
    AutoBootstrapping,
    Bootstrapper,
    ClientNotification,
    ConsensusNotification,
    Driver,
    NotificationHandler,
    StorageSynchronizer,
    SynchronizerNotification,
}
