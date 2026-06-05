// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::Error;
use aptos_config::network_id::PeerNetworkId;
use aptos_logger::Schema;
use aptos_storage_service_types::requests::StorageServiceRequest;
use serde::Serialize;

/// storage service server 统一日志 schema。
///
/// optimistic fetch、subscription、request moderator 和普通 RPC 共用该结构；`request` 与
/// `response` 字段只记录服务端读请求/响应摘要，不表示 state sync 已消费这些数据。
#[derive(Schema)]
pub struct LogSchema<'a> {
    name: LogEntry,
    error: Option<&'a Error>,
    message: Option<&'a str>,
    optimistic_fetch_related: Option<bool>,
    peer_network_id: Option<&'a PeerNetworkId>,
    response: Option<&'a str>,
    request: Option<&'a StorageServiceRequest>,
}

impl LogSchema<'_> {
    pub fn new(name: LogEntry) -> Self {
        Self {
            name,
            error: None,
            message: None,
            optimistic_fetch_related: None,
            peer_network_id: None,
            response: None,
            request: None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// storage service server 的日志入口名。
pub enum LogEntry {
    OptimisticFetchRefresh,
    OptimisticFetchRequest,
    OptimisticFetchResponse,
    ReceivedCacheUpdateNotification,
    ReceivedCommitNotification,
    ReceivedStorageRequest,
    RequestModeratorIgnoredPeer,
    RequestModeratorRefresh,
    SentStorageResponse,
    StorageServiceError,
    StorageSummaryRefresh,
    SubscriptionRefresh,
    SubscriptionRequest,
    SubscriptionResponse,
}
