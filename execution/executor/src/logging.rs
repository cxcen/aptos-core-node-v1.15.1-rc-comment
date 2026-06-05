// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::HashValue;
use aptos_logger::Schema;
use serde::Serialize;

/// executor 结构化日志的字段集合。
///
/// 字段同时覆盖 block executor 和 chunk executor：block 相关字段描述 speculative tree
/// 中的 root/commit 边界，version 相关字段描述 state sync chunk 请求、保留和提交范围。
/// 所有字段都是可选值，调用方只填当前日志事件能确定的边界，避免为了打日志额外读取
/// storage 或改变执行流程。
#[derive(Schema)]
pub struct LogSchema {
    name: LogEntry,
    block_id: Option<HashValue>,
    root_block_id: Option<HashValue>,
    original_reconfiguration_block_id: Option<HashValue>,
    num: Option<u64>,
    local_synced_version: Option<u64>,
    first_version_in_request: Option<Option<u64>>,
    num_txns_in_request: Option<usize>,
    synced_to_version: Option<u64>,
    committed_with_ledger_info: Option<bool>,
    latest_synced_version: Option<u64>,
    first_version_to_keep: Option<u64>,
    num_txns_to_keep: Option<u64>,
    first_version_to_commit: Option<u64>,
}

impl LogSchema {
    pub fn new(name: LogEntry) -> Self {
        Self {
            name,
            block_id: None,
            root_block_id: None,
            original_reconfiguration_block_id: None,
            num: None,
            local_synced_version: None,
            first_version_in_request: None,
            num_txns_in_request: None,
            synced_to_version: None,
            committed_with_ledger_info: None,
            latest_synced_version: None,
            first_version_to_keep: None,
            num_txns_to_keep: None,
            first_version_to_commit: None,
        }
    }
}

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
/// executor 日志事件名。
///
/// 这些枚举值会被序列化成 snake_case 标签，用于在日志系统中区分 chunk 同步、共识
/// block 执行和 speculative cache 相关事件。
pub enum LogEntry {
    ChunkExecutor,
    BlockExecutor,
    SpeculationCache,
}
