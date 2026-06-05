// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{LedgerInfo, U64};
use aptos_config::config::RoleType;
use poem_openapi::Object as PoemObject;
use serde::{Deserialize, Serialize};

// IndexResponse 在 JSON 中展开为单层 map，方便客户端解析。

/// index endpoint，即 `GET "/"`，返回给客户端的 JSON 响应。
///
/// 该结构服务 REST JSON 输出，可包含 JSON 专用的可选字段；它不承诺与 BCS 响应保持完全相同的
/// 兼容性边界。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PoemObject, Serialize)]
pub struct IndexResponse {
    /// 当前链的 Chain ID。
    pub chain_id: u8,
    pub epoch: U64,
    pub ledger_version: U64,
    pub oldest_ledger_version: U64,
    pub ledger_timestamp: U64,
    pub node_role: RoleType,
    pub oldest_block_height: U64,
    pub block_height: U64,
    // 为保持向后兼容，该字段必须是可选字段。
    /// API endpoint 构建版本的 git hash，可用于定位 endpoint 使用的精确软件版本。
    pub git_hash: Option<String>,
    /// 每个 epoch 的 transaction encryption key，采用 hex-encoded 表示。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub encryption_key: Option<String>,
}

impl IndexResponse {
    pub fn new(
        ledger_info: LedgerInfo,
        node_role: RoleType,
        git_hash: Option<String>,
        encryption_key: Option<String>,
    ) -> IndexResponse {
        Self {
            chain_id: ledger_info.chain_id,
            epoch: ledger_info.epoch,
            ledger_version: ledger_info.ledger_version,
            oldest_ledger_version: ledger_info.oldest_ledger_version,
            ledger_timestamp: ledger_info.ledger_timestamp,
            oldest_block_height: ledger_info.oldest_block_height,
            block_height: ledger_info.block_height,
            node_role,
            git_hash,
            encryption_key,
        }
    }
}

/// index endpoint，即 `GET "/"`，返回给客户端的 BCS 响应。
///
/// 该结构只用于 BCS 输出；字段顺序和形状属于兼容性边界，不能随 JSON 响应随意扩展。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PoemObject, Serialize)]
pub struct IndexResponseBcs {
    /// 当前链的 Chain ID。
    pub chain_id: u8,
    pub epoch: U64,
    pub ledger_version: U64,
    pub oldest_ledger_version: U64,
    pub ledger_timestamp: U64,
    pub node_role: RoleType,
    pub oldest_block_height: U64,
    pub block_height: U64,
}

impl IndexResponseBcs {
    pub fn new(ledger_info: LedgerInfo, node_role: RoleType) -> IndexResponseBcs {
        Self {
            chain_id: ledger_info.chain_id,
            epoch: ledger_info.epoch,
            ledger_version: ledger_info.ledger_version,
            oldest_ledger_version: ledger_info.oldest_ledger_version,
            ledger_timestamp: ledger_info.ledger_timestamp,
            oldest_block_height: ledger_info.oldest_block_height,
            block_height: ledger_info.block_height,
            node_role,
        }
    }
}
