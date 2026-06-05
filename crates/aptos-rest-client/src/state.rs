// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_api_types::{
    X_APTOS_BLOCK_HEIGHT, X_APTOS_CHAIN_ID, X_APTOS_CURSOR, X_APTOS_EPOCH,
    X_APTOS_LEDGER_OLDEST_VERSION, X_APTOS_LEDGER_TIMESTAMP, X_APTOS_LEDGER_VERSION,
    X_APTOS_OLDEST_BLOCK_HEIGHT, X_APTOS_TXN_ENCRYPTION_KEY,
};

/// 从 REST fullnode 响应 header 中解析出的 ledger 状态快照。
///
/// 这些字段描述服务端生成该响应时看到的 ledger info，包括 chain/epoch/version、
/// timestamp、裁剪边界以及分页 cursor。客户端用它判断响应对应的账本版本；它不是
/// 本地重新计算出的共识状态。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct State {
    /// 服务端响应 header 中的 chain id。
    pub chain_id: u8,
    /// 服务端响应 header 中的 epoch。
    pub epoch: u64,
    /// 服务端响应 header 中的 ledger version。
    pub version: u64,
    /// 服务端响应 header 中的 ledger timestamp，单位为微秒。
    pub timestamp_usecs: u64,
    /// 服务端仍保留的最旧 ledger version。
    pub oldest_ledger_version: u64,
    /// 服务端仍保留的最旧 block height。
    pub oldest_block_height: u64,
    /// 服务端响应时观察到的当前 block height。
    pub block_height: u64,
    /// 分页 endpoint 返回的下一页 cursor；没有下一页时为 None。
    pub cursor: Option<String>,
    /// 交易加密相关 endpoint 可能通过 header 返回的 encryption key。
    pub encryption_key: Option<Vec<u8>>,
}

impl State {
    /// 从响应 header 解析 `State`，缺少必需 ledger header 时返回错误。
    pub fn from_headers(headers: &reqwest::header::HeaderMap) -> anyhow::Result<Self> {
        let maybe_chain_id = headers
            .get(X_APTOS_CHAIN_ID)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_version = headers
            .get(X_APTOS_LEDGER_VERSION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_timestamp = headers
            .get(X_APTOS_LEDGER_TIMESTAMP)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_epoch = headers
            .get(X_APTOS_EPOCH)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_oldest_ledger_version = headers
            .get(X_APTOS_LEDGER_OLDEST_VERSION)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_block_height = headers
            .get(X_APTOS_BLOCK_HEIGHT)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let maybe_oldest_block_height = headers
            .get(X_APTOS_OLDEST_BLOCK_HEIGHT)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| s.parse().ok());
        let cursor = headers
            .get(X_APTOS_CURSOR)
            .and_then(|h| h.to_str().ok())
            .map(|s| s.to_string());
        let encryption_key = headers
            .get(X_APTOS_TXN_ENCRYPTION_KEY)
            .and_then(|h| h.to_str().ok())
            .and_then(|s| hex::decode(s).ok());

        let state = if let (
            Some(chain_id),
            Some(version),
            Some(timestamp_usecs),
            Some(epoch),
            Some(oldest_ledger_version),
            Some(block_height),
            Some(oldest_block_height),
            cursor,
        ) = (
            maybe_chain_id,
            maybe_version,
            maybe_timestamp,
            maybe_epoch,
            maybe_oldest_ledger_version,
            maybe_block_height,
            maybe_oldest_block_height,
            cursor,
        ) {
            Self {
                chain_id,
                epoch,
                version,
                timestamp_usecs,
                oldest_ledger_version,
                block_height,
                oldest_block_height,
                cursor,
                encryption_key,
            }
        } else {
            anyhow::bail!(
                "Failed to build State from headers due to missing values in response. \
                Chain ID: {:?}, Version: {:?}, Timestamp: {:?}, Epoch: {:?}, \
                Oldest Ledger Version: {:?}, Block Height: {:?} Oldest Block Height: {:?}",
                maybe_chain_id,
                maybe_version,
                maybe_timestamp,
                maybe_epoch,
                maybe_oldest_ledger_version,
                maybe_block_height,
                maybe_oldest_block_height,
            )
        };

        Ok(state)
    }
}
