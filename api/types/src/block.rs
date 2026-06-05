// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{HashValue, Transaction, TransactionOnChainData, U64};
use poem_openapi::Object;
use serde::{Deserialize, Serialize};

/// REST JSON 使用的区块响应，可按请求包含或省略交易列表。
///
/// 这是 API 边界上的表示，面向客户端展示区块元数据和可选交易；它不等同于内部执行层
/// 的区块或共识数据结构。
#[derive(Debug, Clone, Serialize, Deserialize, Object)]
pub struct Block {
    pub block_height: U64,
    pub block_hash: HashValue,
    pub block_timestamp: U64,
    pub first_version: U64,
    pub last_version: U64,
    /// 区块内按 ledger version 顺序排列的交易列表。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub transactions: Option<Vec<Transaction>>,
}

/// BCS 响应使用的区块表示，可按请求包含或省略交易列表。
///
/// 字段形状需要服务 BCS 兼容性；其中交易使用 `TransactionOnChainData`，表示已提交交易的链上
/// 数据，而不是待执行的内部交易类型。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct BcsBlock {
    /// 区块高度，从 0 开始计数。
    pub block_height: u64,
    pub block_hash: aptos_crypto::HashValue,
    /// 区块时间戳，单位是 Unix epoch 微秒。
    pub block_timestamp: u64,
    /// 区块包含的第一个 ledger version，闭区间。
    pub first_version: u64,
    /// 区块包含的最后一个 ledger version，闭区间。
    pub last_version: u64,
    /// 区块内按 ledger version 顺序排列的已提交交易列表。
    pub transactions: Option<Vec<TransactionOnChainData>>,
}
