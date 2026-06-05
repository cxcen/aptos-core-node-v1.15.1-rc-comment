// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 当前链的 Chain ID。
pub const X_APTOS_CHAIN_ID: &str = "X-Aptos-Chain-Id";
/// 当前链的 epoch。
pub const X_APTOS_EPOCH: &str = "X-Aptos-Epoch";
/// 当前链的 ledger version。
pub const X_APTOS_LEDGER_VERSION: &str = "X-Aptos-Ledger-Version";
/// 当前链未被裁剪的最旧 ledger version。
pub const X_APTOS_LEDGER_OLDEST_VERSION: &str = "X-Aptos-Ledger-Oldest-Version";
/// 当前链的 block height。
pub const X_APTOS_BLOCK_HEIGHT: &str = "X-Aptos-Block-Height";
/// 当前链未被裁剪的最旧 block height。
pub const X_APTOS_OLDEST_BLOCK_HEIGHT: &str = "X-Aptos-Oldest-Block-Height";
/// 当前链的时间戳。
pub const X_APTOS_LEDGER_TIMESTAMP: &str = "X-Aptos-Ledger-TimestampUsec";
/// 分页使用的 cursor。
pub const X_APTOS_CURSOR: &str = "X-Aptos-Cursor";
/// 本次调用消耗的 gas cost。仅适用于会在 VM 中执行函数的调用，例如 view function
/// 或交易模拟；普通读取响应不应把该 header 解读为链上交易 gas。
pub const X_APTOS_GAS_USED: &str = "X-Aptos-Gas-Used";
/// 客户端提供的标识，用于说明请求来自哪个 client。
pub const X_APTOS_CLIENT: &str = "x-aptos-client";
/// 每个 epoch 的 transaction encryption key，采用 hex-encoded 表示。
pub const X_APTOS_TXN_ENCRYPTION_KEY: &str = "X-Aptos-Txn-Encryption-Key";
/// 分布式追踪使用的 W3C Trace Context `traceparent` header。
pub const TRACEPARENT: &str = "traceparent";
