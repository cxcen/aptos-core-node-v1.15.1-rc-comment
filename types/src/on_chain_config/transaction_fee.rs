// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 交易费用相关链上资源。
//!
//! 该类型只作为 `AptosCoinCapabilities` 链上资源的 Rust 标记，用于配置读取和
//! 资源路径定位；具体费用燃烧/分配语义在执行配置和 Move 代码中实现。

use crate::on_chain_config::OnChainConfig;
use serde::{Deserialize, Serialize};

/// `0x1::transaction_fee::AptosCoinCapabilities` 的 Rust 标记类型。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct TransactionFeeBurnCap;

impl OnChainConfig for TransactionFeeBurnCap {
    const MODULE_IDENTIFIER: &'static str = "transaction_fee";
    const TYPE_IDENTIFIER: &'static str = "AptosCoinCapabilities";
}
