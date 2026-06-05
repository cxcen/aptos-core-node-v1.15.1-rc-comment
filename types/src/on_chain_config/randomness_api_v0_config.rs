// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Randomness API v0 的链上开关。
//!
//! 这些配置影响 Move randomness API 的 gas deposit 与 max gas 行为。默认缺失值
//! 保持关闭/无额外要求，避免历史交易在 replay 时获得新的 gas 约束。

use crate::{move_utils::as_move_value::AsMoveValue, on_chain_config::OnChainConfig};
use move_core_types::value::{MoveStruct, MoveValue};
use serde::{Deserialize, Serialize};

/// 使用 randomness API v0 时需要预留的 gas deposit。
#[derive(Deserialize, Serialize)]
pub struct RequiredGasDeposit {
    /// `None` 表示不要求额外 deposit。
    pub gas_amount: Option<u64>,
}

impl RequiredGasDeposit {
    pub fn default_for_genesis() -> Self {
        Self { gas_amount: None }
    }

    pub fn default_if_missing() -> Self {
        Self { gas_amount: None }
    }
}

impl OnChainConfig for RequiredGasDeposit {
    const MODULE_IDENTIFIER: &'static str = "randomness_api_v0_config";
    const TYPE_IDENTIFIER: &'static str = "RequiredGasDeposit";
}

impl AsMoveValue for RequiredGasDeposit {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.gas_amount.as_move_value()]))
    }
}

/// 是否允许调用方自定义 randomness API v0 的 max gas。
#[derive(Deserialize, Serialize)]
pub struct AllowCustomMaxGasFlag {
    pub value: bool,
}

impl AllowCustomMaxGasFlag {
    pub fn default_for_genesis() -> Self {
        Self { value: false }
    }

    pub fn default_if_missing() -> Self {
        Self { value: false }
    }
}

impl OnChainConfig for AllowCustomMaxGasFlag {
    const MODULE_IDENTIFIER: &'static str = "randomness_api_v0_config";
    const TYPE_IDENTIFIER: &'static str = "AllowCustomMaxGasFlag";
}

impl AsMoveValue for AllowCustomMaxGasFlag {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.value.as_move_value()]))
    }
}
