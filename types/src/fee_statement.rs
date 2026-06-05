// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::move_utils::move_event_v2::MoveEventV2Type;
use move_core_types::{ident_str, identifier::IdentStr, move_resource::MoveStructType};
use serde::{Deserialize, Serialize};

/// 交易手续费扣费和退款的分解信息。
/// 结构如下：
///
/// - 净扣费或退款（不直接存于该 statement 中）
///    - 总扣费：`total_charge_gas_units`，与链上 `TransactionInfo` 的 `gas_used` 一致。
///      它是下面各子项之和。内部/外部 gas units 之间、原生代币/gas units 之间转换时可能有精度损失，
///      因此这些数字不一定能严格相加。该字段是最终扣费，分项只用于信息展示。
///        - 执行（CPU 时间）的 gas 扣费：`execution_gas_units`
///        - IO（存储随机访问）的 gas 扣费：`io_gas_units`
///        - 存储空间扣费：`storage_fee_octas`，会计入 `total_charge_gas_unit`，并按用户在交易中
///          指定的 `gas_unit_price` 转换为 gas units。
///    - 存储删除退款：`storage_fee_refund_octas`，不计入 `gas_used` 或
///      `total_charge_gas_units`；净扣费/退款按
///      `total_charge_gas_units` * `gas_unit_price` - `storage_fee_refund_octas` 计算。
///
/// 该结构会作为 module event 发出。
///
/// （保持该文档与 Move 中的 `struct FeeStatement` 同步。）
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FeeStatement {
    /// 总 gas 扣费。
    total_charge_gas_units: u64,
    /// 执行 gas 扣费。
    execution_gas_units: u64,
    /// IO gas 扣费。
    io_gas_units: u64,
    /// 存储费用扣费。
    storage_fee_octas: u64,
    /// 存储费用退款。
    storage_fee_refund_octas: u64,
}

impl FeeStatement {
    pub fn zero() -> Self {
        Self {
            total_charge_gas_units: 0,
            execution_gas_units: 0,
            io_gas_units: 0,
            storage_fee_octas: 0,
            storage_fee_refund_octas: 0,
        }
    }

    pub fn new(
        total_charge_gas_units: u64,
        execution_gas_units: u64,
        io_gas_units: u64,
        storage_fee_octas: u64,
        storage_fee_refund_octas: u64,
    ) -> Self {
        Self {
            total_charge_gas_units,
            execution_gas_units,
            io_gas_units,
            storage_fee_octas,
            storage_fee_refund_octas,
        }
    }

    pub fn clear_refunds(&mut self) {
        self.storage_fee_refund_octas = 0;
    }

    pub fn gas_used(&self) -> u64 {
        self.total_charge_gas_units
    }

    pub fn execution_gas_used(&self) -> u64 {
        self.execution_gas_units
    }

    pub fn io_gas_used(&self) -> u64 {
        self.io_gas_units
    }

    pub fn storage_fee_used(&self) -> u64 {
        self.storage_fee_octas
    }

    pub fn storage_fee_refund(&self) -> u64 {
        self.storage_fee_refund_octas
    }

    pub fn add_fee_statement(&mut self, other: &FeeStatement) {
        self.total_charge_gas_units += other.total_charge_gas_units;
        self.execution_gas_units += other.execution_gas_units;
        self.io_gas_units += other.io_gas_units;
        self.storage_fee_octas += other.storage_fee_octas;
        self.storage_fee_refund_octas += other.storage_fee_refund_octas;
    }
}

impl MoveEventV2Type for FeeStatement {}

impl MoveStructType for FeeStatement {
    const MODULE_NAME: &'static IdentStr = ident_str!("transaction_fee");
    const STRUCT_NAME: &'static IdentStr = ident_str!("FeeStatement");
}
