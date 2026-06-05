// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aggregator V1 Move struct 解包辅助函数。
//!
//! 这些 helper 只读取/解包 VM `Value` 和 `StructRef`，把 Move 结构字段转换成
//! `AggregatorID`、`TableHandle` 和 limit。字段顺序必须和 Move 侧 `AggregatorFactory`
//! / `Aggregator` 定义保持一致；字段缺失是 VM extension error，不是用户级 abort。

use aptos_aggregator::aggregator_v1_extension::{extension_error, AggregatorID};
use aptos_types::{account_address::AccountAddress, state_store::table::TableHandle};
use move_binary_format::errors::PartialVMResult;
use move_vm_types::values::{Reference, Struct, StructRef, Value};

/// `AggregatorFactory` Move struct 中 `phantom_table` 字段下标。
const PHANTOM_TABLE_FIELD_INDEX: usize = 0;

/// `Table` Move struct 中 `handle` 字段下标。
const TABLE_HANDLE_FIELD_INDEX: usize = 0;

/// `Aggregator` Move struct 中 `handle`、`key` 和 `limit` 字段下标。
const HANDLE_FIELD_INDEX: usize = 0;
const KEY_FIELD_INDEX: usize = 1;
const LIMIT_FIELD_INDEX: usize = 2;

/// 从 `AggregatorFactory` 引用中读取底层 `Table.handle`。
pub(crate) fn get_handle(aggregator_table: &StructRef) -> PartialVMResult<TableHandle> {
    Ok(TableHandle(
        aggregator_table
            .borrow_field(PHANTOM_TABLE_FIELD_INDEX)?
            .value_as::<StructRef>()?
            .borrow_field(TABLE_HANDLE_FIELD_INDEX)?
            .value_as::<Reference>()?
            .read_ref()?
            .value_as::<AccountAddress>()?,
    ))
}

/// 从 `Aggregator` 引用中读取指定字段值。
pub(crate) fn get_struct_field(value: &StructRef, index: usize) -> PartialVMResult<Value> {
    let field_ref = value.borrow_field(index)?.value_as::<Reference>()?;
    field_ref.read_ref()
}

/// 从 `Aggregator` 引用中构造 V1 `AggregatorID` 并读取 limit。
pub(crate) fn aggregator_info(aggregator: &StructRef) -> PartialVMResult<(AggregatorID, u128)> {
    let handle = get_struct_field(aggregator, HANDLE_FIELD_INDEX)?.value_as::<AccountAddress>()?;
    let key = get_struct_field(aggregator, KEY_FIELD_INDEX)?.value_as::<AccountAddress>()?;
    let limit = get_struct_field(aggregator, LIMIT_FIELD_INDEX)?.value_as::<u128>()?;
    Ok((AggregatorID::new(TableHandle(handle), key), limit))
}

/// 解包被 move 进 native 的 `Aggregator` 值，返回 `(handle, key, limit)`。
pub(crate) fn unpack_aggregator_struct(
    aggregator_struct: Struct,
) -> PartialVMResult<(TableHandle, AccountAddress, u128)> {
    let mut fields: Vec<Value> = aggregator_struct.unpack()?.collect();
    assert!(fields.len() == 3);

    let pop_with_err = |vec: &mut Vec<Value>, msg: &str| {
        vec.pop()
            .map_or_else(|| Err(extension_error(msg)), |v| v.value_as::<u128>())
    };

    let limit = pop_with_err(&mut fields, "unable to pop 'limit' field")?;
    let key = fields.pop().map_or_else(
        || Err(extension_error("unable to pop `handle` field")),
        |v| v.value_as::<AccountAddress>(),
    )?;
    let handle = fields.pop().map_or_else(
        || Err(extension_error("unable to pop `handle` field")),
        |v| v.value_as::<AccountAddress>(),
    )?;
    Ok((TableHandle(handle), key, limit))
}
