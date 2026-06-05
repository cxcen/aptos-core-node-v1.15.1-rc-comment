// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aggregator V2 Move struct 字段访问辅助函数。
//!
//! delayed optimization 开启时，Aggregator/Snapshot/Derived 的 value 字段可能保存
//! `DelayedFieldID`；关闭时则保存实际整数或字符串结构。helper 负责按泛型 `Type`
//! 读取正确字段、验证 delayed id 是否属于当前 resolver，并把字段写回 eager fallback。

use crate::aggregator_natives::aggregator_v2::{
    EUNSUPPORTED_AGGREGATOR_SNAPSHOT_TYPE, EUNSUPPORTED_AGGREGATOR_TYPE,
};
use aptos_aggregator::resolver::DelayedFieldResolver;
use aptos_native_interface::{safely_get_struct_field_as, SafeNativeError, SafeNativeResult};
use move_binary_format::errors::PartialVMError;
use move_vm_types::{
    delayed_values::{delayed_field_id::DelayedFieldID, derived_string_snapshot::string_to_bytes},
    loaded_data::runtime_types::Type,
    values::{Reference, Struct, StructRef, Value},
};

// Aggregator Move struct 字段下标。
const AGGREGATOR_VALUE_FIELD_INDEX: usize = 0;
const AGGREGATOR_MAX_VALUE_FIELD_INDEX: usize = 1;

// AggregatorSnapshot Move struct 字段下标。
const AGGREGATOR_SNAPSHOT_VALUE_FIELD_INDEX: usize = 0;

// DerivedStringSnapshot Move struct 字段下标。
const DERIVED_STRING_SNAPSHOT_VALUE_FIELD_INDEX: usize = 0;
const _DERIVED_STRING_SNAPSHOT_PADDING_FIELD_INDEX: usize = 1;

macro_rules! get_value_impl {
    ($func_name:ident, $idx:expr, $e:expr) => {
        pub(crate) fn $func_name(struct_ref: &StructRef, ty: &Type) -> SafeNativeResult<u128> {
            Ok(match ty {
                Type::U128 => safely_get_struct_field_as!(struct_ref, $idx, u128),
                Type::U64 => safely_get_struct_field_as!(struct_ref, $idx, u64) as u128,
                _ => return Err(SafeNativeError::abort($e)),
            })
        }
    };
}

get_value_impl!(
    get_aggregator_max_value,
    AGGREGATOR_MAX_VALUE_FIELD_INDEX,
    EUNSUPPORTED_AGGREGATOR_TYPE
);

get_value_impl!(
    get_aggregator_value,
    AGGREGATOR_VALUE_FIELD_INDEX,
    EUNSUPPORTED_AGGREGATOR_TYPE
);

get_value_impl!(
    get_snapshot_value,
    AGGREGATOR_SNAPSHOT_VALUE_FIELD_INDEX,
    EUNSUPPORTED_AGGREGATOR_SNAPSHOT_TYPE
);

macro_rules! get_value_as_id_impl {
    ($func_name:ident, $idx:expr, $e:expr) => {
        pub(crate) fn $func_name(
            struct_ref: &StructRef,
            ty: &Type,
            resolver: &dyn DelayedFieldResolver,
        ) -> SafeNativeResult<DelayedFieldID> {
            let id = match ty {
                Type::U64 | Type::U128 => {
                    safely_get_struct_field_as!(struct_ref, $idx, DelayedFieldID)
                },
                _ => return Err(SafeNativeError::abort($e)),
            };

            // 验证 delayed id 属于当前执行上下文的合法范围，尽早发现 VM 扩展 bug。
            resolver
                .validate_delayed_field_id(&id)
                .map_err(|e| SafeNativeError::InvariantViolation(PartialVMError::from(e)))?;
            Ok(id)
        }
    };
}

get_value_as_id_impl!(
    get_aggregator_value_as_id,
    AGGREGATOR_VALUE_FIELD_INDEX,
    EUNSUPPORTED_AGGREGATOR_TYPE
);

get_value_as_id_impl!(
    get_snapshot_value_as_id,
    AGGREGATOR_SNAPSHOT_VALUE_FIELD_INDEX,
    EUNSUPPORTED_AGGREGATOR_SNAPSHOT_TYPE
);

pub(crate) fn set_aggregator_value(aggregator: &StructRef, value: Value) -> SafeNativeResult<()> {
    aggregator
        .borrow_field(AGGREGATOR_VALUE_FIELD_INDEX)
        .map_err(SafeNativeError::InvariantViolation)?
        .value_as::<Reference>()
        .map_err(SafeNativeError::InvariantViolation)?
        .write_ref(value)
        .map_err(SafeNativeError::InvariantViolation)
}

pub(crate) fn unbounded_aggregator_max_value(ty: &Type) -> SafeNativeResult<u128> {
    Ok(match ty {
        Type::U128 => u128::MAX,
        Type::U64 => u64::MAX as u128,
        _ => return Err(SafeNativeError::abort(EUNSUPPORTED_AGGREGATOR_TYPE)),
    })
}

pub(crate) fn get_derived_string_snapshot_value(
    derived_string_snapshot: &StructRef,
) -> SafeNativeResult<Vec<u8>> {
    let derived_string_snapshot_value = safely_get_struct_field_as!(
        derived_string_snapshot,
        DERIVED_STRING_SNAPSHOT_VALUE_FIELD_INDEX,
        Struct
    );
    string_to_bytes(derived_string_snapshot_value).map_err(SafeNativeError::InvariantViolation)
}

pub(crate) fn get_derived_string_snapshot_value_as_id(
    derived_string_snapshot: Reference,
    resolver: &dyn DelayedFieldResolver,
) -> SafeNativeResult<DelayedFieldID> {
    let id = derived_string_snapshot
        .read_ref()
        .map_err(SafeNativeError::InvariantViolation)?
        .value_as::<DelayedFieldID>()
        .map_err(SafeNativeError::InvariantViolation)?;
    resolver
        .validate_delayed_field_id(&id)
        .map_err(|e| SafeNativeError::InvariantViolation(PartialVMError::from(e)))?;
    Ok(id)
}
