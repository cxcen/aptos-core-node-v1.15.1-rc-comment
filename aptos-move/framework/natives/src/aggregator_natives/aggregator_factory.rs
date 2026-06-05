// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aggregator V1 factory native。
//!
//! `new_aggregator` 从 factory 引用中读取 phantom table handle，并用 session hash +
//! 当前交易内 aggregator 数量派生唯一 key。native 只把新建 aggregator 记入
//! `NativeAggregatorContext` 并返回 Move `Aggregator` struct；若 key 生成不满足地址
//! 长度，则是 VM invariant violation。

use crate::aggregator_natives::{helpers_v1::get_handle, NativeAggregatorContext};
use aptos_aggregator::aggregator_v1_extension::AggregatorID;
use aptos_crypto::hash::DefaultHasher;
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use aptos_types::account_address::AccountAddress;
use move_binary_format::errors::PartialVMError;
use move_core_types::vm_status::StatusCode;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Struct, StructRef, Value},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/***************************************************************************************************
 * native fun new_aggregator(aggregator_factory: &mut AggregatorFactory, limit: u128): Aggregator;
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
fn native_new_aggregator(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert_eq!(args.len(), 2);

    context.charge(AGGREGATOR_FACTORY_NEW_AGGREGATOR_BASE)?;

    // 参数逆序弹出：先取新 aggregator 的 `limit`，再从 factory 引用读取 phantom table handle。
    let limit = safely_pop_arg!(args, u128);
    let handle = get_handle(&safely_pop_arg!(args, StructRef))?;

    // 读取交易内 V1 aggregator 扩展状态。
    let aggregator_context = context.extensions().get::<NativeAggregatorContext>();
    let mut aggregator_data = aggregator_context.aggregator_v1_data.borrow_mut();

    // 每个 V1 aggregator 需要唯一 key。这里复用 table 的思路：hash(session_hash,
    // 当前交易内 aggregator 数量)，保证同一交易中 deterministic 且不冲突。
    let mut hasher = DefaultHasher::new(&[0_u8; 0]);
    hasher.update(&aggregator_context.session_hash());
    hasher.update(&(aggregator_data.num_aggregators() as u32).to_be_bytes());
    let hash = hasher.finish().to_vec();

    if let Ok(key) = AccountAddress::from_bytes(hash) {
        let id = AggregatorID::new(handle, key);
        aggregator_data.create_new_aggregator(id, limit);

        Ok(smallvec![Value::struct_(Struct::pack(vec![
            Value::address(handle.0),
            Value::address(key),
            Value::u128(limit),
        ]))])
    } else {
        Err(SafeNativeError::InvariantViolation(
            PartialVMError::new(StatusCode::VM_EXTENSION_ERROR)
                .with_message("Unable to create a key for aggregator V1".to_string()),
        ))
    }
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [("new_aggregator", native_new_aggregator as RawSafeNative)];

    builder.make_named_natives(natives)
}
