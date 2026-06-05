// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! vector native 实现。
//!
//! `move_range<T>` 从参数尾部逆序弹出 insert_position、to、length、removal_position、
//! from，先做边界检查并按移动元素估算量扣 gas，再调用 `VectorRef::move_range`。边界
//! 不合法返回 Move invalid-argument abort；VM vector 引用内部错误按底层 VM 错误传播。

use aptos_gas_schedule::gas_params::natives::move_stdlib::{
    VECTOR_MOVE_RANGE_BASE, VECTOR_MOVE_RANGE_PER_INDEX_MOVED,
};
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use aptos_types::error;
use move_core_types::gas_algebra::NumArgs;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Value, VectorRef},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/// 输入位置或长度超出 vector 边界。
pub const EINDEX_OUT_OF_BOUNDS: u64 = 1;

/// feature 未启用。
pub const EFEATURE_NOT_ENABLED: u64 = 2;

/***************************************************************************************************
 * native fun move_range<T>(from: &mut vector<T>, removal_position: u64, length: u64, to: &mut vector<T>, insert_position: u64)
 *
 *   gas cost: VECTOR_MOVE_RANGE_BASE + VECTOR_MOVE_RANGE_PER_INDEX_MOVED * num_elements_to_move
 *
 **************************************************************************************************/
fn native_move_range(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    context.charge(VECTOR_MOVE_RANGE_BASE)?;

    let map_err = |_| SafeNativeError::abort(error::invalid_argument(EINDEX_OUT_OF_BOUNDS));
    let insert_position = usize::try_from(safely_pop_arg!(args, u64)).map_err(map_err)?;
    let to = safely_pop_arg!(args, VectorRef);
    let length = usize::try_from(safely_pop_arg!(args, u64)).map_err(map_err)?;
    let removal_position = usize::try_from(safely_pop_arg!(args, u64)).map_err(map_err)?;
    let from = safely_pop_arg!(args, VectorRef);

    // 需要在真正移动前扣 gas，因此先读取并检查长度；`VectorRef::move_range` 内部还会
    // 再检查一次，因为底层实现本身不负责计费。
    let to_len = to.length_as_usize()?;
    let from_len = from.length_as_usize()?;

    if removal_position
        .checked_add(length)
        .is_none_or(|end| end > from_len)
        || insert_position > to_len
    {
        return Err(SafeNativeError::abort(EINDEX_OUT_OF_BOUNDS));
    }

    // 成本估算包含被移出的区间、from 中区间后的元素、to 中插入点后的元素。
    // `length` 计两次，因为元素既被移出又被插入；校准测试显示这是合理近似。
    context.charge(
        VECTOR_MOVE_RANGE_PER_INDEX_MOVED
            * NumArgs::new(
                (from_len - removal_position)
                    .checked_add(to_len - insert_position)
                    .and_then(|v| v.checked_add(length))
                    .ok_or_else(|| SafeNativeError::abort(EINDEX_OUT_OF_BOUNDS))?
                    as u64,
            ),
    )?;

    VectorRef::move_range(
        &from,
        removal_position,
        length,
        &to,
        insert_position,
        &ty_args[0],
    )?;

    Ok(smallvec![])
}

/***************************************************************************************************
 * module
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [("move_range", native_move_range as RawSafeNative)];

    builder.make_named_natives(natives)
}
