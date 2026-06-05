// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! UTF-8 string native 实现。
//!
//! string native 从 `vector<u8>` 的 `VectorRef` 借用字节视图，按输入长度或搜索范围扣 gas，
//! 并通过 `SmallVec` 返回 bool、index 或 substring bytes。即使 Move 层通常先校验
//! UTF-8，并行 speculative execution 下也不能假设该校验已经发生，因此所有读取都要
//! 通过 `from_utf8_checked`，失败时返回 VM invariant violation 以便重新执行。

use aptos_gas_schedule::gas_params::natives::move_stdlib::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeResult,
};
use move_core_types::gas_algebra::NumBytes;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    natives::function::{PartialVMError, PartialVMResult},
    values::{Value, VectorRef},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

// 实现把 UTF-8 处理交给 Rust：从 `vector<u8>` 借用 `Ref<Vec<u8>>`，再得到 `&[u8]`；
// 若字节确实是合法 UTF-8，就可以零拷贝构造 `&str` 并调用 length/substring/search。
//
// 重要：不能用 unchecked UTF-8。并行推测执行期间无法保证 Move 代码已经完成 UTF-8
// 检查；必须把不变量破坏优雅地转成 VM 错误，使重新执行成为可能，推测路径绝不能 panic。

/***************************************************************************************************
 * native fun internal_check_utf8
 *
 *   gas cost: base_cost + unit_cost * length_in_bytes
 *
 **************************************************************************************************/
fn native_check_utf8(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(args.len() == 1);
    let s_arg = safely_pop_arg!(args, VectorRef);
    let s_ref = s_arg.as_bytes_ref()?;

    context.charge(
        STRING_CHECK_UTF8_BASE
            + STRING_CHECK_UTF8_PER_BYTE * NumBytes::new(s_ref.as_slice().len() as u64),
    )?;

    let ok = std::str::from_utf8(s_ref.as_slice()).is_ok();
    // TODO: 使用可扩展 native cost table。

    Ok(smallvec![Value::bool(ok)])
}

/***************************************************************************************************
 * native fun internal_is_char_boundary
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
fn native_is_char_boundary(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(args.len() == 2);

    context.charge(STRING_IS_CHAR_BOUNDARY_BASE)?;

    let i = safely_pop_arg!(args, u64);
    let s_arg = safely_pop_arg!(args, VectorRef);
    let s_ref = s_arg.as_bytes_ref()?;
    let ok = from_utf8_checked(s_ref.as_slice())?.is_char_boundary(i as usize);

    Ok(smallvec![Value::bool(ok)])
}

/***************************************************************************************************
 * native fun internal_sub_string
 *
 *   gas cost: base_cost + unit_cost * sub_string_length_in_bytes
 *
 **************************************************************************************************/
fn native_sub_string(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(args.len() == 3);

    context.charge(STRING_SUB_STRING_BASE)?;

    let j = safely_pop_arg!(args, u64) as usize;
    let i = safely_pop_arg!(args, u64) as usize;

    if j < i {
        // TODO: 将 abort code 迁移到统一错误约定。
        return Err(aptos_native_interface::SafeNativeError::abort(1));
    }

    context.charge(STRING_SUB_STRING_PER_BYTE * NumBytes::new((j - i) as u64))?;

    let s_arg = safely_pop_arg!(args, VectorRef);
    let s_ref = s_arg.as_bytes_ref()?;
    let s_str = from_utf8_checked(s_ref.as_slice())?;
    let v = Value::vector_u8(s_str[i..j].as_bytes().iter().cloned());

    Ok(smallvec![v])
}

/***************************************************************************************************
 * native fun internal_index_of
 *
 *   gas cost: base_cost + unit_cost * bytes_searched
 *
 **************************************************************************************************/
fn native_index_of(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(args.len() == 2);

    context.charge(STRING_INDEX_OF_BASE)?;

    let r_arg = safely_pop_arg!(args, VectorRef);
    let r_ref = r_arg.as_bytes_ref()?;
    let r_str = from_utf8_checked(r_ref.as_slice())?;

    context.charge(STRING_INDEX_OF_PER_BYTE_PATTERN * NumBytes::new(r_str.len() as u64))?;

    let s_arg = safely_pop_arg!(args, VectorRef);
    let s_ref = s_arg.as_bytes_ref()?;
    let s_str = from_utf8_checked(s_ref.as_slice())?;
    let pos = match s_str.find(r_str) {
        Some(size) => size,
        None => s_str.len(),
    };

    // TODO(Gas): 明确搜索算法；理想情况下应类似 KMP，具备 O(n) 复杂度。
    context.charge(STRING_INDEX_OF_PER_BYTE_SEARCHED * NumBytes::new(pos as u64))?;

    Ok(smallvec![Value::u64(pos as u64)])
}

/***************************************************************************************************
 * module
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        ("internal_check_utf8", native_check_utf8 as RawSafeNative),
        ("internal_is_char_boundary", native_is_char_boundary),
        ("internal_sub_string", native_sub_string),
        ("internal_index_of", native_index_of),
    ];

    builder.make_named_natives(natives)
}

fn from_utf8_checked(v: &[u8]) -> PartialVMResult<&str> {
    std::str::from_utf8(v)
        .map_err(|_| PartialVMError::new_invariant_violation("Every string must be UTF-8"))
}
