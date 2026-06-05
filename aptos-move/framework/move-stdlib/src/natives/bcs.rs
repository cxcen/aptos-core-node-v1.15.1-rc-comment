// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! BCS 相关 native。
//!
//! `to_bytes<T>(&T)` 和 serialized size 系列从尾部弹出引用参数，通过 VM context 构造
//! type layout，并使用 `ValueSerDeContext` 序列化。layout/序列化失败按 Move 侧
//! `NFE_BCS_SERIALIZATION_FAILURE` abort；lazy loading 模式下 layout 构造错误直接传播，
//! 避免把依赖限制和 out-of-gas 叠加成错误类别不清的二次扣费。

use aptos_gas_schedule::gas_params::natives::move_stdlib::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use aptos_types::on_chain_config::TimedFeatureFlag;
use move_core_types::{
    gas_algebra::{NumBytes, NumTypeNodes},
    language_storage::{OPTION_NONE_TAG, OPTION_SOME_TAG},
    vm_status::sub_status::NFE_BCS_SERIALIZATION_FAILURE,
};
use move_vm_runtime::{constant_serialized_size, native_functions::NativeFunction};
use move_vm_types::{
    loaded_data::runtime_types::Type,
    natives::function::PartialVMResult,
    value_serde::ValueSerDeContext,
    values::{values_impl::Reference, Struct, Value},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

pub fn create_option_u64(enum_option_enabled: bool, value: Option<u64>) -> Value {
    if enum_option_enabled {
        match value {
            Some(value) => Value::struct_(Struct::pack_variant(OPTION_SOME_TAG, vec![Value::u64(
                value,
            )])),
            None => Value::struct_(Struct::pack_variant(OPTION_NONE_TAG, vec![])),
        }
    } else {
        Value::struct_(Struct::pack(vec![Value::vector_u64(value)]))
    }
}

/***************************************************************************************************
 * native fun to_bytes
 *
 *   gas cost: size_of(val_type) * input_unit_cost +        | get type layout
 *             size_of(val) * input_unit_cost +             | serialize value
 *             max(size_of(output), 1) * output_unit_cost
 *
 *             If any of the first two steps fails, a partial cost + an additional failure_cost
 *             will be charged.
 *
 **************************************************************************************************/
/// Move `native public fun to_bytes<T>(&T): vector<u8>` 的 Rust 实现。
fn native_to_bytes(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.len() == 1);
    debug_assert!(args.len() == 1);

    let ref_to_val = safely_pop_arg!(args, Reference);
    let arg_type = &ty_args[0];

    let layout = if context.get_feature_flags().is_lazy_loading_enabled() {
        // lazy loading 下 layout 错误多半来自 metering/依赖限制，直接传播，避免重映射。
        // 这意味着很深/很大的 layout 构造失败可能不会额外扣失败 gas；普通执行也已有
        // 类似语义，并且 out-of-gas 后继续扣 gas 没有意义。
        //
        // 例：layout 构造撞到依赖限制；若再执行 `context.charge(BCS_TO_BYTES_FAILURE)?`，
        // 可能同时命中 out-of-gas 和依赖限制。
        context.type_to_type_layout(arg_type)?
    } else {
        match context.type_to_type_layout(arg_type) {
            Ok(layout) => layout,
            Err(_) => {
                context.charge(BCS_TO_BYTES_FAILURE)?;
                return Err(SafeNativeError::abort(NFE_BCS_SERIALIZATION_FAILURE));
            },
        }
    };

    // TODO(#14175): 读取引用会深拷贝，后续可实现更高效的序列化路径。
    let val = ref_to_val.read_ref()?;

    let function_value_extension = context.function_value_extension();
    let max_value_nest_depth = context.max_value_nest_depth();
    let serialized_value = match ValueSerDeContext::new(max_value_nest_depth)
        .with_legacy_signer()
        .with_func_args_deserialization(&function_value_extension)
        .serialize(&val, &layout)?
    {
        Some(serialized_value) => serialized_value,
        None => {
            context.charge(BCS_TO_BYTES_FAILURE)?;
            return Err(SafeNativeError::abort(NFE_BCS_SERIALIZATION_FAILURE));
        },
    };
    context
        .charge(BCS_TO_BYTES_PER_BYTE_SERIALIZED * NumBytes::new(serialized_value.len() as u64))?;

    Ok(smallvec![Value::vector_u8(serialized_value)])
}

/***************************************************************************************************
 * native fun serialized_size
 *
 *   gas cost: size_of(output)
 *
 *   如果获取 type layout 或序列化失败，会额外扣 failure cost。
 *
 **************************************************************************************************/
fn native_serialized_size(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.len() == 1);
    debug_assert!(args.len() == 1);

    context.charge(BCS_SERIALIZED_SIZE_BASE)?;

    let reference = safely_pop_arg!(args, Reference);
    let ty = &ty_args[0];

    let serialized_size = match serialized_size_impl(context, reference, ty) {
        Ok(serialized_size) => serialized_size as u64,
        Err(_) => {
            context.charge(BCS_SERIALIZED_SIZE_FAILURE)?;

            // 与 bcs::to_bytes 复用同一个 abort code。
            return Err(SafeNativeError::abort(NFE_BCS_SERIALIZATION_FAILURE));
        },
    };
    context.charge(BCS_SERIALIZED_SIZE_PER_BYTE_SERIALIZED * NumBytes::new(serialized_size))?;

    Ok(smallvec![Value::u64(serialized_size)])
}

fn serialized_size_impl(
    context: &mut SafeNativeContext,
    reference: Reference,
    ty: &Type,
) -> PartialVMResult<usize> {
    // TODO(#14175): 读取引用会深拷贝，后续可实现更高效的 size 计算路径。
    let value = reference.read_ref()?;
    let ty_layout = context.type_to_type_layout(ty)?;

    let function_value_extension = context.function_value_extension();
    let max_value_nest_depth = context.max_value_nest_depth();
    ValueSerDeContext::new(max_value_nest_depth)
        .with_legacy_signer()
        .with_func_args_deserialization(&function_value_extension)
        .with_delayed_fields_serde()
        .serialized_size(&value, &ty_layout)
}

fn native_constant_serialized_size(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    _args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.len() == 1);

    context.charge(BCS_CONSTANT_SERIALIZED_SIZE_BASE)?;

    let ty = &ty_args[0];
    let ty_layout = context.type_to_type_layout(ty)?;

    let use_local_struct_cache =
        context.timed_feature_enabled(TimedFeatureFlag::ConstantSerializedSizeLocalCache);
    let (visited_count, serialized_size_result) =
        constant_serialized_size(&ty_layout, use_local_struct_cache);
    context
        .charge(BCS_CONSTANT_SERIALIZED_SIZE_PER_TYPE_NODE * NumTypeNodes::new(visited_count))?;

    let enum_option_enabled = context.get_feature_flags().is_enum_option_enabled();
    let result = match serialized_size_result {
        Ok(value) => create_option_u64(enum_option_enabled, value.map(|v| v as u64)),
        Err(_) => {
            context.charge(BCS_SERIALIZED_SIZE_FAILURE)?;

            // 与 bcs::to_bytes 复用同一个 abort code。
            return Err(SafeNativeError::abort(NFE_BCS_SERIALIZATION_FAILURE));
        },
    };

    Ok(smallvec![result])
}

/***************************************************************************************************
 * module
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let funcs = [
        ("to_bytes", native_to_bytes as RawSafeNative),
        ("serialized_size", native_serialized_size),
        ("constant_serialized_size", native_constant_serialized_size),
    ];

    builder.make_named_natives(funcs)
}
