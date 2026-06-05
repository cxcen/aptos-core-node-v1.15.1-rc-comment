// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_binary_format::errors::PartialVMError;
use move_core_types::{
    account_address::AccountAddress, gas_algebra::NumBytes, identifier::Identifier,
    language_storage::ModuleId, vm_status::StatusCode,
};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Reference, StructRef, Value, VectorRef},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

mod abort_codes {
    /// String 不是合法的 Move identifier。
    pub const EINVALID_IDENTIFIER: u64 = 1;
    /// FunctionInfo 指向的函数在链上不存在或不能被本 native 加载。
    pub const EINVALID_FUNCTION: u64 = 2;
}

// 从 Move 的 &String 值中取出 Identifier。字段布局/引用读取错误表示 VM invariant
// violation；bytes 不是合法 Move identifier（包括 UTF-8 或语法不合法）时，按 Move
// abort 返回给合约层。
fn identifier_from_ref(v: Value) -> SafeNativeResult<Identifier> {
    let bytes = v
        .value_as::<StructRef>()
        .and_then(|s| s.borrow_field(0))
        .and_then(|v| v.value_as::<VectorRef>())
        .map_err(SafeNativeError::InvariantViolation)?
        .as_bytes_ref()?
        .to_vec();
    Identifier::from_utf8(bytes).map_err(|_| {
        SafeNativeError::abort_with_message(
            abort_codes::EINVALID_IDENTIFIER,
            "String is not a valid Move identifier",
        )
    })
}

pub(crate) fn extract_function_info(
    arguments: &mut VecDeque<Value>,
) -> SafeNativeResult<(ModuleId, Identifier)> {
    // natives 的实参从 VecDeque 尾部弹出；调用者若传入 (lhs, rhs)，这里第一次弹到 rhs。
    // FunctionInfo 的三个字段分别是 module address、module name、function name。
    match arguments.pop_back() {
        Some(val) => match val.value_as::<StructRef>() {
            Ok(v) => {
                let module_address = v
                    .borrow_field(0)
                    .and_then(|v| v.value_as::<Reference>())
                    .and_then(|v| v.read_ref())
                    .and_then(|v| v.value_as::<AccountAddress>())
                    .map_err(SafeNativeError::InvariantViolation)?;

                let module_name = identifier_from_ref(
                    v.borrow_field(1)
                        .map_err(SafeNativeError::InvariantViolation)?,
                )?;

                let func_name = identifier_from_ref(
                    v.borrow_field(2)
                        .map_err(SafeNativeError::InvariantViolation)?,
                )?;
                Ok((ModuleId::new(module_address, module_name), func_name))
            },
            Err(e) => Err(SafeNativeError::InvariantViolation(e)),
        },
        None => Err(SafeNativeError::InvariantViolation(PartialVMError::new(
            StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
        ))),
    }
}

/***************************************************************************************************
 * native fun check_dispatch_type_compatibility_impl
 *
 *   当 rhs 的类型参数能力、返回类型与 lhs 一致，且 rhs 的参数列表等于 lhs 去掉最后一个
 *   &FunctionInfo 参数后的参数列表时返回 true。rhs 还必须是 public、非 native，且不能
 *   与 lhs 位于同一个模块。
 *
 *   参数弹栈：先从尾部取 rhs FunctionInfo，再取 lhs FunctionInfo。字符串字段不合法会
 *   触发 Move abort；FunctionInfo 结构不符合预期或字段引用读取失败属于 invariant
 *   violation。
 *
 *   gas 计费：base_cost；后续加载 lhs/rhs 模块与复制 module id/function name 的精确
 *   计费模式仍待补齐。
 *
 **************************************************************************************************/
fn native_check_dispatch_type_compatibility_impl(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(arguments.len() == 2);

    // TODO: 补齐这里的精确 gas 计费方案。
    //
    // 这里需要加载 lhs/rhs 模块，并复制 module id 与 function name 的字节。
    context.charge(FUNCTION_INFO_CHECK_DISPATCH_TYPE_COMPATIBILITY_IMPL_BASE)?;

    let (rhs, rhs_id) = {
        let (module, func) = extract_function_info(&mut arguments)?;

        let check_visited = |a, n| {
            let special_addresses_considered_visited =
                context.get_feature_flags().is_account_abstraction_enabled()
                    || context
                        .get_feature_flags()
                        .is_derivable_account_abstraction_enabled();
            if special_addresses_considered_visited {
                context
                    .traversal_context()
                    .check_is_special_or_visited(a, n)
            } else {
                context.traversal_context().legacy_check_visited(a, n)
            }
        };

        check_visited(module.address(), module.name()).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::EINVALID_FUNCTION,
                format!(
                    "Module {}::{} is not loaded prior to native dispatch",
                    module.address(),
                    module.name()
                ),
            )
        })?;

        let function = context.load_function(&module, &func).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::EINVALID_FUNCTION,
                format!(
                    "Cannot load RHS function: {}::{}::{}",
                    module.address(),
                    module.name(),
                    func
                ),
            )
        })?;

        (function, module)
    };

    let (lhs, lhs_id, lhs_func_name) = {
        let (module, func) = extract_function_info(&mut arguments)?;

        let function = context.load_function(&module, &func).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::EINVALID_FUNCTION,
                format!(
                    "Cannot load LHS function: {}::{}::{}",
                    module.address(),
                    module.name(),
                    func
                ),
            )
        })?;

        (function, module, func)
    };

    if lhs.param_tys().is_empty() {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::EINVALID_FUNCTION,
            format!(
                "Expected LHS function {}::{}::{} to have 1 or more parameters",
                lhs_id.address(),
                lhs_id.name(),
                lhs_func_name
            ),
        ));
    }

    Ok(smallvec![Value::bool(
        rhs.ty_param_abilities() == lhs.ty_param_abilities()
            && rhs.return_tys() == lhs.return_tys()
            && &lhs.param_tys()[0..lhs.param_count() - 1] == rhs.param_tys()
            && rhs.is_public()
            && !rhs.is_native()
            && lhs_id != rhs_id
    )])
}

/***************************************************************************************************
 * native fun is_identifier
 *
 *   判断传入的 bytes 是否是 UTF-8 且构成合法 Move identifier。
 *
 *   参数弹栈：从尾部弹出 &vector<u8>/&String 内部 bytes 引用；取 bytes 失败是
 *   invariant violation。非法 UTF-8 或非法 identifier 不 abort，只返回 false。
 *
 *   gas 计费：base_cost + unit_cost * num_of_bytes，在读取 bytes 后按长度扣费。
 *
 **************************************************************************************************/
fn native_is_identifier(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(arguments.len() == 1);

    let s_arg = safely_pop_arg!(arguments, VectorRef);
    let s_ref = s_arg.as_bytes_ref()?;

    context.charge(
        FUNCTION_INFO_CHECK_IS_IDENTIFIER_BASE
            + FUNCTION_INFO_CHECK_IS_IDENTIFIER_PER_BYTE
                * NumBytes::new(s_ref.as_slice().len() as u64),
    )?;

    let result = if let Ok(str) = std::str::from_utf8(&s_ref) {
        Identifier::is_valid(str)
    } else {
        false
    };

    Ok(smallvec![Value::bool(result)])
}

/***************************************************************************************************
 * native fun load_function_impl
 *
 *   加载 FunctionInfo 指向的模块并为其依赖扣 gas。
 *
 *   参数弹栈：从尾部弹出一个 FunctionInfo。FunctionInfo 结构错误是 invariant violation；
 *   identifier 字段非法会 Move abort。
 *
 *   gas 计费：base_cost + function 的传递依赖大小。若 native context 可直接访问 gas
 *   meter，则在这里 charge_gas_for_dependencies；旧流程返回 LoadModule，让 VM 在模块
 *   加载路径上扣费。
 *
 **************************************************************************************************/
fn native_load_function_impl(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(arguments.len() == 1);

    context.charge(FUNCTION_INFO_LOAD_FUNCTION_BASE)?;
    let (module_name, _) = extract_function_info(&mut arguments)?;

    if context.has_direct_gas_meter_access_in_native_context() {
        context.charge_gas_for_dependencies(module_name)?;
        Ok(smallvec![])
    } else {
        // 旧流程：VM 会在模块加载时扣 gas，本 native 通过 LoadModule 通知 VM。
        Err(SafeNativeError::LoadModule { module_name })
    }
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        (
            "check_dispatch_type_compatibility_impl",
            native_check_dispatch_type_compatibility_impl as RawSafeNative,
        ),
        ("is_identifier", native_is_identifier),
        ("load_function_impl", native_load_function_impl),
    ];

    builder.make_named_natives(natives)
}
