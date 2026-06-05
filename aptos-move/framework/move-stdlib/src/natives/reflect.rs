// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! reflection native。
//!
//! `native_resolve` 接收 address、module name、function name 和一个函数类型参数，
//! 先扣 base gas，再把 Move `String` 转成 `Identifier` 并调用 loader resolver。
//! 解析成功返回 `Result::Ok(closure)`，普通解析失败返回 `Result::Err(code)`；type arg
//! 数量或 String 结构不符合 native ABI 时才是 invariant violation。

use crate::natives::result;
use aptos_gas_schedule::gas_params::natives::aptos_framework::REFLECT_RESOLVE_BASE;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    natives::function::PartialVMError,
    values::{Struct, StructRef, Value, VectorRef},
};
use smallvec::{smallvec, SmallVec};
use std::{collections::VecDeque, iter};

const INVALID_IDENTIFIER: u16 = 0;

fn native_resolve(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    // 在解析参数和 loader 查找前先扣 base gas。
    context.charge(REFLECT_RESOLVE_BASE)?;

    // 处理类型参数和普通参数；普通参数按尾部逆序弹出。
    debug_assert!(ty_args.len() == 1);
    let Some(fun_ty) = ty_args.first() else {
        return Err(SafeNativeError::InvariantViolation(
            PartialVMError::new_invariant_violation("wrong number of type arguments"),
        ));
    };

    debug_assert!(args.len() == 3);
    let Some(fun_name) = identifier_from_string(safely_pop_arg!(args))? else {
        return Ok(smallvec![result::err_result(pack_err(INVALID_IDENTIFIER))]);
    };
    let Some(mod_name) = identifier_from_string(safely_pop_arg!(args))? else {
        return Ok(smallvec![result::err_result(pack_err(INVALID_IDENTIFIER))]);
    };
    let addr = safely_pop_arg!(args, AccountAddress);
    let mod_id = ModuleId::new(addr, mod_name);

    // loader context 负责 resolve 过程中的额外计费和类型检查；成功时返回无捕获 closure。
    match context
        .loader_context()
        .resolve_function(&mod_id, &fun_name, fun_ty)?
    {
        Ok(fun) => {
            // 返回无捕获参数的 closure。
            Ok(smallvec![result::ok_result(Value::closure(
                fun,
                iter::empty()
            ))])
        },
        Err(e) => Ok(smallvec![result::err_result(pack_err(e as u16))]),
    }
}

/// 从 Move `&String` 值中提取 `Identifier`；非法 UTF-8/标识符返回 None。
fn identifier_from_string(v: Value) -> SafeNativeResult<Option<Identifier>> {
    let bytes = v
        .value_as::<StructRef>()
        .and_then(|s| s.borrow_field(0))
        .and_then(|v| v.value_as::<VectorRef>())
        .map_err(SafeNativeError::InvariantViolation)?
        .as_bytes_ref()?
        .to_vec();
    Ok(Identifier::from_utf8(bytes).ok())
}

fn pack_err(err: u16) -> Value {
    Value::struct_(Struct::pack_variant(err, vec![]))
}

pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [("native_resolve", native_resolve as RawSafeNative)];
    builder.make_named_natives(natives)
}
