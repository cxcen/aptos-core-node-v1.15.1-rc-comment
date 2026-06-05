// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! account abstraction 的动态认证 native。
//!
//! 该 native 不直接调用目标 Move 函数，而是在扣除 dispatch 基础 gas 后返回
//! `SafeNativeError::FunctionDispatch`，让 VM 按给定 module/function/type args/args
//! 继续执行。若目标 module 未在本交易 traversal context 中预先计费并访问过，则使用
//! 兼容旧 Move abort code 的 `SafeNativeError::abort_with_message`，不是 Rust panic。

use super::function_info::extract_function_info;
use aptos_gas_schedule::gas_params::natives::aptos_framework::DISPATCHABLE_AUTHENTICATE_DISPATCH_BASE;
use aptos_native_interface::{
    RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::SmallVec;
use std::collections::VecDeque;

mod abort_codes {
    /// 兼容 Move 侧历史错误码：目标 module 未满足 dispatch 前置条件。
    pub const ENOT_MASTER_SIGNER: u64 = 4;
}

/***************************************************************************************************
 * native fun dispatchable_authenticate
 *
 *   根据最后一个 FunctionInfo 参数把控制流交还给 VM。所有 dispatch native 共用
 *   这一实现；module 加载成本在前序 traversal 中已经扣过，因此这里只收固定 gas。
 *
 **************************************************************************************************/
pub(crate) fn native_dispatch(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let (module_name, func_name) = extract_function_info(&mut arguments)?;

    // 确认目标 module 已在本交易中被特殊允许或访问过，避免 native dispatch 绕过加载计费。
    context
        .traversal_context()
        .check_is_special_or_visited(module_name.address(), module_name.name())
        .map_err(|_| {
            // 这里保留历史 abort code，但语义上是 module loading / traversal 前置条件失败。
            SafeNativeError::abort_with_message(
                abort_codes::ENOT_MASTER_SIGNER,
                format!(
                    "Module {}::{} is not loaded prior to native dispatch",
                    module_name.address(),
                    module_name.name()
                ),
            )
        })?;

    context.charge(DISPATCHABLE_AUTHENTICATE_DISPATCH_BASE)?;

    // 用 `FunctionDispatch` 作为控制信号，让 VM 发起真实函数调用；这不是 Move abort。
    Err(SafeNativeError::FunctionDispatch {
        module_name,
        func_name,
        ty_args: ty_args.to_vec(),
        args: arguments.into_iter().collect(),
    })
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [(
        "dispatchable_authenticate",
        native_dispatch as RawSafeNative,
    )];

    builder.make_named_natives(natives)
}
