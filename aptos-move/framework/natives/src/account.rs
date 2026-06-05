// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! account module 的基础 native。
//!
//! 当前仅处理 address 字节解析和历史兼容的 `create_signer` 注册。`create_address`
//! 无类型参数，从参数尾部弹出 `vector<u8>`，扣基础 gas 后尝试构造 `AccountAddress`；
//! 长度不合法返回 Move abort code `NFE_UNABLE_TO_PARSE_ADDRESS`，成功时通过
//! `SmallVec` 返回一个 address。

use crate::create_signer;
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_core_types::{account_address::AccountAddress, gas_algebra::InternalGas};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/***************************************************************************************************
 * native fun create_address
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
#[derive(Debug, Clone)]
pub struct CreateAddressGasParameters {
    pub base: InternalGas,
}

fn native_create_address(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    context.charge(ACCOUNT_CREATE_ADDRESS_BASE)?;

    let bytes = safely_pop_arg!(arguments, Vec<u8>);
    let bytes_len = bytes.len();
    let address = AccountAddress::from_bytes(bytes);
    if let Ok(address) = address {
        Ok(smallvec![Value::address(address)])
    } else {
        Err(SafeNativeError::abort_with_message(
            super::status::NFE_UNABLE_TO_PARSE_ADDRESS,
            format!(
                "Unable to create address from bytes, expected {} bytes, got {}",
                AccountAddress::LENGTH,
                bytes_len,
            ),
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
    let natives = [
        ("create_address", native_create_address as RawSafeNative),
        // 虽然 account.move 中已不再暴露该函数，历史交易 replay 仍需要保留注册。
        ("create_signer", create_signer::native_create_signer),
    ];

    builder.make_named_natives(natives)
}
