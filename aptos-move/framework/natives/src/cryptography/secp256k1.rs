// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! secp256k1 ECDSA recovery native。
//!
//! 参数按逆序弹出：signature、recovery_id、32 字节 message hash。message、recovery id
//! 或 64 字节 compact signature 反序列化失败是 Move invalid-argument abort；曲线恢复
//! 失败则返回 `(empty_bytes, false)`，成功返回未压缩公钥去掉 0x04 前缀后的 64 字节
//! x/y 坐标和 `true`。

use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_core_types::gas_algebra::NumArgs;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/// 反序列化失败 abort code（0x01 == INVALID_ARGUMENT）。
/// NOTE: 必须和 Move 实现中的错误码保持一致。
pub mod abort_codes {
    pub const NFE_DESERIALIZE: u64 = 0x01_0001;
}

/***************************************************************************************************
 * native fun secp256k1_recover
 *
 *   gas cost: base_cost +? ecdsa_recover
 *
 **************************************************************************************************/
fn native_ecdsa_recover(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(_ty_args.is_empty());
    debug_assert!(arguments.len() == 3);

    let signature = safely_pop_arg!(arguments, Vec<u8>);
    let recovery_id = safely_pop_arg!(arguments, u8);
    let msg = safely_pop_arg!(arguments, Vec<u8>);

    context.charge(SECP256K1_BASE)?;

    // NOTE(Gas): 视为 O(1)。实际是 O(|msg|) 反序列化，但 message 固定为 32 字节。
    let msg = match libsecp256k1::Message::parse_slice(&msg) {
        Ok(msg) => msg,
        Err(_) => {
            return Err(SafeNativeError::abort_with_message(
                abort_codes::NFE_DESERIALIZE,
                "Message must be exactly 32 bytes",
            ));
        },
    };

    // NOTE(Gas): recovery id 解析为 O(1)。
    let rid = match libsecp256k1::RecoveryId::parse(recovery_id) {
        Ok(rid) => rid,
        Err(_) => {
            return Err(SafeNativeError::abort_with_message(
                abort_codes::NFE_DESERIALIZE,
                "Recovery ID must be 0, 1, 2, or 3",
            ));
        },
    };

    // NOTE(Gas): compact signature 固定 64 字节，反序列化按 O(1) 计费。
    let sig = match libsecp256k1::Signature::parse_standard_slice(&signature) {
        Ok(sig) => sig,
        Err(_) => {
            return Err(SafeNativeError::abort_with_message(
                abort_codes::NFE_DESERIALIZE,
                "Signature must be exactly 64 bytes",
            ));
        },
    };

    context.charge(SECP256K1_ECDSA_RECOVER * NumArgs::one())?;

    // NOTE(Gas): O(1)，核心是 size-2 multi-scalar multiplication。
    match libsecp256k1::recover(&msg, &sig, &rid) {
        Ok(pk) => Ok(smallvec![
            Value::vector_u8(pk.serialize()[1..].to_vec()),
            Value::bool(true)
        ]),
        Err(_) => Ok(smallvec![Value::vector_u8([0u8; 0]), Value::bool(false)]),
    }
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [(
        "ecdsa_recover_internal",
        native_ecdsa_recover as RawSafeNative,
    )];

    builder.make_named_natives(natives)
}
