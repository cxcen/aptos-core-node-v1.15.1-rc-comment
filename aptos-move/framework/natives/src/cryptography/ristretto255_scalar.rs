// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::cryptography::{
    ristretto255::{pop_32_byte_slice, pop_64_byte_slice, pop_scalar_from_bytes, SCALAR_NUM_BYTES},
    ristretto255_point::E_RISTRETTO255_SCALAR_INVALID_BYTES_LENGTH,
};
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_assert_eq, safely_pop_arg, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use curve25519_dalek::scalar::Scalar;
use move_core_types::gas_algebra::{NumArgs, NumBytes};
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
#[cfg(feature = "testing")]
use rand::thread_rng;
#[cfg(feature = "testing")]
use rand_core::RngCore;
use sha2::Sha512;
use smallvec::{smallvec, SmallVec};
use std::{
    collections::VecDeque,
    convert::TryFrom,
    ops::{Add, Mul, Neg, Sub},
};

#[cfg(feature = "testing")]
/// 仅测试模式导出的 native，不收取 gas。
pub(crate) fn native_scalar_random(
    _context: &mut SafeNativeContext,
    _ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(_ty_args.is_empty());
    debug_assert!(args.is_empty());

    let mut rng = thread_rng();

    // 手动生成 64 字节随机数，因为 curve25519-dalek-ng 的 `Scalar::random`
    // 与本 crate 使用的 `rand-0.7.3` 依赖不兼容。
    let mut scalar_bytes = [0u8; 64];
    rng.fill_bytes(&mut scalar_bytes);

    let scalar = Scalar::from_bytes_mod_order_wide(&scalar_bytes);

    Ok(smallvec![Value::vector_u8(scalar.to_bytes())])
}

pub(crate) fn native_scalar_is_canonical(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // 参数顺序：Move 传入一个 `vector<u8>`；先按固定成本计费，再检查是否为 32 字节规范标量编码。
    context.charge(RISTRETTO255_SCALAR_IS_CANONICAL * NumArgs::one())?;

    let bytes = safely_pop_arg!(arguments, Vec<u8>);
    if bytes.len() != SCALAR_NUM_BYTES {
        return Ok(smallvec![Value::bool(false)]);
    }

    let bytes_slice = <[u8; SCALAR_NUM_BYTES]>::try_from(bytes.as_slice()).map_err(|_| {
        SafeNativeError::abort_with_message(
            E_RISTRETTO255_SCALAR_INVALID_BYTES_LENGTH,
            "Invalid Ristretto scalar bytes length",
        )
    })?;

    let s = Scalar::from_canonical_bytes(bytes_slice);

    // TODO：可以直接在 `bytes` 上做 bit 检查来加速吗？
    Ok(smallvec![Value::bool(s.is_some())])
}

pub(crate) fn native_scalar_invert(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // 输入必须是 Move 层已经确认过的规范标量字节；解析失败属于 invariant violation。
    context.charge(RISTRETTO255_SCALAR_INVERT * NumArgs::one())?;

    let s = pop_scalar_from_bytes(&mut arguments)?;

    // 求逆并返回规范 32 字节编码；零标量的求逆语义沿用 curve25519-dalek。
    Ok(smallvec![Value::vector_u8(s.invert().to_bytes().to_vec())])
}

// 注意：这个 native 名称本应更明确地带上 *_sha2_512_*。
pub(crate) fn native_scalar_from_sha512(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    let bytes = safely_pop_arg!(arguments, Vec<u8>);

    // 先弹出任意长度消息，以消息长度计 SHA-512 per-byte gas，再从 hash 输出归约到标量。
    context.charge(
        RISTRETTO255_SCALAR_UNIFORM_FROM_64_BYTES * NumArgs::one()
            + RISTRETTO255_SHA512_PER_HASH * NumArgs::one()
            + RISTRETTO255_SHA512_PER_BYTE * NumBytes::new(bytes.len() as u64),
    )?;

    let s = Scalar::hash_from_bytes::<Sha512>(bytes.as_slice());

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_mul(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 2);

    // `VecDeque` 弹栈顺序与 Move 实参相反：先弹右操作数 b，再弹左操作数 a。
    context.charge(RISTRETTO255_SCALAR_MUL * NumArgs::one())?;

    let b = pop_scalar_from_bytes(&mut arguments)?;
    let a = pop_scalar_from_bytes(&mut arguments)?;

    let s = a.mul(b);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_add(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 2);

    // `VecDeque` 弹栈顺序与 Move 实参相反：先弹 b，再弹 a，返回 a + b。
    context.charge(RISTRETTO255_SCALAR_ADD * NumArgs::one())?;

    let b = pop_scalar_from_bytes(&mut arguments)?;
    let a = pop_scalar_from_bytes(&mut arguments)?;

    let s = a.add(b);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_sub(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 2);

    // `VecDeque` 弹栈顺序与 Move 实参相反：先弹 b，再弹 a，返回 a - b。
    context.charge(RISTRETTO255_SCALAR_SUB * NumArgs::one())?;

    let b = pop_scalar_from_bytes(&mut arguments)?;
    let a = pop_scalar_from_bytes(&mut arguments)?;

    let s = a.sub(b);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_neg(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // 单参数 native：先解析规范标量字节，再按固定成本计费并返回 -a。
    let a = pop_scalar_from_bytes(&mut arguments)?;

    context.charge(RISTRETTO255_SCALAR_NEG * NumArgs::one())?;

    let s = a.neg();

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_from_u64(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // u64 到标量的转换总是合法，结果按群阶取规范编码。
    let num = safely_pop_arg!(arguments, u64);

    context.charge(RISTRETTO255_SCALAR_FROM_U64 * NumArgs::one())?;

    let s = Scalar::from(num);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_from_u128(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // u128 到标量的转换总是合法，结果按群阶取规范编码。
    let num = safely_pop_arg!(arguments, u128);

    context.charge(RISTRETTO255_SCALAR_FROM_U128 * NumArgs::one())?;

    let s = Scalar::from(num);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_reduced_from_32_bytes(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(arguments.len(), 1);

    // 输入必须恰好 32 字节；长度错误表示 Move 包装层违反 native 前置条件。
    let bytes_slice = pop_32_byte_slice(&mut arguments)?;

    context.charge(RISTRETTO255_SCALAR_REDUCED_FROM_32_BYTES * NumArgs::one())?;

    let s = Scalar::from_bytes_mod_order(bytes_slice);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}

pub(crate) fn native_scalar_uniform_from_64_bytes(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(_ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 输入必须恰好 64 字节均匀字节串；长度错误按 invariant violation 处理。
    let bytes_slice = pop_64_byte_slice(&mut args)?;

    context.charge(RISTRETTO255_SCALAR_UNIFORM_FROM_64_BYTES * NumArgs::one())?;

    let s = Scalar::from_bytes_mod_order_wide(&bytes_slice);

    Ok(smallvec![Value::vector_u8(s.to_bytes().to_vec())])
}
