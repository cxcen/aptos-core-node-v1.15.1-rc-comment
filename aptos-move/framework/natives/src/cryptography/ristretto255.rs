// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::cryptography::{ristretto255_point, ristretto255_scalar};
use aptos_native_interface::{
    safely_assert_eq, safely_pop_arg, safely_pop_vec_arg, RawSafeNative, SafeNativeBuilder,
    SafeNativeError, SafeNativeResult,
};
use aptos_types::vm_status::StatusCode;
use curve25519_dalek::scalar::Scalar;
use move_binary_format::errors::PartialVMError;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::values::{Reference, StructRef, Value};
use std::collections::VecDeque;

/// 序列化标量的字节数。
pub(crate) const SCALAR_NUM_BYTES: usize = 32;

/// 序列化压缩 Ristretto 点的字节数。
pub(crate) const COMPRESSED_POINT_NUM_BYTES: usize = 32;

pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let mut natives = vec![];

    #[cfg(feature = "testing")]
    natives.extend([(
        "random_scalar_internal",
        ristretto255_scalar::native_scalar_random as RawSafeNative,
    )]);

    natives.extend([
        (
            "point_is_canonical_internal",
            ristretto255_point::native_point_is_canonical as RawSafeNative,
        ),
        (
            "point_identity_internal",
            ristretto255_point::native_point_identity,
        ),
        (
            "point_decompress_internal",
            ristretto255_point::native_point_decompress,
        ),
        (
            "point_clone_internal",
            ristretto255_point::native_point_clone,
        ),
        (
            "point_compress_internal",
            ristretto255_point::native_point_compress,
        ),
        ("point_mul_internal", ristretto255_point::native_point_mul),
        (
            "point_double_mul_internal",
            ristretto255_point::native_double_scalar_mul,
        ),
        ("point_equals", ristretto255_point::native_point_equals),
        ("point_neg_internal", ristretto255_point::native_point_neg),
        ("point_add_internal", ristretto255_point::native_point_add),
        ("point_sub_internal", ristretto255_point::native_point_sub),
        (
            "basepoint_mul_internal",
            ristretto255_point::native_basepoint_mul,
        ),
        (
            "basepoint_double_mul_internal",
            ristretto255_point::native_basepoint_double_mul,
        ),
        (
            // 注意：这个 native 名称本应更明确地带上 *_sha2_512_*。
            "new_point_from_sha512_internal",
            ristretto255_point::native_new_point_from_sha512,
        ),
        (
            "new_point_from_64_uniform_bytes_internal",
            ristretto255_point::native_new_point_from_64_uniform_bytes,
        ),
        (
            "double_scalar_mul_internal",
            ristretto255_point::native_double_scalar_mul,
        ),
        (
            "multi_scalar_mul_internal",
            ristretto255_point::safe_native_multi_scalar_mul_no_floating_point,
        ),
        (
            "scalar_is_canonical_internal",
            ristretto255_scalar::native_scalar_is_canonical,
        ),
        (
            "scalar_invert_internal",
            ristretto255_scalar::native_scalar_invert,
        ),
        // 注意：这个 native 名称本应更明确地带上 *_sha2_512_*。
        (
            "scalar_from_sha512_internal",
            ristretto255_scalar::native_scalar_from_sha512,
        ),
        (
            "scalar_mul_internal",
            ristretto255_scalar::native_scalar_mul,
        ),
        (
            "scalar_add_internal",
            ristretto255_scalar::native_scalar_add,
        ),
        (
            "scalar_sub_internal",
            ristretto255_scalar::native_scalar_sub,
        ),
        (
            "scalar_neg_internal",
            ristretto255_scalar::native_scalar_neg,
        ),
        (
            "scalar_from_u64_internal",
            ristretto255_scalar::native_scalar_from_u64,
        ),
        (
            "scalar_from_u128_internal",
            ristretto255_scalar::native_scalar_from_u128,
        ),
        (
            "scalar_reduced_from_32_bytes_internal",
            ristretto255_scalar::native_scalar_reduced_from_32_bytes,
        ),
        (
            "scalar_uniform_from_64_bytes_internal",
            ristretto255_scalar::native_scalar_uniform_from_64_bytes,
        ),
    ]);

    builder.make_named_natives(natives)
}

/// 从 native 参数栈弹出一个 32 字节 `vector<u8>`。
///
/// Move 包装层应先检查长度；如果这里仍然不是 32 字节，说明 native ABI 或调用约定被破坏，
/// 因此返回 invariant violation，而不是用户可捕获的 Move abort。
pub fn pop_32_byte_slice(arguments: &mut VecDeque<Value>) -> SafeNativeResult<[u8; 32]> {
    let bytes = safely_pop_arg!(arguments, Vec<u8>);

    <[u8; 32]>::try_from(bytes).map_err(|_| {
        SafeNativeError::InvariantViolation(PartialVMError::new(StatusCode::INTERNAL_TYPE_ERROR))
    })
}

/// 从 native 参数栈弹出一个 64 字节 `vector<u8>`。
///
/// 长度不为 64 字节表示调用方未满足 native 前置条件，按 invariant violation 处理。
pub fn pop_64_byte_slice(arguments: &mut VecDeque<Value>) -> SafeNativeResult<[u8; 64]> {
    let bytes = safely_pop_arg!(arguments, Vec<u8>);

    <[u8; 64]>::try_from(bytes).map_err(|_| {
        SafeNativeError::InvariantViolation(PartialVMError::new(StatusCode::INTERNAL_TYPE_ERROR))
    })
}

/// 当 Move 实参是 `vector<u8>` 时，从 native 参数栈弹出并解析成规范编码的标量。
///
/// `VecDeque` 的弹出顺序与 Move 实参顺序相反；调用方必须按 native 内部的 `pop` 顺序读代码。
pub fn pop_scalar_from_bytes(arguments: &mut VecDeque<Value>) -> SafeNativeResult<Scalar> {
    let bytes = safely_pop_arg!(arguments, Vec<u8>);

    scalar_from_valid_bytes(bytes)
}

/// 当 Move 实参是 `vector<vector<u8>>` 时，从 native 参数栈弹出并逐个解析规范编码标量。
pub fn pop_scalars_from_bytes(arguments: &mut VecDeque<Value>) -> SafeNativeResult<Vec<Scalar>> {
    let bytes = safely_pop_vec_arg!(arguments, Vec<u8>);

    bytes
        .into_iter()
        .map(scalar_from_valid_bytes)
        .collect::<SafeNativeResult<Vec<_>>>()
}

/// Move `Scalar` 结构体中的 `data` 字段位于第 0 个字段。
const DATA_FIELD_INDEX: usize = 0;

/// 从 Move `Scalar` 结构体取出 curve25519-dalek `Scalar`。
///
/// Move 层维护的 `Scalar` 必须只包含 32 字节规范编码；字段布局或字节长度错误是
/// native/Move 包装层的不变式错误。
pub fn scalar_from_struct(move_scalar: Value) -> SafeNativeResult<Scalar> {
    let move_struct = move_scalar.value_as::<StructRef>()?;

    let bytes_field_ref = move_struct
        .borrow_field(DATA_FIELD_INDEX)?
        .value_as::<Reference>()?;

    let scalar_bytes = bytes_field_ref.read_ref()?.value_as::<Vec<u8>>()?;

    scalar_from_valid_bytes(scalar_bytes)
}

/// 从已经假定为规范编码的字节构造 curve25519-dalek `Scalar`。
///
/// 这里使用 `Scalar::from_bits` 后立刻断言 `is_canonical()`；它不是公开的“尝试解析”接口。
/// 如果调用方不能证明输入已规范编码，必须先走 `native_scalar_is_canonical` 或等价检查。
pub fn scalar_from_valid_bytes(bytes: Vec<u8>) -> SafeNativeResult<Scalar> {
    // Move `Scalar` 的长度必须恰好是 32 字节；否则表示 native 不变式被破坏。
    let slice = <[u8; 32]>::try_from(bytes).map_err(|_| {
        SafeNativeError::InvariantViolation(PartialVMError::new(StatusCode::INTERNAL_TYPE_ERROR))
    })?;

    // 注意：`from_bits` 会清除 `slice` 的最高位，所以下面的规范性断言不能省略。
    let s = Scalar::from_bits(slice);

    safely_assert_eq!(s.is_canonical(), true);

    Ok(s)
}
