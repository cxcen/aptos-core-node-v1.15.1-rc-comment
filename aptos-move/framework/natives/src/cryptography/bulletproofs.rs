// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(feature = "testing")]
use crate::cryptography::ristretto255::{pop_scalar_from_bytes, pop_scalars_from_bytes};
use crate::cryptography::ristretto255_point::{get_point_handle, NativeRistrettoPointContext};
use aptos_crypto::bulletproofs::MAX_RANGE_BITS;
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, safely_pop_vec_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext,
    SafeNativeError, SafeNativeResult,
};
use bulletproofs::{BulletproofGens, PedersenGens};
#[cfg(feature = "testing")]
use byteorder::{ByteOrder, LittleEndian};
use curve25519_dalek::ristretto::CompressedRistretto;
use merlin::Transcript;
use move_core_types::gas_algebra::{NumArgs, NumBytes};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{StructRef, Value},
};
use once_cell::sync::Lazy;
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

pub mod abort_codes {
    /// 反序列化失败时使用的 abort code（高位 0x01 == INVALID_ARGUMENT）。
    /// 注意：必须与 Move 实现中的常量保持一致。
    pub const NFE_DESERIALIZE_RANGE_PROOF: u64 = 0x01_0001;

    /// range proof 输入值超出支持范围时使用的 abort code。
    /// 注意：必须与 Move 实现中的常量保持一致。
    pub const NFE_VALUE_OUTSIDE_RANGE: u64 = 0x01_0002;

    /// 请求的 bit range 不受支持时使用的 abort code。
    /// 注意：必须与 Move 实现中的常量保持一致。
    pub const NFE_RANGE_NOT_SUPPORTED: u64 = 0x01_0003;

    /// 请求的 batch size 不受支持时使用的 abort code。
    /// 注意：必须与 Move 实现中的常量保持一致。
    pub const NFE_BATCH_SIZE_NOT_SUPPORTED: u64 = 0x01_0004;

    /// values 与 blinding factors 向量长度不一致时使用的 abort code。
    /// 注意：必须与 Move 实现中的常量保持一致。
    pub const NFE_VECTOR_LENGTHS_MISMATCH: u64 = 0x01_0005;

    /// verify range proof 的随机基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_VERIFY_RAND_BASE: u64 = 0x0A_0001;
    /// verify range proof 的值基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_VERIFY_VAL_BASE: u64 = 0x0A_0002;
    /// verify batch range proof 的随机基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_VERIFY_BATCH_RAND_BASE: u64 = 0x0A_0003;
    /// verify batch range proof 的值基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_VERIFY_BATCH_VAL_BASE: u64 = 0x0A_0004;
    /// prove range proof 的随机基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_PROVE_RAND_BASE: u64 = 0x0A_0005;
    /// prove range proof 的值基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_PROVE_VAL_BASE: u64 = 0x0A_0006;
    /// 单个 range proof prover 内部失败。
    pub const NFE_PROVER_SINGLE_FAILED: u64 = 0x0A_0007;
    /// prove batch range proof 的随机基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_PROVE_BATCH_RAND_BASE: u64 = 0x0A_0008;
    /// prove batch range proof 的值基点 RistrettoPoint handle 无效。
    pub const NFE_INVALID_POINT_PROVE_BATCH_VAL_BASE: u64 = 0x0A_0009;
    /// 批量 range proof prover 内部失败。
    pub const NFE_PROVER_BATCH_FAILED: u64 = 0x0A_000A;
    /// verify gas 计费遇到不支持的 `(batch_size, bit_length)` 组合。
    pub const NFE_VERIFY_BATCH_BITS_UNSUPPORTED: u64 = 0x0A_000B;
}

/// Bulletproofs 库当前只允许证明 `[0, 2^{num_bits})`，且 `num_bits` 为 8、16、32 或 64。
///
/// 不支持的 bit length 是用户输入错误，native 返回 Move abort，而不是 verification `false`。
fn is_supported_number_of_bits(num_bits: usize) -> bool {
    matches!(num_bits, 8 | 16 | 32 | 64)
}

/// Bulletproofs 库只允许 batch size 为 1、2、4、8 或 16。
///
/// power-of-two 限制并不理想；应用层可让 verifier 追加对 0 的 Pedersen commitment 来补齐。
/// TODO：这条限制可能已经不再成立，考虑放宽。
fn is_supported_batch_size(batch_size: usize) -> bool {
    matches!(batch_size, 1 | 2 | 4 | 8 | 16)
}

/// Bulletproof range proof 系统的公共参数，单个和批量证明共用。
///
/// `party_capacity` 参数是最大 batch size。
/// TODO：如 `is_supported_batch_size` 所述，考虑在保持向后兼容的前提下放宽限制。
static BULLETPROOF_GENERATORS: Lazy<BulletproofGens> =
    Lazy::new(|| BulletproofGens::new(MAX_RANGE_BITS, 16));

fn native_verify_range_proof(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 6);

    // Move 实参顺序为 (commitment, val_base, rand_base, proof, num_bits, dst)；弹栈顺序相反。
    // 支持性检查失败会 Move abort；证明本身验证失败返回 false。
    let dst = safely_pop_arg!(args, Vec<u8>);
    let num_bits = safely_pop_arg!(args, u64) as usize;
    let proof_bytes = safely_pop_arg!(args, Vec<u8>);
    let rand_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let val_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let comm_bytes = safely_pop_arg!(args, Vec<u8>);

    let comm_point = CompressedRistretto::from_slice(comm_bytes.as_slice());

    if !is_supported_number_of_bits(num_bits) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_RANGE_NOT_SUPPORTED,
            format!(
                "Range of {} bits is not supported (must be 8, 16, 32, or 64)",
                num_bits
            ),
        ));
    }

    let pg = {
        let point_context = context.extensions().get::<NativeRistrettoPointContext>();
        let point_data = point_context.point_data.borrow_mut();

        let rand_base = point_data.get_point(&rand_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_VERIFY_RAND_BASE,
                "Invalid point for verify rand base",
            )
        })?;
        let val_base = point_data.get_point(&val_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_VERIFY_VAL_BASE,
                "Invalid point for verify val base",
            )
        })?;

        // TODO(Perf)：这里能否避免不必要的复制？
        PedersenGens {
            B: *val_base,
            B_blinding: *rand_base,
        }
    };

    verify_range_proof(context, &comm_point, &pg, &proof_bytes[..], num_bits, dst)
}

fn native_verify_batch_range_proof(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 6);

    // Move 实参顺序为 (commitments, val_base, rand_base, proof, num_bits, dst)；弹栈顺序相反。
    // commitment 字节会构造成压缩 Ristretto 点，实际合法性由 Bulletproofs verifier 检查。
    let dst = safely_pop_arg!(args, Vec<u8>);
    let num_bits = safely_pop_arg!(args, u64) as usize;
    let proof_bytes = safely_pop_arg!(args, Vec<u8>);
    let rand_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let val_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let comm_bytes = safely_pop_vec_arg!(args, Vec<u8>);

    let comm_points = comm_bytes
        .iter()
        .map(|comm_bytes| CompressedRistretto::from_slice(comm_bytes.as_slice()))
        .collect::<Vec<_>>();

    if !is_supported_number_of_bits(num_bits) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_RANGE_NOT_SUPPORTED,
            format!(
                "Range of {} bits is not supported (must be 8, 16, 32, or 64)",
                num_bits
            ),
        ));
    }
    if !is_supported_batch_size(comm_points.len()) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_BATCH_SIZE_NOT_SUPPORTED,
            format!(
                "Batch size {} is not supported (must be 1, 2, 4, 8, or 16)",
                comm_points.len()
            ),
        ));
    }

    let pg = {
        let point_context = context.extensions().get::<NativeRistrettoPointContext>();
        let point_data = point_context.point_data.borrow_mut();

        let rand_base = point_data.get_point(&rand_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_VERIFY_BATCH_RAND_BASE,
                "Invalid point for verify batch rand base",
            )
        })?;
        let val_base = point_data.get_point(&val_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_VERIFY_BATCH_VAL_BASE,
                "Invalid point for verify batch val base",
            )
        })?;

        // TODO(Perf)：这里能否避免不必要的复制？
        PedersenGens {
            B: *val_base,
            B_blinding: *rand_base,
        }
    };

    verify_batch_range_proof(context, &comm_points, &pg, &proof_bytes[..], num_bits, dst)
}

#[cfg(feature = "testing")]
/// 仅测试模式导出的 native，不收取 gas。
fn native_test_only_prove_range(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 6);

    // Move 实参顺序为 (v, v_blinding, num_bits, dst, val_base, rand_base)；弹栈顺序相反。
    // 测试 native 仍保持与公开验证 native 一致的 range 和 handle 检查。
    let rand_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let val_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let dst = safely_pop_arg!(args, Vec<u8>);
    let num_bits = safely_pop_arg!(args, u64) as usize;
    let v_blinding = pop_scalar_from_bytes(&mut args)?;
    let v = pop_scalar_from_bytes(&mut args)?;

    if !is_supported_number_of_bits(num_bits) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_RANGE_NOT_SUPPORTED,
            format!(
                "Range of {} bits is not supported (must be 8, 16, 32, or 64)",
                num_bits
            ),
        ));
    }

    // 确保只有低 64 位被置位；否则输入值不属于被证明的 u64 range。
    if !v.as_bytes()[8..].iter().all(|&byte| byte == 0u8) {
        return Err(SafeNativeError::abort(abort_codes::NFE_VALUE_OUTSIDE_RANGE));
    }

    // 把标量低 64 位按小端解释为 u64。
    let v = LittleEndian::read_u64(v.as_bytes());

    let mut t = Transcript::new(dst.as_slice());

    let pg = {
        let point_context = context.extensions().get::<NativeRistrettoPointContext>();
        let point_data = point_context.point_data.borrow_mut();

        let rand_base = point_data.get_point(&rand_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_PROVE_RAND_BASE,
                "Invalid point for prove rand base",
            )
        })?;
        let val_base = point_data.get_point(&val_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_PROVE_VAL_BASE,
                "Invalid point for prove val base",
            )
        })?;

        // TODO(Perf)：这里能否避免不必要的复制？
        PedersenGens {
            B: *val_base,
            B_blinding: *rand_base,
        }
    };

    // 构造 range proof；prover 内部失败映射为 Move internal abort code。
    let (proof, commitment) = bulletproofs::RangeProof::prove_single(
        &BULLETPROOF_GENERATORS,
        &pg,
        &mut t,
        v,
        &v_blinding,
        num_bits,
    )
    .map_err(|_e| {
        SafeNativeError::abort_with_message(
            abort_codes::NFE_PROVER_SINGLE_FAILED,
            "Bulletproofs prover single failed",
        )
    })?;

    Ok(smallvec![
        Value::vector_u8(proof.to_bytes()),
        Value::vector_u8(commitment.as_bytes().to_vec())
    ])
}

#[cfg(feature = "testing")]
/// 仅测试模式导出的 native，不收取 gas。
fn native_test_only_batch_prove_range(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 6);

    // Move 实参顺序为 (vs, v_blindings, num_bits, dst, val_base, rand_base)；弹栈顺序相反。
    // 长度不匹配、batch size 不支持或值超出 u64 range 都是 Move abort。
    let rand_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let val_base_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let dst = safely_pop_arg!(args, Vec<u8>);
    let num_bits = safely_pop_arg!(args, u64) as usize;
    let v_blindings = pop_scalars_from_bytes(&mut args)?;
    let vs = pop_scalars_from_bytes(&mut args)?;

    if !is_supported_number_of_bits(num_bits) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_RANGE_NOT_SUPPORTED,
            format!(
                "Range of {} bits is not supported (must be 8, 16, 32, or 64)",
                num_bits
            ),
        ));
    }
    if !is_supported_batch_size(vs.len()) {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_BATCH_SIZE_NOT_SUPPORTED,
            format!(
                "Batch size {} is not supported (must be 1, 2, 4, 8, or 16)",
                vs.len()
            ),
        ));
    }
    if vs.len() != v_blindings.len() {
        return Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_VECTOR_LENGTHS_MISMATCH,
            format!(
                "Number of committed values ({}) must equal number of blinding factors ({})",
                vs.len(),
                v_blindings.len()
            ),
        ));
    }

    // 确保每个标量只有低 64 位被置位。
    if !vs
        .iter()
        .all(|v| v.as_bytes()[8..].iter().all(|&byte| byte == 0u8))
    {
        return Err(SafeNativeError::abort(abort_codes::NFE_VALUE_OUTSIDE_RANGE));
    }

    // 把每个标量的低 64 位按小端解释为 u64。
    let vs = vs
        .iter()
        .map(|v| LittleEndian::read_u64(v.as_bytes()))
        .collect::<Vec<_>>();

    let mut t = Transcript::new(dst.as_slice());

    let pg = {
        let point_context = context.extensions().get::<NativeRistrettoPointContext>();
        let point_data = point_context.point_data.borrow_mut();

        let rand_base = point_data.get_point(&rand_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_PROVE_BATCH_RAND_BASE,
                "Invalid point for prove batch rand base",
            )
        })?;
        let val_base = point_data.get_point(&val_base_handle).map_err(|_| {
            SafeNativeError::abort_with_message(
                abort_codes::NFE_INVALID_POINT_PROVE_BATCH_VAL_BASE,
                "Invalid point for prove batch val base",
            )
        })?;

        // TODO(Perf)：这里能否避免不必要的复制？
        PedersenGens {
            B: *val_base,
            B_blinding: *rand_base,
        }
    };

    // 构造批量 range proof；prover 内部失败映射为 Move internal abort code。
    let (proof, commitments) = bulletproofs::RangeProof::prove_multiple(
        &BULLETPROOF_GENERATORS,
        &pg,
        &mut t,
        &vs,
        &v_blindings,
        num_bits,
    )
    .map_err(|_e| {
        SafeNativeError::abort_with_message(
            abort_codes::NFE_PROVER_BATCH_FAILED,
            "Bulletproofs prover batch failed",
        )
    })?;

    Ok(smallvec![
        Value::vector_u8(proof.to_bytes()),
        Value::vector_unchecked(
            commitments
                .iter()
                .map(|commitment| Value::vector_u8(commitment.as_bytes().to_vec()))
                .collect::<Vec<_>>()
        )?
    ])
}

/***************************************************************************************************
 * 模块
 *
 **************************************************************************************************/
/// 对单个 Pedersen commitment 的 Bulletproof range proof 进行 gas 计费并验证。
///
/// `pc_gens` 提供 commitment key。proof 反序列化失败是 Move abort；proof 与 commitment
/// 不匹配或 transcript 错误则返回 `false`。
fn verify_range_proof(
    context: &mut SafeNativeContext,
    comm_point: &CompressedRistretto,
    pc_gens: &PedersenGens,
    proof_bytes: &[u8],
    bit_length: usize,
    dst: Vec<u8>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    context.charge(
        BULLETPROOFS_BASE
            + BULLETPROOFS_PER_BYTE_RANGEPROOF_DESERIALIZE
                * NumBytes::new(proof_bytes.len() as u64),
    )?;

    let range_proof = match bulletproofs::RangeProof::from_bytes(proof_bytes) {
        Ok(proof) => proof,
        Err(_) => {
            return Err(SafeNativeError::abort(
                abort_codes::NFE_DESERIALIZE_RANGE_PROOF,
            ))
        },
    };

    // Bulletproof 的 proof 大小为 $\log_2(num_bits)$，验证时间为 $O(num_bits)$。
    context.charge(BULLETPROOFS_PER_BIT_RANGEPROOF_VERIFY * NumArgs::new(bit_length as u64))?;

    let mut ver_trans = Transcript::new(dst.as_slice());

    let success = range_proof
        .verify_single(
            &BULLETPROOF_GENERATORS,
            pc_gens,
            &mut ver_trans,
            comm_point,
            bit_length,
        )
        .is_ok();

    Ok(smallvec![Value::bool(success)])
}

/// 对一组 Pedersen commitments 的批量 Bulletproof range proof 进行 gas 计费并验证。
///
/// `(batch_size, bit_length)` 必须先通过支持性检查；计费组合未知时返回 Move abort。
/// proof 语义验证失败返回 `false`。
fn verify_batch_range_proof(
    context: &mut SafeNativeContext,
    comm_points: &[CompressedRistretto],
    pc_gens: &PedersenGens,
    proof_bytes: &[u8],
    bit_length: usize,
    dst: Vec<u8>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    charge_gas(context, comm_points.len(), bit_length)?;

    let range_proof = match bulletproofs::RangeProof::from_bytes(proof_bytes) {
        Ok(proof) => proof,
        Err(_) => {
            return Err(SafeNativeError::abort(
                abort_codes::NFE_DESERIALIZE_RANGE_PROOF,
            ))
        },
    };

    let mut ver_trans = Transcript::new(dst.as_slice());

    let success = range_proof
        .verify_multiple(
            &BULLETPROOF_GENERATORS,
            pc_gens,
            &mut ver_trans,
            comm_points,
            bit_length,
        )
        .is_ok();

    Ok(smallvec![Value::bool(success)])
}

/// 为 Bulletproof range proof 的反序列化和验证收取基础 gas。
fn charge_gas(
    context: &mut SafeNativeContext,
    batch_size: usize,
    bit_length: usize,
) -> SafeNativeResult<()> {
    match (batch_size, bit_length) {
        (1, 8) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_1_BITS_8),
        (1, 16) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_1_BITS_16),
        (1, 32) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_1_BITS_32),
        (1, 64) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_1_BITS_64),
        (2, 8) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_2_BITS_8),
        (2, 16) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_2_BITS_16),
        (2, 32) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_2_BITS_32),
        (2, 64) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_2_BITS_64),
        (4, 8) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_4_BITS_8),
        (4, 16) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_4_BITS_16),
        (4, 32) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_4_BITS_32),
        (4, 64) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_4_BITS_64),
        (8, 8) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_8_BITS_8),
        (8, 16) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_8_BITS_16),
        (8, 32) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_8_BITS_32),
        (8, 64) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_8_BITS_64),
        (16, 8) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_16_BITS_8),
        (16, 16) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_16_BITS_16),
        (16, 32) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_16_BITS_32),
        (16, 64) => context.charge(BULLETPROOFS_VERIFY_BASE_BATCH_16_BITS_64),
        _ => Err(SafeNativeError::abort_with_message(
            abort_codes::NFE_VERIFY_BATCH_BITS_UNSUPPORTED,
            "Verify batch bits combination not supported",
        )),
    }
}

pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let mut natives = vec![];

    #[cfg(feature = "testing")]
    natives.extend([
        (
            "prove_range_internal",
            native_test_only_prove_range as RawSafeNative,
        ),
        (
            "prove_batch_range_internal",
            native_test_only_batch_prove_range,
        ),
    ]);

    natives.extend([
        (
            "verify_range_proof_internal",
            native_verify_range_proof as RawSafeNative,
        ),
        (
            "verify_batch_range_proof_internal",
            native_verify_batch_range_proof,
        ),
    ]);

    builder.make_named_natives(natives)
}

pub fn make_batch_verify_native(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    builder.make_named_natives(vec![(
        "verify_batch_range_proof_internal",
        native_verify_batch_range_proof,
    )])
}
