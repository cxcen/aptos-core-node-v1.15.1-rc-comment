// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! BLS12-381 签名、聚合签名、多签和 proof-of-possession native。
//!
//! 这些 native 把 public key、signature、PoP 从 Move 字节结构反序列化成
//! `aptos_crypto::bls12381` 类型，并按反序列化、subgroup check、pairing、hash-to-curve
//! 和消息长度扣 gas。格式错误、subgroup/PoP/验签失败通常返回 `false` 或
//! `(empty_bytes, false)`；只有测试 helper 的签名/PoP 生成失败和内部常量问题会 abort。

use aptos_crypto::{bls12381, traits};
#[cfg(feature = "testing")]
use aptos_crypto::{
    bls12381::{PrivateKey, ProofOfPossession, PublicKey},
    test_utils::KeyPair,
    SigningKey, Uniform,
};
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
#[cfg(feature = "testing")]
use aptos_native_interface::SafeNativeError;
use aptos_native_interface::{
    safely_pop_arg, safely_pop_vec_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext,
    SafeNativeResult,
};
use move_binary_format::errors::PartialVMError;
use move_core_types::{
    gas_algebra::{InternalGas, InternalGasPerArg, InternalGasPerByte, NumArgs, NumBytes},
    vm_status::StatusCode,
};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Struct, Value},
};
#[cfg(feature = "testing")]
use rand_core::OsRng;
use smallvec::{smallvec, SmallVec};
use std::{collections::VecDeque, convert::TryFrom};

#[cfg(feature = "testing")]
/// 等价于 Move 中的 `std::errors::internal(1)`。
const E_BLS12381_SIGN_COMPUTATION_FAILED: u64 = 0x0A_0001;
#[cfg(feature = "testing")]
/// 等价于 Move 中的 `std::errors::internal(2)`。
const E_BLS12381_POP_SK_DESERIALIZATION_FAILED: u64 = 0x0A_0002;

/// 从参数尾部弹出 `vector<T>`，读取每个 `T.bytes: vector<u8>` 字段并转换为 `Vec<Vec<u8>>`。
fn pop_as_vec_of_vec_u8(arguments: &mut VecDeque<Value>) -> SafeNativeResult<Vec<Vec<u8>>> {
    let structs = safely_pop_vec_arg!(arguments, Struct);
    let mut v = Vec::with_capacity(structs.len());

    for s in structs {
        let field = s
            .unpack()?
            .next()
            .ok_or_else(|| PartialVMError::new(StatusCode::INTERNAL_TYPE_ERROR))?;

        v.push(field.value_as::<Vec<u8>>()?);
    }

    Ok(v)
}

#[derive(Debug, Clone)]
pub struct GasParameters {
    pub base: InternalGas,

    pub per_pubkey_deserialize: InternalGasPerArg,
    pub per_pubkey_aggregate: InternalGasPerArg,
    pub per_pubkey_subgroup_check: InternalGasPerArg,

    pub per_sig_deserialize: InternalGasPerArg,
    pub per_sig_aggregate: InternalGasPerArg,
    pub per_sig_subgroup_check: InternalGasPerArg,

    pub per_sig_verify: InternalGasPerArg,
    pub per_pop_verify: InternalGasPerArg,

    pub per_pairing: InternalGasPerArg, // size-n BLS 聚合签名验证需要 n+1 次 pairing。

    pub per_msg_hashing: InternalGasPerArg,
    pub per_byte_hashing: InternalGasPerByte, // 验签需要 hash |msg| 字节。
}

/// 将多个 public key 字节串反序列化为 `bls12381::PublicKey`。
fn bls12381_deserialize_pks(
    pks_serialized: Vec<Vec<u8>>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<Vec<bls12381::PublicKey>> {
    let mut pks = vec![];

    for pk_bytes in pks_serialized {
        let pk = match bls12381_deserialize_pk(pk_bytes, context)? {
            Some(key) => key,
            // 遇到第一个不能反序列化的 PK 就停止，调用方据此返回 false。
            None => break,
        };

        pks.push(pk);
    }

    Ok(pks)
}

/// 将单个字节串反序列化为 `bls12381::PublicKey`。
fn bls12381_deserialize_pk(
    pk_bytes: Vec<u8>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<Option<bls12381::PublicKey>> {
    context.charge(BLS12381_PER_PUBKEY_DESERIALIZE * NumArgs::one())?;

    match bls12381::PublicKey::try_from(&pk_bytes[..]) {
        Ok(key) => Ok(Some(key)),
        // 格式错误不是 VM 异常，返回 None 让 native 结果为 false。
        Err(_) => Ok(None),
    }
}

/// 将多个 signature 字节串反序列化为 `bls12381::Signature`。
fn bls12381_deserialize_sigs(
    sigs_serialized: Vec<Vec<u8>>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<Vec<bls12381::Signature>> {
    let mut sigs = vec![];

    for sig_bytes in sigs_serialized {
        let sig = match bls12381_deserialize_sig(sig_bytes, context)? {
            Some(sig) => sig,
            // 遇到第一个不能反序列化的 signature 就停止，调用方据此返回 false。
            None => break,
        };

        sigs.push(sig);
    }

    Ok(sigs)
}

/// 将单个字节串反序列化为 `bls12381::Signature`。
fn bls12381_deserialize_sig(
    sig_bytes: Vec<u8>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<Option<bls12381::Signature>> {
    context.charge(BLS12381_PER_SIG_DESERIALIZE * NumArgs::one())?;

    match bls12381::Signature::try_from(&sig_bytes[..]) {
        Ok(sig) => Ok(Some(sig)),
        // 格式错误不是 VM 异常，返回 None 让 native 结果为 false。
        Err(_) => Ok(None),
    }
}

/// 将 proof-of-possession 字节串反序列化为 `ProofOfPossession`。
fn bls12381_deserialize_pop(
    pop_bytes: Vec<u8>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<Option<bls12381::ProofOfPossession>> {
    context.charge(BLS12381_PER_SIG_DESERIALIZE * NumArgs::one())?;

    match bls12381::ProofOfPossession::try_from(&pop_bytes[..]) {
        Ok(pop) => Ok(Some(pop)),
        // 格式错误不是 VM 异常，返回 None 让 native 结果为 false。
        Err(_) => Ok(None),
    }
}

/// 检查 BLS12-381 public key 是否在 prime-order subgroup 中。
fn bls12381_pk_subgroub_check(
    pk: &bls12381::PublicKey,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<bool> {
    // NOTE(Gas): 常数时间；Apple M1 上约 39 微秒。
    context.charge(BLS12381_PER_PUBKEY_DESERIALIZE * NumArgs::one())?;

    Ok(pk.subgroup_check().is_ok())
}

/// 检查 BLS12-381 signature 是否在 prime-order subgroup 中。
fn bls12381_sig_subgroub_check(
    sig: &bls12381::Signature,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<bool> {
    context.charge(BLS12381_PER_SIG_SUBGROUP_CHECK * NumArgs::one())?;

    Ok(sig.subgroup_check().is_ok())
}

/// 验证任意消息上的 BLS signature。
fn signature_verify<S: traits::Signature>(
    sig: &S,
    pk: &S::VerifyingKeyMaterial,
    msg: Vec<u8>,
    context: &mut SafeNativeContext,
) -> SafeNativeResult<bool> {
    // NOTE(Gas): 2 次 bilinear pairing 加一次 hash-to-curve。
    context.charge(
        BLS12381_PER_SIG_VERIFY * NumArgs::one()
            + BLS12381_PER_MSG_HASHING * NumArgs::one()
            + BLS12381_PER_BYTE_HASHING * NumBytes::new(msg.len() as u64),
    )?;

    Ok(sig.verify_arbitrary_msg(&msg[..], pk).is_ok())
}

/// `bls12381_verify_*` 系列共用的 helper，覆盖：
///  * 普通（非聚合）签名；
///  * 多签和聚合签名方案中的 signature share；
///  * multisignature。
///
/// Gas cost: base_cost + per_pubkey_deserialize_cost
///                     +? ( per_pubkey_subgroup_check_cost * check_pk_subgroup
///                          +? ( per_sig_deserialize_cost
///                              +? ( per_sig_verify_cost + per_msg_hashing_cost
///                                   + per_byte_hashing_cost * |msg| ) ) )
///
/// 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
pub fn bls12381_verify_signature_helper(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
    check_pk_subgroup: bool,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 3);

    context.charge(BLS12381_BASE)?;

    let msg_bytes = safely_pop_arg!(arguments, Vec<u8>);
    let aggpk_bytes = safely_pop_arg!(arguments, Vec<u8>);
    let multisig_bytes = safely_pop_arg!(arguments, Vec<u8>);

    let pk = match bls12381_deserialize_pk(aggpk_bytes, context)? {
        Some(pk) => pk,
        None => {
            return Ok(smallvec![Value::bool(false)]);
        },
    };

    if check_pk_subgroup && !bls12381_pk_subgroub_check(&pk, context)? {
        return Ok(smallvec![Value::bool(false)]);
    }

    let sig = match bls12381_deserialize_sig(multisig_bytes, context)? {
        Some(sig) => sig,
        None => {
            return Ok(smallvec![Value::bool(false)]);
        },
    };

    let verify_result = signature_verify(&sig, &pk, msg_bytes, context)?;

    Ok(smallvec![Value::bool(verify_result)])
}

/***************************************************************************************************
 * native fun bls12381_aggregate_pop_verified_pubkeys
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost * min(num_validatable_pubkeys + 1, num_pubkeys)
 *                       +? per_pubkey_aggregate_cost * num_pubkeys
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算；num_pubkeys 是输入公钥数，
 * num_validatable_pubkeys 是成功反序列化的公钥数。
 *
 * NOTE(ValidatablePK): “validatable” 只表示反序列化成功；这还不足以证明 PK 安全可用，
 * 例如仍可能受 small-subgroup 或 rogue-key 攻击影响。
 *
 * NOTE: 若全部 PK 都成功反序列化，按 num_pubkeys 次扣反序列化 gas；否则还要为首个
 * 失败反序列化额外扣一次成本。
 **************************************************************************************************/
fn native_bls12381_aggregate_pubkeys(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    // 从参数尾部解析所有序列化 public key。
    let pks_bytes = pop_as_vec_of_vec_u8(&mut arguments)?;
    let num_pks = pks_bytes.len();

    context.charge(BLS12381_BASE)?;

    // 空输入返回 `(empty_bytes, false)`。
    if pks_bytes.is_empty() {
        return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]);
    }

    let pks = bls12381_deserialize_pks(pks_bytes, context)?;
    debug_assert!(pks.len() <= num_pks);

    // 只要有 PK 反序列化失败，就返回 false，并且只按实际完成工作计费。
    if pks.len() != num_pks {
        return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]);
    }

    // 聚合 public key；这里不会对子 PK 单独做 subgroup check。
    // NOTE(Gas): |pks| 次椭圆曲线加法。
    context.charge(BLS12381_PER_PUBKEY_AGGREGATE * NumArgs::new(num_pks as u64))?;
    let aggpk =
        match bls12381::PublicKey::aggregate(pks.iter().collect::<Vec<&bls12381::PublicKey>>()) {
            Ok(aggpk) => aggpk,
            Err(_) => return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]),
        };

    Ok(smallvec![
        Value::vector_u8(aggpk.to_bytes().to_vec()),
        Value::bool(true)
    ])
}

/***************************************************************************************************
 * native fun bls12381_aggregate_signatures
 *
 *   gas cost: base_cost + num_viable_sigs * per_sig_deserialize_cost
 *                       +? num_sigs * per_sig_aggregate_cost
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
 *
 * NOTE(ViableSig): “viable” 只表示反序列化成功；这还不足以证明 signature 安全可用，
 * 例如它可能无法验证目标消息/公钥对，或落在 small-order subgroup。
 **************************************************************************************************/
pub fn native_bls12381_aggregate_signatures(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    // 从参数尾部解析所有序列化 signature。
    let sigs_serialized = pop_as_vec_of_vec_u8(&mut arguments)?;
    let num_sigs = sigs_serialized.len();

    context.charge(BLS12381_BASE)?;

    // 空输入返回 `(empty_bytes, false)`。
    if sigs_serialized.is_empty() {
        return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]);
    }

    let sigs = bls12381_deserialize_sigs(sigs_serialized, context)?;

    if sigs.len() != num_sigs {
        return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]);
    }

    // 聚合 signature；这里不会对单个 signature 做 subgroup check。
    // NOTE(Gas): |sigs| 次椭圆曲线加法。
    context.charge(BLS12381_PER_SIG_AGGREGATE * NumArgs::new(sigs.len() as u64))?;
    let aggsig = match bls12381::Signature::aggregate(sigs) {
        Ok(aggsig) => aggsig,
        Err(_) => return Ok(smallvec![Value::vector_u8(vec![]), Value::bool(false)]),
    };

    Ok(smallvec![
        Value::vector_u8(aggsig.to_bytes().to_vec()),
        Value::bool(true)
    ])
}

/***************************************************************************************************
 * native fun bls12381_signature_subgroup_check
 *
 *   gas cost: base_cost + per_sig_deserialize_cost +? per_sig_subgroup_check_cost
 *
 * where +? indicates that the expression stops evaluating there if the previous gas-charging step
 * failed
 **************************************************************************************************/
pub fn native_bls12381_signature_subgroup_check(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    context.charge(BLS12381_BASE)?;

    let sig_bytes = safely_pop_arg!(arguments, Vec<u8>);

    let sig = match bls12381_deserialize_sig(sig_bytes, context)? {
        Some(key) => key,
        None => return Ok(smallvec![Value::bool(false)]),
    };

    let valid = bls12381_sig_subgroub_check(&sig, context)?;

    Ok(smallvec![Value::bool(valid)])
}

/***************************************************************************************************
 * native fun bls12381_validate_pubkey
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost +? per_pubkey_subgroup_check_cost
 *
 * where +? indicates that the expression stops evaluating there if the previous gas-charging step
 * failed
 **************************************************************************************************/
fn native_bls12381_validate_pubkey(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    context.charge(BLS12381_BASE)?;

    let pk_bytes = safely_pop_arg!(arguments, Vec<u8>);

    let pk = match bls12381_deserialize_pk(pk_bytes, context)? {
        Some(key) => key,
        None => return Ok(smallvec![Value::bool(false)]),
    };

    let valid = bls12381_pk_subgroub_check(&pk, context)?;

    Ok(smallvec![Value::bool(valid)])
}

/***************************************************************************************************
* native fun native_bls12381_verify_aggregate_signature
*
*   gas cost: base_cost + per_pubkey_deserialize_cost * min(num_validatable_pubkeys + 1, num_pubkeys)
*                       +? ( per_sig_deserialize_cost * min(num_viable_sigs + 1, num_sigs)
*                            +? ( per_pairing_cost + per_msg_hashing_cost ) * num_msgs
*                                 + per_byte_hashing_cost * total_msg_bytes )
*
* 其中：
*    +? 表示前一个 gas charge 失败时停止继续计费和计算；
*    num_pubkeys 是输入 public key 数；
*    num_validatable_pubkeys 是成功反序列化的 public key 数；
*    num_sigs 是输入 signature 数；
*    num_viable_sigs 是成功反序列化的 signature 数；
*    total_msg_bytes 是所有消息累计字节数。
*
* NOTE(ValidatablePK): “validatable” 只表示反序列化成功，不代表已经排除 small-subgroup
* 或 rogue-key 风险。
*
* NOTE(ViableSig): “viable” 只表示反序列化成功，不代表能通过目标消息/公钥验证或 subgroup 校验。

* NOTE: 若全部 PK 都成功反序列化，按 num_pubkeys 次扣反序列化 gas；否则为首个失败项
* 多扣一次。signature 反序列化同理。
**************************************************************************************************/
pub fn native_bls12381_verify_aggregate_signature(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 3);

    context.charge(BLS12381_BASE)?;

    // 参数逆序：先弹 messages，再弹 public keys，最后弹 aggregate signature。
    let messages = safely_pop_vec_arg!(arguments, Vec<u8>);
    let pks_serialized = pop_as_vec_of_vec_u8(&mut arguments)?;
    let num_pks = pks_serialized.len();

    let aggsig_bytes = safely_pop_arg!(arguments, Vec<u8>);

    // 聚合签名要求消息数量和 public key 数量一致。
    if pks_serialized.len() != messages.len() {
        return Ok(smallvec![Value::bool(false)]);
    }

    let pks = bls12381_deserialize_pks(pks_serialized, context)?;
    debug_assert!(pks.len() <= num_pks);

    // 只要有 public key 反序列化失败，验签结果为 false。
    if pks.len() != num_pks {
        return Ok(smallvec![Value::bool(false)]);
    }

    let aggsig = match bls12381_deserialize_sig(aggsig_bytes, context)? {
        Some(aggsig) => aggsig,
        None => return Ok(smallvec![Value::bool(false)]),
    };

    let msgs_refs = messages
        .iter()
        .map(|m| m.as_slice())
        .collect::<Vec<&[u8]>>();
    let pks_refs = pks.iter().collect::<Vec<&bls12381::PublicKey>>();

    // size-n 聚合签名验证需要 n+1 次 pairing，并把所有消息 hash 到曲线点；成本和总消息长度相关。
    context.charge(
        BLS12381_PER_PAIRING * NumArgs::new((messages.len() + 1) as u64)
            + BLS12381_PER_MSG_HASHING * NumArgs::new(messages.len() as u64)
            + BLS12381_PER_BYTE_HASHING
                * messages.iter().fold(NumBytes::new(0), |sum, msg| {
                    sum + NumBytes::new(msg.len() as u64)
                }),
    )?;

    let verify_result = aggsig
        .verify_aggregate_arbitrary_msg(&msgs_refs, &pks_refs)
        .is_ok();

    Ok(smallvec![Value::bool(verify_result)])
}

/***************************************************************************************************
 * native fun bls12381_verify_multisignature
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost
 *                       +? ( per_sig_deserialize_cost
 *                            +? ( per_sig_verify_cost + per_msg_hashing_cost
 *                                 + per_byte_hashing_cost * |msg| ) )
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
 **************************************************************************************************/
pub fn native_bls12381_verify_multisignature(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let check_pk_subgroup = false;
    bls12381_verify_signature_helper(context, ty_args, arguments, check_pk_subgroup)
}

/***************************************************************************************************
 * native fun bls12381_verify_normal_signature
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost
 *                       +? ( per_sig_deserialize_cost
 *                            +? ( per_pubkey_subgroup_check_cost
 *                                 +? ( per_sig_verify_cost + per_msg_hashing_cost
 *                                     + per_byte_hashing_cost * |msg| ) ) )
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
 **************************************************************************************************/
pub fn native_bls12381_verify_normal_signature(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    // 普通签名的 PK 通常不携带 PoP，调用者也可能忘记检查 prime-order subgroup；
    // 因此这里强制做 PK subgroup check。
    let check_pk_subgroup = true;
    bls12381_verify_signature_helper(context, ty_args, arguments, check_pk_subgroup)
}

/***************************************************************************************************
 * native fun bls12381_verify_proof_of_possession
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost
 *                       +? ( per_sig_deserialize_cost
 *                            +? per_pop_verify_cost )
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
 **************************************************************************************************/
fn native_bls12381_verify_proof_of_possession(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(arguments.len() == 2);

    context.charge(BLS12381_BASE)?;

    let pop_bytes = safely_pop_arg!(arguments, Vec<u8>);
    let key_bytes = safely_pop_arg!(arguments, Vec<u8>);

    let pk = match bls12381_deserialize_pk(key_bytes, context)? {
        Some(pk) => pk,
        None => return Ok(smallvec![Value::bool(false)]),
    };

    let pop = match bls12381_deserialize_pop(pop_bytes, context)? {
        Some(pop) => pop,
        None => return Ok(smallvec![Value::bool(false)]),
    };

    // NOTE(Gas): PoP 验证内部包含 pairing/hash-to-curve，按固定成本扣费。
    context.charge(BLS12381_PER_POP_VERIFY * NumArgs::one())?;
    let valid = pop.verify(&pk).is_ok();

    Ok(smallvec![Value::bool(valid)])
}

/***************************************************************************************************
 * native fun bls12381_verify_signature_share
 *
 *   gas cost: base_cost + per_pubkey_deserialize_cost
 *                       +? ( per_sig_deserialize_cost
 *                            +? ( per_sig_verify_cost + per_msg_hashing_cost
 *                                 + per_byte_hashing_cost * |msg| ) )
 *
 * 其中 +? 表示前一个 gas charge 失败时停止继续计费和计算。
 **************************************************************************************************/
pub fn native_bls12381_verify_signature_share(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    // signature share 要求调用者已经检查 PK 的 PoP，因此这里假设 PK 属于 prime-order subgroup。
    let check_pk_subgroup = false;
    bls12381_verify_signature_helper(context, ty_args, arguments, check_pk_subgroup)
}

#[cfg(feature = "testing")]
pub fn native_generate_keys(
    _context: &mut SafeNativeContext,
    _ty_args: &[Type],
    _arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let key_pair = KeyPair::<PrivateKey, PublicKey>::generate(&mut OsRng);
    Ok(smallvec![
        Value::vector_u8(key_pair.private_key.to_bytes()),
        Value::vector_u8(key_pair.public_key.to_bytes()),
    ])
}

#[cfg(feature = "testing")]
pub fn native_sign(
    _context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let msg = safely_pop_arg!(arguments, Vec<u8>);
    let sk_bytes = safely_pop_arg!(arguments, Vec<u8>);
    let sk = PrivateKey::try_from(sk_bytes.as_slice()).map_err(|_e| {
        SafeNativeError::abort_with_message(
            E_BLS12381_SIGN_COMPUTATION_FAILED,
            "BLS12381 sign computation failed",
        )
    })?;
    let sig = sk.sign_arbitrary_message(msg.as_slice());
    Ok(smallvec![Value::vector_u8(sig.to_bytes()),])
}

#[cfg(feature = "testing")]
pub fn native_generate_proof_of_possession(
    _context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let sk_bytes = safely_pop_arg!(arguments, Vec<u8>);
    let sk = PrivateKey::try_from(sk_bytes.as_slice()).map_err(|_e| {
        SafeNativeError::abort_with_message(
            E_BLS12381_POP_SK_DESERIALIZATION_FAILED,
            "BLS12381 proof-of-possession secret key deserialization failed",
        )
    })?;
    let pop = ProofOfPossession::create(&sk);
    Ok(smallvec![Value::vector_u8(pop.to_bytes()),])
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let mut natives = vec![];

    natives.extend([
        // BLS over BLS12-381
        (
            "aggregate_pubkeys_internal",
            native_bls12381_aggregate_pubkeys as RawSafeNative,
        ),
        (
            "aggregate_signatures_internal",
            native_bls12381_aggregate_signatures,
        ),
        (
            "signature_subgroup_check_internal",
            native_bls12381_signature_subgroup_check,
        ),
        ("validate_pubkey_internal", native_bls12381_validate_pubkey),
        (
            "verify_aggregate_signature_internal",
            native_bls12381_verify_aggregate_signature,
        ),
        (
            "verify_multisignature_internal",
            native_bls12381_verify_multisignature,
        ),
        (
            "verify_normal_signature_internal",
            native_bls12381_verify_normal_signature,
        ),
        (
            "verify_proof_of_possession_internal",
            native_bls12381_verify_proof_of_possession,
        ),
        (
            "verify_signature_share_internal",
            native_bls12381_verify_signature_share,
        ),
    ]);

    #[cfg(feature = "testing")]
    natives.append(&mut vec![
        (
            "generate_keys_internal",
            native_generate_keys as RawSafeNative,
        ),
        ("sign_internal", native_sign),
        (
            "generate_proof_of_possession_internal",
            native_generate_proof_of_possession,
        ),
    ]);

    builder.make_named_natives(natives)
}
