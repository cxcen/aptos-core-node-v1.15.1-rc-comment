// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos 中使用的 BLS12-381 primitive 相关工具和辅助函数。

pub mod evaluation_domain;
pub mod fft;
pub mod lagrange;
pub mod polynomials;
pub mod random;
pub mod scalar_secret_key;
pub mod threshold_config;

use crate::CryptoMaterialError;
use blstrs::{Bls12, G1Affine, G1Projective, G2Prepared, G2Projective, Gt, Scalar};
use ff::Field;
use group::Curve;
use num_bigint::{BigUint, RandBigInt};
use num_integer::Integer;
use num_traits::Zero;
use once_cell::sync::Lazy;
use pairing::{MillerLoopResult, MultiMillerLoop};

/// 标量的字节长度。
pub const SCALAR_NUM_BYTES: usize = 32;

/// 压缩 G1 点的字节长度（可高效反序列化为 projective coordinates）。
pub const G1_PROJ_NUM_BYTES: usize = 48;

/// 压缩 G2 点的字节长度（可高效反序列化为 projective coordinates）。
pub const G2_PROJ_NUM_BYTES: usize = 96;

/// 以 BigUint 表示的 BLS12-381 标量域阶。
pub static SCALAR_FIELD_ORDER: Lazy<BigUint> = Lazy::new(get_scalar_field_order_as_biguint);

/// 返回当前实现所选 elliptic curve group 的标量域阶。
pub(crate) fn get_scalar_field_order_as_biguint() -> BigUint {
    let r = BigUint::from_bytes_be(
        hex::decode("73eda753299d7d483339d80809a1d80553bda402fffe5bfeffffffff00000001")
            .unwrap()
            .as_slice(),
    );

    // 这里偏执地断言 r 是正确的：检查通过 Scalar 计算的 0 - 1 mod r 等于由上面常量计算出的 r-1。
    let minus_one = Scalar::ZERO - Scalar::ONE;
    let max = &r - 1u8;
    assert_eq!(
        minus_one.to_bytes_le().as_slice(),
        max.to_bytes_le().as_slice()
    );

    r
}

/// 将 BigUint 转为标量，并断言它能放入标量域；否则 panic。
///
/// 适用于选择随机标量，以及把消息哈希到标量。
pub fn biguint_to_scalar(big_uint: &BigUint) -> Scalar {
    // `blstrs` 的 `Scalar::from_bytes_le` 需要 `SCALAR_NUM_BYTES` 字节。
    // 当前 `BigUint::to_bytes_le()` 实现在整数小于 32 字节时不总是返回
    // `SCALAR_NUM_BYTES` 字节，因此必须填充。
    let mut bytes = big_uint.to_bytes_le();

    while bytes.len() < SCALAR_NUM_BYTES {
        bytes.push(0u8);
    }

    debug_assert_eq!(BigUint::from_bytes_le(&bytes), *big_uint);

    let slice = match <&[u8; SCALAR_NUM_BYTES]>::try_from(bytes.as_slice()) {
        Ok(slice) => slice,
        Err(_) => {
            panic!(
                "WARNING: Got {} bytes instead of {SCALAR_NUM_BYTES} (i.e., got {})",
                bytes.as_slice().len(),
                big_uint
            );
        },
    };

    Scalar::from_bytes_le(slice)
        .expect("Deserialization of randomly-generated num_bigint::BigUint failed.")
}

/// 从 big-endian 字节数组创建标量，方式是将该数对标量域阶取模。
///
/// WARNING: 谨慎使用；如果用它从 seed 采样随机标量，则字节数应满足 >= 2 * SCALAR_NUM_BYTES。
pub fn scalar_from_uniform_be_bytes(bytes: &[u8]) -> Scalar {
    let bignum = BigUint::from_bytes_be(bytes);
    let remainder = bignum.mod_floor(&SCALAR_FIELD_ORDER);

    biguint_to_scalar(&remainder)
}

/// 将字节序列*安全地*解析为 `G1Projective` 点的辅助方法。
/// NOTE: 本函数会检查 $\mathbb{G}_1$ 中的 prime-order subgroup membership。
pub fn g1_proj_from_bytes(bytes: &[u8]) -> Result<G1Projective, CryptoMaterialError> {
    let slice = match <&[u8; G1_PROJ_NUM_BYTES]>::try_from(bytes) {
        Ok(slice) => slice,
        Err(_) => return Err(CryptoMaterialError::WrongLengthError),
    };

    let a = G1Projective::from_compressed(slice);

    if a.is_some().unwrap_u8() == 1u8 {
        Ok(a.unwrap())
    } else {
        Err(CryptoMaterialError::DeserializationError)
    }
}

/// 将字节序列*安全地*解析为 `G2Projective` 点的辅助方法。
/// NOTE: 本函数会检查 $\mathbb{G}_2$ 中的 prime-order subgroup membership。
pub fn g2_proj_from_bytes(bytes: &[u8]) -> Result<G2Projective, CryptoMaterialError> {
    let slice = match <&[u8; G2_PROJ_NUM_BYTES]>::try_from(bytes) {
        Ok(slice) => slice,
        Err(_) => return Err(CryptoMaterialError::WrongLengthError),
    };

    let a = G2Projective::from_compressed(slice);

    if a.is_some().unwrap_u8() == 1u8 {
        Ok(a.unwrap())
    } else {
        Err(CryptoMaterialError::DeserializationError)
    }
}

/// 将字节序列*安全地*解析为 `Scalar` 的辅助方法。
pub fn scalar_from_bytes_le(bytes: &[u8]) -> Result<Scalar, CryptoMaterialError> {
    let slice = match <&[u8; SCALAR_NUM_BYTES]>::try_from(bytes) {
        Ok(slice) => slice,
        Err(_) => return Err(CryptoMaterialError::WrongLengthError),
    };

    let opt = Scalar::from_bytes_le(slice);
    if opt.is_some().unwrap_u8() == 1u8 {
        Ok(opt.unwrap())
    } else {
        Err(CryptoMaterialError::DeserializationError)
    }
}

/// 计算 multi-pairing。
pub fn multi_pairing<'a, I1, I2>(lhs: I1, rhs: I2) -> Gt
where
    I1: Iterator<Item = &'a G1Projective>,
    I2: Iterator<Item = &'a G2Projective>,
{
    let res = <Bls12 as MultiMillerLoop>::multi_miller_loop(
        lhs.zip(rhs)
            .map(|(g1, g2)| (g1.to_affine(), G2Prepared::from(g2.to_affine())))
            .collect::<Vec<(G1Affine, G2Prepared)>>()
            .iter()
            .map(|(g1, g2)| (g1, g2))
            .collect::<Vec<(&G1Affine, &G2Prepared)>>()
            .as_slice(),
    );

    res.final_exponentiation()
}

/// 返回随机 `blstrs::Scalar`。
///
/// 相当快：623 nanosecond / call。
pub fn random_scalar<R>(rng: &mut R) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    random_scalar_internal(rng, false)
}

/// 返回随机 `blstrs::Scalar`，可选地限制为非零。
pub fn random_scalar_internal<R>(rng: &mut R, exclude_zero: bool) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut big_uint;

    loop {
        // NOTE(Alin): 这里使用 rejection-sampling（例如 https://cs.stackexchange.com/a/2578/54866）。
        // 替代做法是采样两倍标量域大小并使用 `random_scalar_from_uniform_bytes`，
        // 但实际更慢（950ns vs 623ns）。
        big_uint = rng.gen_biguint_below(&SCALAR_FIELD_ORDER);

        // 某些 key material 不能为零，因为它需要在标量域中有逆元。
        if !exclude_zero || !big_uint.is_zero() {
            break;
        }
    }

    biguint_to_scalar(&big_uint)
}
