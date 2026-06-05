// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为 BLS12-381 生成随机标量和椭圆曲线点的工具。

use crate::blstrs::{
    biguint_to_scalar, G1_PROJ_NUM_BYTES, G2_PROJ_NUM_BYTES, SCALAR_FIELD_ORDER, SCALAR_NUM_BYTES,
};
/// TODO(Security): 本文件是 `rand_core_hell` 问题的 workaround，问题简述如下。
///
/// 理想情况下，应当编写如下合理代码：
///
/// ```ignore
/// let mut dk = Scalar::random(rng);
/// while dk.is_zero() {
///     dk = Scalar::random(rng);
/// }
/// ```
///
/// 但由于 `aptos-crypto` 依赖的 `rand` 和 `rand_core` 版本比 `blstrs` 依赖的版本更旧，
/// 目前不能这样做。
use blstrs::{G1Projective, G2Projective, Gt, Scalar};
use group::Group;
use num_bigint::BigUint;
use num_integer::Integer;
use std::ops::Mul;

/// 基于哈希的随机性生成使用的 domain-separator，用于绕过 `rand_core_hell`。
pub const DST_RAND_CORE_HELL: &[u8; 24] = b"APTOS_RAND_CORE_HELL_DST";

/// 返回随机非零 `blstrs::Scalar`。
pub fn random_nonzero_scalar<R>(rng: &mut R) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    crate::blstrs::random_scalar_internal(rng, true)
}

/// 从均匀字节数组生成 `blstrs::Scalar`。
pub fn random_scalar_from_uniform_bytes(bytes: &[u8; 2 * SCALAR_NUM_BYTES]) -> Scalar {
    let bignum = BigUint::from_bytes_le(&bytes[..]);
    let remainder = bignum.mod_floor(&SCALAR_FIELD_ORDER);

    biguint_to_scalar(&remainder)
}

/// 生成随机 128-bit `blstrs::Scalar`。
pub fn random_128bit_scalar<R>(rng: &mut R) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut low_bytes = [0u8; SCALAR_NUM_BYTES / 2];
    rng.fill(&mut low_bytes[..]);

    // 通过用零扩展 128-bit 数字，创建 32 字节数组（little-endian）。
    let mut full_bytes = [0u8; SCALAR_NUM_BYTES];

    // 将 128-bit 随机数复制到 32 字节数组的低半部分。
    full_bytes[..SCALAR_NUM_BYTES / 2].copy_from_slice(&low_bytes);

    Scalar::from_bytes_le(&full_bytes).unwrap()
}

/// 给定旧版 RNG 作为输入，返回随机 `blstrs::G1Projective`。
///
/// 较慢：需要 50 microseconds。
pub fn random_g1_point<R>(rng: &mut R) -> G1Projective
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut rand_seed = [0u8; 2 * G1_PROJ_NUM_BYTES];
    rng.fill(rand_seed.as_mut_slice());

    G1Projective::hash_to_curve(rand_seed.as_slice(), DST_RAND_CORE_HELL, b"G1")
}

/// 给定旧版 RNG 作为输入，返回随机 `blstrs::G2Projective`。
///
/// 较慢：需要 150 microseconds。
pub fn random_g2_point<R>(rng: &mut R) -> G2Projective
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut rand_seed = [0u8; 2 * G2_PROJ_NUM_BYTES];
    rng.fill(rand_seed.as_mut_slice());

    G2Projective::hash_to_curve(rand_seed.as_slice(), DST_RAND_CORE_HELL, b"G2")
}

/// 给定旧版 RNG 作为输入，返回随机 `blstrs::GTProjective`。
///
/// 需要 507 microseconds。
///
/// NOTE: 该函数是 "insecure" 的，因为调用方会知道随机 G_T 点相对于 generator 的 discrete log。
/// 在许多应用中，这是不可接受的。
pub fn insecure_random_gt_point<R>(rng: &mut R) -> Gt
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let s = crate::blstrs::random_scalar(rng);

    // TODO(TestingPerf): 由于 `fp12::Fp12` 没有暴露，目前无法更高效地采样。
    Gt::generator().mul(s)
}

/// 给定 RNG 作为输入，返回随机 `blstrs::Scalar` 向量。
pub fn random_scalars<R>(n: usize, rng: &mut R) -> Vec<Scalar>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut v = Vec::with_capacity(n);

    for _ in 0..n {
        v.push(crate::blstrs::random_scalar(rng));
    }

    debug_assert_eq!(v.len(), n);

    v
}

/// 给定 RNG 作为输入，返回随机 `blstrs::G1Projective` 向量。
pub fn random_g1_points<R>(n: usize, rng: &mut R) -> Vec<G1Projective>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut v = Vec::with_capacity(n);

    for _ in 0..n {
        v.push(random_g1_point(rng));
    }

    debug_assert_eq!(v.len(), n);

    v
}

/// 给定 RNG 作为输入，返回随机 `blstrs::G2Projective` 向量。
pub fn random_g2_points<R>(n: usize, rng: &mut R) -> Vec<G2Projective>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut v = Vec::with_capacity(n);

    for _ in 0..n {
        v.push(random_g2_point(rng));
    }

    debug_assert_eq!(v.len(), n);

    v
}

/// 给定 RNG 作为输入，返回随机 `blstrs::GT` 向量。
///
/// WARNING: Insecure。见 `insecure_random_gt_point` 注释。
pub fn insecure_random_gt_points<R>(n: usize, rng: &mut R) -> Vec<Gt>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut v = Vec::with_capacity(n);

    for _ in 0..n {
        v.push(insecure_random_gt_point(rng));
    }

    debug_assert_eq!(v.len(), n);

    v
}

/// 有时 benchmark 需要生成看起来有些随机的点，因此这里使用这个更快但 **insecure** 的函数。
pub fn insecure_random_g1_points<R>(n: usize, rng: &mut R) -> Vec<G1Projective>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let point = random_g1_point(rng);
    let shift = random_g1_point(rng);
    let mut acc = point;
    (0..n)
        .map(|_| {
            acc = acc.double() + shift;
            acc
        })
        .collect::<Vec<G1Projective>>()
}

/// 类似 `insecure_random_g1_points`，但用于 G_2。
pub fn insecure_random_g2_points<R>(n: usize, rng: &mut R) -> Vec<G2Projective>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let point = random_g2_point(rng);
    let shift = random_g2_point(rng);
    let mut acc = point;
    (0..n)
        .map(|_| {
            acc = acc.double() + shift;
            acc
        })
        .collect::<Vec<G2Projective>>()
}
