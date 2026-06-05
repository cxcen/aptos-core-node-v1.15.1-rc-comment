// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::blstrs::{
    biguint_to_scalar, G1_PROJ_NUM_BYTES, G2_PROJ_NUM_BYTES, SCALAR_FIELD_ORDER, SCALAR_NUM_BYTES,
};
/// TODO(Security): 本文件用于绕过 `rand_core_hell` 问题，背景简述如下。
///
/// 理想情况下，可以直接写下面这种更自然的代码：
///
/// ```ignore
/// let mut dk = Scalar::random(rng);
/// while dk.is_zero() {
///     dk = Scalar::random(rng);
/// }
/// ```
///
/// 但 `aptos-crypto` 依赖的 `rand`/`rand_core` 版本比 `blstrs` 旧，当前无法直接这样组合。
use blstrs::{G1Projective, G2Projective, Gt, Scalar};
use group::Group;
use num_bigint::BigUint;
use num_integer::Integer;
use std::ops::Mul;

/// hash-based randomness generation 使用的 domain separator，用于绕过 `rand_core_hell`。
pub const DST_RAND_CORE_HELL: &[u8; 24] = b"APTOS_RAND_CORE_HELL_DST";

pub fn random_nonzero_scalar<R>(rng: &mut R) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    aptos_crypto::blstrs::random_scalar_internal(rng, true)
}

pub fn random_scalar_from_uniform_bytes(bytes: &[u8; 2 * SCALAR_NUM_BYTES]) -> Scalar {
    let bignum = BigUint::from_bytes_le(&bytes[..]);
    let remainder = bignum.mod_floor(&SCALAR_FIELD_ORDER);

    biguint_to_scalar(&remainder)
}

pub fn random_128bit_scalar<R>(rng: &mut R) -> Scalar
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut low_bytes = [0u8; SCALAR_NUM_BYTES / 2];
    rng.fill(&mut low_bytes[..]);

    // 通过补零把 128-bit 随机数扩展成 little-endian 的 32-byte array。
    let mut full_bytes = [0u8; SCALAR_NUM_BYTES];

    // 将 128-bit 随机数复制到 32-byte array 的低半部分。
    full_bytes[..SCALAR_NUM_BYTES / 2].copy_from_slice(&low_bytes);

    Scalar::from_bytes_le(&full_bytes).unwrap()
}

/// 使用旧版 RNG 输入生成随机 `blstrs::G1Projective`。
///
/// 较慢：大约需要 50 微秒。
pub fn random_g1_point<R>(rng: &mut R) -> G1Projective
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut rand_seed = [0u8; 2 * G1_PROJ_NUM_BYTES];
    rng.fill(rand_seed.as_mut_slice());

    G1Projective::hash_to_curve(rand_seed.as_slice(), DST_RAND_CORE_HELL, b"G1")
}

/// 使用旧版 RNG 输入生成随机 `blstrs::G2Projective`。
///
/// 较慢：大约需要 150 微秒。
pub fn random_g2_point<R>(rng: &mut R) -> G2Projective
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut rand_seed = [0u8; 2 * G2_PROJ_NUM_BYTES];
    rng.fill(rand_seed.as_mut_slice());

    G2Projective::hash_to_curve(rand_seed.as_slice(), DST_RAND_CORE_HELL, b"G2")
}

/// 使用旧版 RNG 输入生成随机 `blstrs::GT`。
///
/// 大约需要 507 微秒。
///
/// 注意：该函数是 "insecure" 的，因为调用方会知道随机 `G_T` point 相对 generator 的
/// discrete log。许多协议中这不可接受，因此只能用于明确允许该泄露的测试或 benchmark。
pub fn insecure_random_gt_point<R>(rng: &mut R) -> Gt
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let s = aptos_crypto::blstrs::random_scalar(rng);

    // TODO(TestingPerf): 由于 `fp12::Fp12` 未暴露，当前无法更高效地采样。
    Gt::generator().mul(s)
}

/// 使用给定 RNG 生成随机 `blstrs::Scalar` vector。
pub fn random_scalars<R>(n: usize, rng: &mut R) -> Vec<Scalar>
where
    R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
{
    let mut v = Vec::with_capacity(n);

    for _ in 0..n {
        v.push(aptos_crypto::blstrs::random_scalar(rng));
    }

    debug_assert_eq!(v.len(), n);

    v
}

/// 使用给定 RNG 生成随机 `blstrs::G1Projective` vector。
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

/// 使用给定 RNG 生成随机 `blstrs::G2Projective` vector。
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

/// 使用给定 RNG 生成随机 `blstrs::GT` vector。
///
/// WARNING: Insecure。原因见 `insecure_random_gt_point` 注释。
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

/// benchmark 有时只需要外形随机的 points，因此使用这个更快但 **insecure** 的函数。
/// 它不适合生产协议，也不会提供不可预测性安全边界。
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

/// `insecure_random_g1_points` 的 G2 版本。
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
