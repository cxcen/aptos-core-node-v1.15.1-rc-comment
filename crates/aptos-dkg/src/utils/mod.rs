// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::utils::{
    parallel_multi_pairing::parallel_multi_pairing_slice, random::random_scalar_from_uniform_bytes,
};
use blstrs::{pairing, G1Affine, G1Projective, G2Affine, G2Projective, Gt};
use group::{Curve, Group};
use rayon::ThreadPool;
use sha3::Digest;
use std::ops::Mul;

pub mod parallel_multi_pairing;
pub mod random;
pub mod test_utils;

#[inline]
pub fn is_power_of_two(n: usize) -> bool {
    n != 0 && (n & (n - 1) == 0)
}

/// 将指定 `msg` 和 domain separation tag `dst` 哈希成 `Scalar`。
/// 具体做法是计算 512-bit 值 `SHA3-512(SHA3-512(dst) || msg)`，再按 field order 取模。
/// 设计与 `curve25519-dalek` 中说明的 hash-to-field 思路一致：
/// <https://crypto.stackexchange.com/questions/88002/how-to-map-output-of-hash-algorithm-to-a-finite-field>
///
/// 注意：该 helper 只使用传入的 `dst` 做局部分离，不会自动绑定 player index、权重、
/// threshold、public parameters 或 transcript；调用方必须为具体协议提供不会混淆的 DST/context。
pub fn hash_to_scalar(msg: &[u8], dst: &[u8]) -> blstrs::Scalar {
    // 第一步，先计算 `dst_hash = H(dst)`。
    let mut hasher = sha3::Sha3_512::new();
    hasher.update(dst);
    let binding = hasher.finalize();
    let dst_hash = binding.as_slice();

    // 第二步，计算 `H(dst_hash, msg)`。
    let mut hasher = sha3::Sha3_512::new();
    hasher.update(dst_hash);
    hasher.update(msg);
    let binding = hasher.finalize();
    let bytes = binding.as_slice();

    assert_eq!(bytes.len(), 64);

    match bytes.try_into() {
        Ok(chunk) => random_scalar_from_uniform_bytes(chunk),
        Err(_) => panic!("Expected a 64-byte SHA3-512 hash, but got a different size"),
    }
}

/// 绕过 `blst_hell` bug（见 README.md），并显式检查 bases/scalars 长度一致。
pub fn g1_multi_exp(bases: &[G1Projective], scalars: &[blstrs::Scalar]) -> G1Projective {
    if bases.len() != scalars.len() {
        panic!(
            "blstrs's multiexp has heisenbugs when the # of bases != # of scalars ({} != {})",
            bases.len(),
            scalars.len()
        );
    }

    match bases.len() {
        0 => G1Projective::identity(),
        1 => bases[0].mul(scalars[0]),
        _ => G1Projective::multi_exp(bases, scalars),
    }
}

/// 绕过 `blst_hell` bug（见 README.md），并显式检查 bases/scalars 长度一致。
pub fn g2_multi_exp(bases: &[G2Projective], scalars: &[blstrs::Scalar]) -> G2Projective {
    if bases.len() != scalars.len() {
        panic!(
            "blstrs's multiexp has heisenbugs when the # of bases != # of scalars ({} != {})",
            bases.len(),
            scalars.len()
        );
    }
    match bases.len() {
        0 => G2Projective::identity(),
        1 => bases[0].mul(scalars[0]),
        _ => G2Projective::multi_exp(bases, scalars),
    }
}

pub fn parallel_multi_pairing<'a, I1, I2>(
    lhs: I1,
    rhs: I2,
    pool: &ThreadPool,
    min_length: usize,
) -> Gt
where
    I1: Iterator<Item = &'a G1Projective>,
    I2: Iterator<Item = &'a G2Projective>,
{
    parallel_multi_pairing_slice(
        lhs.zip(rhs)
            .map(|(g1, g2)| (g1.to_affine(), g2.to_affine()))
            .collect::<Vec<(G1Affine, G2Affine)>>()
            .iter()
            .map(|(g1, g2)| (g1, g2))
            .collect::<Vec<(&G1Affine, &G2Affine)>>()
            .as_slice(),
        pool,
        min_length,
    )
}

/// 供宏生成的 WVUF 代码复用；`blstrs` 对 generic 支持有限，因此保留这个方向固定的 wrapper。
pub fn multi_pairing_g1_g2<'a, I1, I2>(lhs: I1, rhs: I2) -> Gt
where
    I1: Iterator<Item = &'a G1Projective>,
    I2: Iterator<Item = &'a G2Projective>,
{
    aptos_crypto::blstrs::multi_pairing(lhs, rhs)
}

/// 供宏生成的 WVUF 代码复用；输入方向为 G2/G1，内部调整为 `blstrs` 支持的 pairing 顺序。
pub fn multi_pairing_g2_g1<'a, I1, I2>(lhs: I1, rhs: I2) -> Gt
where
    I1: Iterator<Item = &'a G2Projective>,
    I2: Iterator<Item = &'a G1Projective>,
{
    aptos_crypto::blstrs::multi_pairing(rhs, lhs)
}

/// 供宏生成的 WVUF 代码复用的 G1/G2 pairing wrapper。
pub fn pairing_g1_g2(lhs: &G1Affine, rhs: &G2Affine) -> Gt {
    pairing(lhs, rhs)
}

/// 供宏生成的 WVUF 代码复用的 G2/G1 pairing wrapper，内部翻转为 G1/G2 pairing。
pub fn pairing_g2_g1(lhs: &G2Affine, rhs: &G1Affine) -> Gt {
    pairing(rhs, lhs)
}

pub trait HasMultiExp: for<'a> Sized + Clone {
    fn multi_exp_slice(bases: &[Self], scalars: &[blstrs::Scalar]) -> Self;

    fn multi_exp_iter<'a, 'b, I>(
        bases: I,
        scalars: impl Iterator<Item = &'b blstrs::Scalar>,
    ) -> Self
    where
        I: Iterator<Item = &'a Self>,
        Self: 'a,
    {
        // TODO(Perf): `blstrs` 不直接支持 iterator 输入，因此这里会产生不必要的 clone。
        Self::multi_exp_slice(
            bases.cloned().collect::<Vec<Self>>().as_slice(),
            scalars.cloned().collect::<Vec<blstrs::Scalar>>().as_slice(),
        )
    }
}

impl HasMultiExp for G2Projective {
    fn multi_exp_slice(points: &[Self], scalars: &[blstrs::Scalar]) -> Self {
        g2_multi_exp(points, scalars)
    }
}

impl HasMultiExp for G1Projective {
    fn multi_exp_slice(points: &[Self], scalars: &[blstrs::Scalar]) -> Self {
        g1_multi_exp(points, scalars)
    }
}
