// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供从 prime field 和 elliptic curve group 等密码学结构中采样随机元素的函数。
//! `arkworks` 自身也能完成这些操作；这里的目的，是使用本 crate 依赖的 `rand`
//! 版本，因为它可能不同于 `arkworks` 使用的版本，不能直接互换。

use crate::{arkworks::hashing, utils::powers};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::PrimeField;
use rand::Rng;

/// 面向本 crate 较旧 RNG 接口的 `ark_ff` `UniformRand` 版本。
pub trait UniformRand {
    /// 安全地生成一个随机 `Self` 实例。
    fn rand<R: Rng>(rng: &mut R) -> Self;
}

/// NOTE: 此函数的 "unsafe" 指密码学语义：调用方会知道随机点相对于 generator 的离散日志。
/// 在许多应用中，这不可接受。它不是 Rust `unsafe`。
/// benchmark 显示，生成 *single* 点时它和 `unsafe_random_point()` 速度接近，约 30µs。
pub fn unsafe_random_point_slow<C: CurveGroup, R>(rng: &mut R) -> C
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    let r: C::ScalarField = sample_field_element(rng);

    C::generator().mul(r)
}

/// 从 group 中采样 `n` 个均匀随机元素，但调用方会知道随机点的离散日志，因此在密码学语义上
/// 是 unsafe 的。
/// benchmark 显示它比 `unsafe_random_points` 慢约 3.5x；可能是 hashing 的昂贵部分被复用？
/// TODO: 未来移除。
pub fn unsafe_random_points_slow<C: CurveGroup, R>(n: usize, rng: &mut R) -> Vec<C>
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    (0..n)
        .map(|_| unsafe_random_point_slow::<C, R>(rng))
        .collect()
}

/// 通过把随机字节 hash 到曲线来生成更快的 "unsafe" 随机点。
/// 仍然不算很快，并且继承 `unsafe_hash_to_affine` 的时序边界。
pub fn unsafe_random_point<A: AffineRepr, R>(rng: &mut R) -> A
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    // 生成随机字节。
    let mut buf = [0u8; 32];
    rng.fill_bytes(&mut buf);

    // hash 到曲线（使用 unsafe_hash_to_affine）。
    hashing::unsafe_hash_to_affine(&buf, b"unsafe_random_point")
}

/// 与上面类似，但为了调用方便把 affine element 转成 group element。
pub fn unsafe_random_point_group<C: CurveGroup, R>(rng: &mut R) -> C
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    unsafe_random_point::<C::Affine, _>(rng).into()
}

/// 从 group 中采样 `n` 个均匀随机元素；由于内部 hash-to-curve 流程可能受时序攻击影响，
/// 该函数在密码学语义上需要谨慎使用。
pub fn unsafe_random_points<A: AffineRepr, R>(n: usize, rng: &mut R) -> Vec<A>
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    (0..n).map(|_| unsafe_random_point(rng)).collect()
}

/// 与上面类似，但为了调用方便把 affine elements 转成 group elements。
pub fn unsafe_random_points_group<C: CurveGroup, R>(n: usize, rng: &mut R) -> Vec<C>
where
    R: rand_core::RngCore + rand_core::CryptoRng,
{
    (0..n)
        .map(|_| unsafe_random_point::<C::Affine, _>(rng).into())
        .collect()
}

/// 从 prime field `F` 中采样 `n` 个均匀随机元素。
pub fn sample_field_elements<F: PrimeField, R: Rng>(n: usize, rng: &mut R) -> Vec<F> {
    (0..n).map(|_| sample_field_element::<F, R>(rng)).collect()
}

/// 采样一个随机域元素，并返回它的前 `len` 个幂
/// `[1, x, x^2, ..., x^(len-1)]`。常用于 Schwartz-Zippel 加权批处理。
pub fn sample_field_element_with_powers<F: PrimeField, R: Rng>(
    len: usize,
    rng: &mut R,
) -> (F, Vec<F>) {
    let x = sample_field_element::<F, R>(rng);
    let p = powers(x, len);
    (x, p)
}

/// 使用 rejection sampling 从 prime field `F` 中采样均匀随机元素。
/// benchmark 显示它比下面的 `scalar_from_uniform_be_bytes()` 快约 10x。
/// 该流程不是 constant-time；仅应在采样随机公开输入时使用，不能用于 secret-dependent 路径。
///
/// 需要 `PrimeField`，因为会访问 `F::MODULUS_BIT_SIZE`。
pub fn sample_field_element<F: PrimeField, R: Rng>(rng: &mut R) -> F {
    loop {
        // `F` 所需的字节数。
        let num_bits = F::MODULUS_BIT_SIZE as usize;
        let num_bytes = num_bits.div_ceil(8);

        // 抽取足够覆盖域大小的随机字节。
        let mut bytes = vec![0u8; num_bytes];
        rng.fill_bytes(&mut bytes);

        // 按 little-endian 字节解释，并要求落入模数范围。
        if let Some(f) = F::from_random_bytes(&bytes) {
            return f;
        }
    }
}

/// 从双倍长度的 little-endian 随机字节数组构造标量，并按域阶取模。
pub fn scalar_from_uniform_be_bytes<F: PrimeField, R: Rng>(rng: &mut R) -> F {
    let num_bits = F::MODULUS_BIT_SIZE as usize;
    let num_bytes = num_bits.div_ceil(8);

    let mut bytes = vec![0u8; 2 * num_bytes];
    rng.fill_bytes(&mut bytes);

    F::from_le_bytes_mod_order(&bytes)
}
