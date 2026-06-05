// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 arkworks 相关 helper 函数。

pub mod differentiate;
pub mod hashing;
pub mod msm;
pub mod random;
pub mod scrape;
pub mod serialization;
pub mod shamir;
pub mod srs;
//pub mod sumcheck;
pub mod vanishing_poly;
pub mod weighted_sum;

use ark_ec::{pairing::Pairing, scalar_mul::BatchMulPreprocessing, AffineRepr, CurveGroup};
use ark_ff::{BigInteger, FftField, Field, PrimeField};
use ark_poly::EvaluationDomain;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

/// pairing-friendly elliptic curve 的一对 canonical group generators。
#[derive(CanonicalSerialize, CanonicalDeserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct GroupGenerators<E: Pairing> {
    /// G₁ group 的 generator（affine coordinates）。
    pub g1: E::G1Affine,
    /// G₂ group 的 generator（affine coordinates）。
    pub g2: E::G2Affine,
}

impl<E: Pairing> Default for GroupGenerators<E> {
    fn default() -> Self {
        Self {
            g1: E::G1Affine::generator(),
            g2: E::G2Affine::generator(),
        }
    }
}

/// 返回前 `ell` 个 2 的幂，并表示为 scalar field elements，即
/// [1, 2, 4, 8, 16, ..., 2^{ell - 1}]
/// TODO: 理论上应略快于 `utils` 中的 `powers()`，但尚未测试。
pub fn powers_of_two<F: Field>(ell: usize) -> Vec<F> {
    (0..ell).map(|j| F::from(1u64 << j)).collect()
}

/// 通过将一个 base group element（affine representation）分别乘以每个 scalar，
/// 来对 scalars 做 commitment 风格的转换。
///
/// 等价于 `[base * s for s in scalars]`。
pub fn batch_mul<C: CurveGroup + ark_ec::ScalarMul>(
    table: &BatchMulPreprocessing<C>,
    scalars: &[C::ScalarField],
) -> Vec<C> {
    scalars.iter().map(|e| windowed_mul(table, e)).collect()
}

// 这里复制了一部分 `arkworks` 代码，因为它的 `batch_mul()` 会强制做 batch normalisation；
// 我们希望等更多元素计算完成后再归一化。
fn windowed_mul<T: CurveGroup + ark_ec::ScalarMul>(
    table: &BatchMulPreprocessing<T>,
    scalar: &T::ScalarField,
) -> T {
    let outerc = table.max_scalar_size.div_ceil(table.window);
    let modulus_size = T::ScalarField::MODULUS_BIT_SIZE as usize;
    let scalar_val = scalar.into_bigint().to_bits_le();

    let mut res = T::from(table.table[0][0]);
    for outer in 0..outerc {
        let mut inner = 0usize;
        for i in 0..table.window {
            if outer * table.window + i < modulus_size && scalar_val[outer * table.window + i] {
                inner |= 1 << i;
            }
        }
        res += &table.table[outer][inner];
    }
    res
}

// TODO: 这里可能有更好的实现方式。
/// 如果可行，将 prime field scalar 转成 `u32`。使用 `PrimeField` 是因为
/// `into_bigint()` 需要该约束。
pub fn scalar_to_u32<F: PrimeField>(scalar: &F) -> Option<u32> {
    let mut bytes = scalar.into_bigint().to_bytes_le();

    while bytes.last() == Some(&0) {
        bytes.pop();
    }

    if bytes.len() > 4 {
        // 超过 4 字节则无法放入 u32。
        return None;
    }

    // 补齐到 4 字节以便转换为 u32。
    let mut padded = [0u8; 4];
    padded[..bytes.len()].copy_from_slice(&bytes);

    Some(u32::from_le_bytes(padded))
}

/// 计算 scalar field 中所有 `num_omegas`-th roots of unity，其中 `num_omegas`
/// 必须是 2 的幂。
pub fn compute_roots_of_unity<F: FftField>(num_omegas: usize) -> Vec<F> {
    let eval_dom = ark_poly::Radix2EvaluationDomain::<F>::new(num_omegas)
        .expect("Could not reconstruct evaluation domain");
    eval_dom.elements().collect()
}

#[cfg(test)]
mod test_scalar_to_u32 {
    use super::scalar_to_u32;

    #[test]
    fn test_round_trip_for_valid_values() {
        for i in [0, 1, 42, 255, 65_535, 1_000_000, u32::MAX] {
            let scalar = ark_bn254::Fr::from(i as u64);
            assert_eq!(scalar_to_u32(&scalar), Some(i));
        }
    }
}
