// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Lagrange interpolation 的辅助函数。

use ark_ff::{FftField, Field};
use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};

const FFT_THRESH: usize = 64 * 16; // 实践中 `n` 较小，可以继续调大该阈值，影响不大。

/// 使用分治法递归计算给定点集的 **vanishing polynomial**。
///
/// vanishing polynomial `V(x)` 会在 `xs` 中每个点上取值为零。形式化地：
/// ```text
///     V(x_i) = 0  for all x_i in xs
/// ```
/// 换言之，V(X) = \prod_{x_i in xs} (X - x_i)。
pub fn from_roots<F: FftField>(roots: &[F]) -> DensePolynomial<F> {
    match roots.len() {
        0 => DensePolynomial::from_coefficients_vec(vec![F::one()]), // 这是否正确？F::one() 还是空 vec？
        1 => DensePolynomial::from_coefficients_vec(vec![-roots[0], F::one()]),
        2 => {
            let (a, b) = (roots[0], roots[1]);
            DensePolynomial::from_coefficients_vec(vec![a * b, -(a + b), F::one()])
        },
        3 => {
            let (a, b, c) = (roots[0], roots[1], roots[2]);
            DensePolynomial::from_coefficients_vec(vec![
                -(a * b * c),
                a * b + a * c + b * c,
                -(a + b + c),
                F::one(),
            ])
        }, // 不确定 2 和 3 的特化是否真的有用。
        _ => {
            let mid = roots.len() / 2;
            let (left, right) =
                rayon::join(|| from_roots(&roots[..mid]), || from_roots(&roots[mid..]));

            let result_len = left.coeffs.len() + right.coeffs.len() - 1;
            let dom_size = result_len.next_power_of_two();

            if dom_size < FFT_THRESH {
                naive_poly_mul(&left, &right)
            } else {
                &left * &right
            }
        },
    }
}

fn naive_poly_mul<F: Field>(a: &DensePolynomial<F>, b: &DensePolynomial<F>) -> DensePolynomial<F> {
    let a_coeffs = &a.coeffs;
    let b_coeffs = &b.coeffs;

    let mut out = vec![F::zero(); a_coeffs.len() + b_coeffs.len() - 1];

    for (i, ai) in a_coeffs.iter().enumerate() {
        for (j, bj) in b_coeffs.iter().enumerate() {
            out[i + j] += *ai * *bj;
        }
    }

    DensePolynomial::from_coefficients_vec(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ark_bn254::Fr;
    use ark_poly::{univariate::DensePolynomial, DenseUVPolynomial};
    use ark_std::{rand::thread_rng, One, UniformRand};

    #[test]
    fn test_compute_product() {
        let mut rng = thread_rng();

        for num_roots in 1..=16 {
            let frs: Vec<Fr> = (0..num_roots).map(|_| Fr::rand(&mut rng)).collect();

            // 用递归函数计算乘积。
            let product = from_roots(&frs);

            // 朴素计算乘积。
            let expected: DensePolynomial<Fr> = frs
                .into_iter()
                .map(|u| DensePolynomial::from_coefficients_vec(vec![-u, Fr::one()]))
                .reduce(|acc, f| acc * f)
                .unwrap();

            assert_eq!(product, expected);
        }
    }
}
