// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 包含面向 arkworks 的 Shamir secret sharing 和 `ThresholdConfig` 实现。

use crate::{
    arkworks::{
        differentiate::DifferentiableFn, random::sample_field_elements, vanishing_poly,
        weighted_sum::WeightedSum,
    },
    player::Player,
    traits,
    traits::TSecretSharingConfig,
};
use anyhow::{anyhow, Result};
use ark_ec::CurveGroup;
use ark_ff::{batch_inversion, FftField, Field, PrimeField};
use ark_poly::{EvaluationDomain, Radix2EvaluationDomain};
use ark_std::fmt;
use rand::{seq::IteratorRandom, Rng};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::HashSet;

/// 由 player 及其关联 share value 组成的 Shamir share。
#[allow(type_alias_bounds)]
pub type ShamirShare<F: WeightedSum> = (Player, F);
/// 面向 elliptic curve groups 的 Shamir share 特化。
#[allow(type_alias_bounds)]
pub type ShamirGroupShare<G: CurveGroup> = ShamirShare<G>;

/// 所有已分发 secret keys 都应能从满足阈值的 \[dealt secret key\] shares 子集中重构。
pub trait Reconstructable<SSC: traits::TSecretSharingConfig>: Sized {
    /// "share" 类型。严格说这个命名略有偏差：仅有 share 值的 vec 不能重构，
    /// 还需要 `(Player, Self::Share)` 对的 vec，因此这个 pair 更接近 share 的定义。
    type ShareValue: Clone;

    /// reconstruct 函数：给定若干 shares，尝试重构底层 secret。
    fn reconstruct(sc: &SSC, shares: &[ShamirShare<Self::ShareValue>]) -> Result<Self>;
}

/// threshold cryptography scheme 的配置。通常会把 `F` 限制为 `PrimeField`，
/// 但理论上任意 field 都可行。
#[derive(Debug, Clone, Copy, Serialize, PartialEq, Eq)]
pub struct ShamirThresholdConfig<F: FftField> {
    /// 参与者（shares）总数。
    pub n: usize,
    /// 重构 secret 所需的 shares 阈值。注意在 MPC literature 中，`t` 通常表示最大对手阈值，
    /// 因而需要 `t + 1` 个 shares 才能重构 secret。
    pub t: usize,
    /// 用于 FFT-based polynomial operations。反序列化时从 `n` 重新计算。
    #[serde(skip)]
    pub domain: Radix2EvaluationDomain<F>,
}

impl<F: FftField> traits::TSecretSharingConfig for ShamirThresholdConfig<F> {
    /// 仅用于测试。
    fn get_random_player<R>(&self, rng: &mut R) -> Player
    where
        R: RngCore + CryptoRng,
    {
        Player {
            id: rng.gen_range(0, self.n),
        }
    }

    /// 仅用于测试。
    fn get_random_eligible_subset_of_players<R>(&self, mut rng: &mut R) -> Vec<Player>
    where
        R: RngCore,
    {
        (0..self.get_total_num_shares())
            .choose_multiple(&mut rng, self.t)
            .into_iter()
            .map(|i| self.get_player(i))
            .collect::<Vec<Player>>()
    }

    fn get_total_num_players(&self) -> usize {
        self.n
    }

    fn get_total_num_shares(&self) -> usize {
        self.n
    }
}

impl<F: FftField> traits::ThresholdConfig for ShamirThresholdConfig<F> {
    fn new(t: usize, n: usize) -> Result<Self> {
        let domain = Radix2EvaluationDomain::new(n) // 注意 `new(n)` 内部会执行 `n.next_power_of_two()`。
            .expect("Invalid domain size: {}");
        Ok(Self { n, t, domain })
    }

    fn get_threshold(&self) -> usize {
        self.t
    }
}

impl<F: FftField> fmt::Display for ShamirThresholdConfig<F> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ThresholdConfig {{ n: {}, t: {} }}", self.n, self.t)
    }
}

impl<'de, F: FftField> Deserialize<'de> for ShamirThresholdConfig<F> {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct BasicFields {
            n: usize,
            t: usize,
        }

        let BasicFields { n, t } = BasicFields::deserialize(deserializer)?;

        let domain = Radix2EvaluationDomain::new(n) // 注意 `new(n)` 内部会执行 `n.next_power_of_two()`。
            .ok_or_else(|| serde::de::Error::custom(format!("Invalid domain size: {}", n)))?;

        Ok(ShamirThresholdConfig { n, t, domain })
    }
}

// 这个函数仅用于 benchmark（TODO）。
#[allow(dead_code)]
fn naive_all_lagrange_coefficients<F: Field>(xs: &HashSet<F>) -> Vec<(F, F)> {
    let xs_vec: Vec<F> = xs.iter().cloned().collect();
    let n = xs_vec.len();

    // Step 1: 收集所有 i 的分母。
    let mut denominators = Vec::with_capacity(n);

    for (i, &xi) in xs_vec.iter().enumerate() {
        let mut denom = F::one();
        for (j, &xj) in xs_vec.iter().enumerate() {
            if i == j {
                continue;
            }
            denom *= xi - xj;
        }
        denominators.push(denom);
    }
    // Step 2: 一次性反转所有分母。
    let mut denom_invs = denominators.clone();
    batch_inversion(&mut denom_invs);

    // Step 3: 计算分子（j != i 时 -x_j 的乘积）。
    let mut results = Vec::with_capacity(n);
    for i in 0..n {
        let xi = xs_vec[i];
        let mut num = F::one();
        for (j, &xj) in xs_vec.iter().enumerate() {
            if i == j {
                continue;
            }
            num *= -xj;
        }

        let li = num * denom_invs[i];
        results.push((xi, li));
    }

    results
}

/// 计算 Radix-2 FFT domain 中一组 evaluation points 的 Lagrange denominators。
///
/// 具体来说，对在 `dom` 中 `\omega^0, \dots, \omega^{n-1}` 这些点上求值的多项式，
/// Lagrange denominators 为：
///
/// ```text
/// v_i = 1 / \prod_{j \ne i} (\omega^i - \omega^j)
/// ```
#[allow(non_snake_case)]
pub fn all_lagrange_denominators<F: FftField>(
    dom: &Radix2EvaluationDomain<F>,
    n: usize,
    include_zero: bool,
) -> Vec<F> {
    // A(X) = \prod_{i \in [0, n-1]} (X - \omega^i)
    let omegas: Vec<F> = dom.elements().take(n).collect();
    #[cfg(debug_assertions)]
    {
        assert_eq!(F::ONE, omegas[0]);
        for i in 1..n {
            assert_eq!(
                omegas[i - 1] * omegas[1],
                omegas[i],
                "omegas are not in sequence at index {}",
                i
            );
        }
    }

    //    use std::time::Instant;
    //    let start = Instant::now();
    // 这 **不是** X^n - 1，因为 \omega^i 不是 n-th roots of unity；
    // 它们是 N-th roots of unity，其中 N 是某个 2 的幂。
    let mut A = vanishing_poly::from_roots(&omegas);
    //    println!("vanishing_poly::from_roots took {:?}", start.elapsed());

    // A'(X) = \sum_{i \in [0, n-1]} \prod_{j \ne i, j \in [0, n-1]} (X - \omega^j)
    A.differentiate_in_place();
    let A_prime = A;

    // A'(\omega^i) = \prod_{j\ne i, j \in [n] } (\omega^i - \omega^j)
    let mut denoms = dom.fft(&A_prime);
    denoms.truncate(n);

    // 如果 `include_zero`，需要：
    if include_zero {
        // 1. 对所有 i \in [0, n)，增强为 A'(\omega_i) = A'(\omega_i) * \omega^i。
        for (i, denom) in denoms.iter_mut().enumerate().take(n) {
            *denom *= omegas[i];
        }

        // 2. 计算 A'(0) = \prod_{j \in [0, n)} (0 - \omega^j)。
        denoms.push((0..n).map(|i| -omegas[i]).product());
    }

    batch_inversion(&mut denoms);

    denoms
}

impl<F: FftField> ShamirThresholdConfig<F> {
    /// 初始化 `(t, n)` threshold scheme 配置。
    /// `domain` 会自动计算为大小 `n.next_power_of_two()` 的 radix-2 evaluation domain，
    /// 用于 FFT-based polynomial operations。
    pub fn new(t: usize, n: usize) -> Self {
        debug_assert!(t <= n, "Expected t <= n, but t = {} and n = {}", t, n);
        let domain = Radix2EvaluationDomain::new(n).unwrap();
        ShamirThresholdConfig { n, t, domain }
    }

    /// 返回该 `(t, n)` Shamir secret sharing scheme 的阈值 `t`。
    pub fn get_threshold(&self) -> usize {
        self.t
    }

    /// 返回该 `(t, n)` Shamir secret sharing 中的 player 总数 `n`。
    pub fn get_total_num_players(&self) -> usize {
        self.n
    }

    /// 快速 Lagrange coefficient 计算算法，来自论文
    /// "Towards Scalable Threshold Cryptosystems" by Alin Tomescu, Robert Chen, Yiming Zheng, Ittai
    /// Abraham, Benny Pinkas, Guy Golan Gueta and Srinivas Devadas
    /// （该论文可能又引用自 Modern Computer Algebra, by von zur Gathen and Gerhard）
    ///
    /// 输入是 roots-of-unity domain 的一个子集，用 indices 切片表示。
    /// 输出这些 x-coordinates 的 Lagrange coefficients。调用方必须保证 indices
    /// 指向 domain 中的有效点，且至少包含阈值数量的不同参与者。
    pub fn lagrange_for_subset(&self, indices: &[usize]) -> Vec<F> {
        // Step 0: 检查子集是否足够大。
        assert!(
            indices.len() >= self.t,
            "subset size {} is smaller than threshold t={}",
            indices.len(),
            self.t
        );

        let xs_vec: Vec<F> = indices.iter().map(|i| self.domain.element(*i)).collect();

        // Step 1: 计算以 xs 中所有 x 为根的多项式，并计算其在 0 处的值。
        let vanishing_poly = vanishing_poly::from_roots(&xs_vec);
        let vanishing_poly_at_0 = vanishing_poly.coeffs[0]; // vanishing_poly(0) = 常数项。

        // Step 2（分子）：对 xs 中每个 x，用 batch inversion 将 step 1 的多项式求值除以 (-x)。
        let mut neg_xs: Vec<F> = xs_vec.iter().map(|&x| -x).collect();
        batch_inversion(&mut neg_xs);
        let numerators: Vec<F> = neg_xs
            .iter()
            .map(|&inv_neg_x| vanishing_poly_at_0 * inv_neg_x)
            .collect();

        // Step 3a（分母）：计算 step 1 多项式的导数及其求值。
        let derivative = vanishing_poly.differentiate();
        let derivative_evals = derivative.evaluate_over_domain(self.domain).evals; // TODO: 加 filter 后也许无需存储所有 evals，但 batch inversion 会更麻烦。

        // Step 3b: 只保留相关求值，然后执行 batch inversion。
        let mut denominators: Vec<F> = indices.iter().map(|i| derivative_evals[*i]).collect();
        batch_inversion(&mut denominators);

        // Step 4: 计算 Lagrange coefficients。
        numerators
            .into_iter()
            .zip(denominators)
            .map(|(numerator, denom_inv)| numerator * denom_inv)
            .collect()
    }

    /// 使用 `(t, n)` Shamir Secret Sharing scheme 创建 secret 的 `n` 个 shares：
    /// 1. 输入一个 degree 为 `t-1` 的随机多项式。这里刻意在本文件外部生成它，
    ///    使其不依赖特定 `rand` crate 版本。
    /// 2. 使用 FFT 在 `domain` 上对该多项式求值，生成所有 evaluations，随后截断。
    pub fn share(&self, coeffs: &[F]) -> Vec<ShamirShare<F>> {
        debug_assert_eq!(coeffs.len(), self.t);
        let evals = self.domain.fft(coeffs);
        (0..self.n).map(|i| self.get_player(i)).zip(evals).collect()
    }

    /// 采样常数项为 `a0`、degree 为 `t - 1` 的随机多项式，通过 FFT 在配置的 domain 上求值，
    /// 并返回系数向量和前 `n` 个 evaluations。适用于 classic 和 weighted Shamir
    /// （例如 threshold config 中 `n = W` 的 weighted PVSS）。
    ///
    /// 注意本仓库使用 `t` 表示 reconstruction threshold，而 MPC literature 更常用 `t`
    /// 表示 adversary threshold。
    ///
    /// 返回包含多项式系数和 shares 的元组。
    #[allow(non_snake_case)]
    pub fn sample_polynomial_and_compute_shares<R: RngCore + CryptoRng>(
        &self,
        a0: F,
        rng: &mut R,
    ) -> (Vec<F>, Vec<F>)
    where
        F: PrimeField, // `sample_field_elements()` 需要此约束。
    {
        let mut coeffs = vec![a0];
        coeffs.extend(sample_field_elements::<F, _>(self.t - 1, rng));
        let mut evals = self.domain.fft(&coeffs);
        evals.truncate(self.n);
        debug_assert_eq!(evals.len(), self.n);
        (coeffs, evals)
    }
}

impl<T: WeightedSum> Reconstructable<ShamirThresholdConfig<T::Scalar>> for T {
    type ShareValue = T;

    // 可以接收超过 `sc.t` 个 shares，但为了效率只使用前 `sc.t` 个。
    fn reconstruct(
        sc: &ShamirThresholdConfig<T::Scalar>,
        shares: &[ShamirShare<Self::ShareValue>],
    ) -> Result<Self> {
        if shares.len() < sc.t {
            Err(anyhow!(
                "Incorrect number of shares provided, received {} but expected at least {}",
                shares.len(),
                sc.t
            ))
        } else {
            let (roots_of_unity_indices, bases): (Vec<usize>, Vec<Self::ShareValue>) = shares
                [..sc.t]
                .iter()
                .map(|(p, g_y)| (p.get_id(), g_y))
                .collect();

            let lagrange_coeffs = sc.lagrange_for_subset(&roots_of_unity_indices);

            Ok(T::weighted_sum(&bases, &lagrange_coeffs))
        }
    }
}

#[cfg(test)]
mod shamir_tests {
    use super::*;
    use crate::arkworks::random::sample_field_elements;
    use ark_bn254::{Fr, G1Affine};
    use ark_ec::AffineRepr as _;
    use ark_ff::One;
    use itertools::Itertools;

    fn single_lagrange(i: usize, xs_indices: &[usize], xs: &[Fr]) -> Fr {
        let mut prod = Fr::one();

        for &i_prime in xs_indices {
            if i == i_prime {
                continue;
            } else {
                prod *= -xs[i_prime];
                prod /= xs[i] - xs[i_prime];
            }
        }

        prod
    }

    #[test]
    fn test_all_lagrange() {
        use itertools::Itertools;

        for n in 2..8 {
            for t in 1..=n {
                let config = ShamirThresholdConfig::new(t, n);

                let elements: Vec<usize> = (0..n).collect();

                for subset in elements.iter().cloned().combinations(t) {
                    let lagrange_for_subset = config.lagrange_for_subset(&subset);

                    for (i, lagrange) in subset.iter().zip(&lagrange_for_subset) {
                        let expected = single_lagrange(
                            *i,
                            &subset,
                            &config.domain.elements().collect::<Vec<Fr>>(),
                        );
                        assert_eq!(
                            *lagrange, expected,
                            "Mismatch at i={:?}, subset={:?}, domain size={:?}",
                            i, subset, n
                        );
                    }
                }
            }
        }
    }

    fn sample_shares(
        rng: &mut impl rand::RngCore,
        t: usize,
        n: usize,
    ) -> (ShamirThresholdConfig<Fr>, Fr, Vec<ShamirShare<Fr>>) {
        let sharing_scheme = ShamirThresholdConfig::new(t, n);

        let coeffs = sample_field_elements(t, rng);

        let shares = sharing_scheme.share(&coeffs);
        (sharing_scheme, coeffs[0], shares)
    }

    #[test]
    fn test_reconstruct() {
        let mut rng = rand::thread_rng();
        for n in 2..6 {
            // 如有需要可以把这个值调大一些；该测试很快。
            for t in 1..=n {
                let (sharing_scheme, secret, shares) = sample_shares(&mut rng, t, n);

                for reconstruct_shares in shares.iter().combinations(t) {
                    let reconstruct_shares_vec: Vec<ShamirShare<Fr>> =
                        reconstruct_shares.into_iter().cloned().collect();

                    assert_eq!(
                        Fr::reconstruct(&sharing_scheme, &reconstruct_shares_vec).unwrap(),
                        secret
                    );
                }
            }
        }
    }

    #[test]
    fn test_reconstruct_in_exponent() {
        let mut rng = rand::thread_rng();
        for n in 2..8 {
            for t in 1..=n {
                let (sharing_scheme, secret, shares) = sample_shares(&mut rng, t, n);

                let shares_g1: Vec<ShamirGroupShare<G1Affine>> = shares
                    .into_iter()
                    .map(|(player, y)| (player, (G1Affine::generator() * y).into()))
                    .collect();

                for reconstruct_shares_g1 in shares_g1.into_iter().combinations(t) {
                    assert_eq!(
                        G1Affine::reconstruct(&sharing_scheme, &reconstruct_shares_g1).unwrap(),
                        G1Affine::generator() * secret
                    );
                }
            }
        }
    }

    #[test]
    fn test_all_lagrange_denominators_no_zero() {
        for n in [4, 8, 16] {
            let dom = Radix2EvaluationDomain::<Fr>::new(n).unwrap();

            // 计算 denominators。
            let denoms = all_lagrange_denominators(&dom, n, false);
            assert_eq!(denoms.len(), n);

            // 手工检查：对小 n，有 v_i = 1 / Π_{j≠i} (ω^i - ω^j)。
            let omegas: Vec<Fr> = dom.elements().collect();
            for i in 0..n {
                let mut expected = Fr::one();
                for j in 0..n {
                    if i != j {
                        expected *= omegas[i] - omegas[j];
                    }
                }
                expected = expected.inverse().unwrap();
                assert_eq!(denoms[i], expected, "Mismatch at index {}", i);
            }
        }
    }

    #[test]
    fn test_all_lagrange_denominators_with_zero() {
        for n in [4, 8, 16] {
            let dom = Radix2EvaluationDomain::<Fr>::new(n).unwrap();

            let denoms = all_lagrange_denominators(&dom, n, true);
            assert_eq!(denoms.len(), n + 1); // should include the zero term

            let omegas: Vec<Fr> = dom.elements().collect();

            // 检查最后一个元素对应 zero 处的点。
            let expected_zero_term_inv: Fr = (0..n).map(|i| -omegas[i]).product();
            let expected_zero_term = expected_zero_term_inv.inverse().unwrap();
            assert_eq!(denoms[n], expected_zero_term);
        }
    }
}
