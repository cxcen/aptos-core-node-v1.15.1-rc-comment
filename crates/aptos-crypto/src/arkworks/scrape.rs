// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供一种机制，用于检查一组 polynomial evaluations 是否对应某个有界 degree
//! 的多项式。它实现 SCRAPE protocol [CD17e] 的 dual code word 方法。

use crate::{
    arkworks,
    arkworks::{msm::MsmInput, random},
};
use anyhow::{bail, ensure, Context};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{FftField, PrimeField};
use ark_poly::domain::{EvaluationDomain, Radix2EvaluationDomain};
use ark_std::vec::Vec;

/// degree 为 $n-t-1$ 的 dual code word polynomial $f$，用于检查另一个多项式的
/// $n$ 个 evaluations（通常是在 roots-of-unity 上的 $p(\omega^i)$,
/// \forall i \in [0, n)$）是否编码了 degree $\le t-1$ 的多项式。
///
/// 当 `includes_zero` 为 true 时，$n$ 个 evaluations 中有 $n-1$ 个位于 roots of unity，
/// 第 $n$ 个 evaluation 位于 zero。
pub struct LowDegreeTest<'a, F: FftField> {
    f: Vec<F>,
    includes_zero: bool,
    t: usize,
    n: usize,
    batch_dom: &'a Radix2EvaluationDomain<F>, // TODO: 也许可以泛化到 Radix2EvaluationDomain 之外。
}

impl<'a, F: PrimeField> LowDegreeTest<'a, F> {
    /// 使用预先生成的随机多项式 `f` 创建新的 LDT，期望 degree 为 `n-t-1`。
    pub fn new(
        f: Vec<F>,
        t: usize,
        n: usize,
        includes_zero: bool,
        batch_dom: &'a Radix2EvaluationDomain<F>,
    ) -> anyhow::Result<Self> {
        let min_size = if includes_zero { n - 1 } else { n };
        if batch_dom.size() < min_size {
            bail!(
                "expected batch evaluation domain size {} to be >= {}",
                batch_dom.size(),
                min_size
            );
        }

        if t > n {
            bail!("expected threshold {} to be <= {}", t, n)
        }

        if f.len() != n - t {
            bail!(
                "random polynomial f degree is {}; expected degree n - t - 1 = {}",
                f.len() - 1,
                n - t - 1
            )
        }

        if f.is_empty() && t != n {
            bail!("expected polynomial f to be non-empty when t != n");
        }

        Ok(Self {
            f,
            includes_zero,
            t,
            n,
            batch_dom,
        })
    }

    /// 通过选择期望 degree 为 `n-t-1` 的随机多项式 `f` 创建新的 LDT。
    pub fn random<R: rand::RngCore + rand::CryptoRng>(
        rng: &mut R,
        t: usize,
        n: usize,
        includes_zero: bool,
        batch_dom: &'a Radix2EvaluationDomain<F>,
    ) -> Self {
        Self::new(
            random::sample_field_elements(n - t, rng),
            t,
            n,
            includes_zero,
            batch_dom,
        )
        .unwrap()
    }

    /// 当 `include_zero` 为 false 时，检查保存在 `evals[i]` 中的 evaluations
    /// $p(\omega^i)$, \forall i \in [0, n)$ 是否编码了 degree $\le t-1$ 的多项式。
    ///
    /// 当 `include_zero` 为 true 时，检查 `evals[n-1]` 中的 $p(0)$ 和 `evals[i]` 中的
    /// $p(\omega^i)$ 是否编码了 degree $\le t-1$ 的多项式（即 roots of unity 上只有
    /// $n-1$ 个 evaluations）。
    pub fn low_degree_test(&self, evals: &[F]) -> anyhow::Result<()> {
        // 当 `includes_zero` 为 true 时，这包含 zero 处的额外 evaluation。
        if evals.len() != self.n {
            bail!("Expected {} evaluations; got {}", self.n, evals.len());
        }

        // 这种情况下，$n$ 个 evaluations 总能编码 degree $\le n-1$ 的多项式，因此返回 true。
        if self.t == self.n {
            return Ok(());
        }

        let v_times_f = self.dual_code_word();

        // 令 v_i 为 `dual_code_word` 调用中 `all_lagrange_denominators` 返回的系数。
        //
        // 当 `includes_zero` 为 false 时，计算
        // \sum_{i \in [0, n)} p(\omega^i) v_i f(\omega^i)，其结果应为零。
        // 当 `includes_zero` 为 true 时，计算同一个表达式，但额外乘上 v_n f(0) 项。
        debug_assert_eq!(
            evals.len(),
            v_times_f.len(),
            "Lengh of evals and v_times_f did not match"
        );

        let zero: F = evals
            .iter()
            .zip(v_times_f.iter())
            .map(|(p, vf)| p.mul(vf))
            .sum();

        (zero.is_zero()).then_some(()).context(format!(
            "the LDT scalar inner product should return zero, but instead returned {}",
            zero
        ))
    }

    /// 构造 LDT 使用的 MSM 输入：affine group elements 及其对应的 dual-codeword scalars。
    pub fn ldt_msm_input<A: AffineRepr<ScalarField = F>>(
        &self,
        bases: &[A],
    ) -> anyhow::Result<MsmInput<A, F>> {
        if bases.len() != self.n {
            bail!("Expected {} evaluations; got {}", self.n, bases.len())
        }

        if self.t == self.n {
            // 这种情况下 MSM 已知会求值为零；返回空输入，使调用方仍可沿用统一 pipeline。
            return Ok(MsmInput {
                bases: vec![],
                scalars: vec![],
            });
        }

        let v_times_f = self.dual_code_word();

        let scalars = v_times_f;

        MsmInput::new(bases.to_vec(), scalars)
    }

    /// 给定 group elements $G^{p(\omega^i)}$ 时执行 LDT。
    pub fn low_degree_test_group<C: CurveGroup<ScalarField = F>>(
        &self,
        evals: &[C::Affine],
    ) -> anyhow::Result<()> {
        // Step 1: 构造 MSM 输入。
        let msm_input = self.ldt_msm_input(evals)?;

        // 平凡情形下提前返回。
        if msm_input.bases.is_empty() {
            return Ok(());
        }

        // Step 2: 执行 MSM。
        let result = C::msm(&msm_input.bases, &msm_input.scalars).unwrap();

        // Step 3: 强制检查期望的零值。
        ensure!(
            result == C::ZERO,
            "the LDT MSM should have returned zero, but returned {}",
            result
        );

        Ok(())
    }

    /// 返回 SCRAPE low-degree test 的 dual code word（见 [CD17e] Section 2.1），
    /// 适用于 degree 为 `deg` 的多项式在下列点集上的求值：
    ///
    ///  - 当 `include_zero` 为 false 时，`batch_dom` 中的全部 $n$ 个 roots of unity
    ///  - 当 `include_zero` 为 true 时，0 以及 `batch_dom` 中全部 $n-1$ 个 roots of unity
    ///
    /// [CD17e] SCRAPE: Scalable Randomness Attested by Public Entities; by Ignacio Cascudo and
    /// Bernardo David; in Cryptology ePrint Archive, Report 2017/216; 2017;
    /// https://eprint.iacr.org/2017/216
    pub fn dual_code_word(&self) -> Vec<F> {
        // 当 `include_zero` 为 true 时，`f` 的大小覆盖 f(X) 在 roots-of-unity 上的
        // `n` 个 evaluations 以及 f(0)。
        let fft_size = if self.includes_zero {
            self.n - 1
        } else {
            self.n
        };
        let f_0 = self.f[0];

        // 计算所有 $i \in [0, n)$ 的 $f(\omega^i)$。
        let mut f_evals = self.batch_dom.fft(&self.f);
        f_evals.truncate(fft_size);

        // 计算 Lagrange denominators。
        let v = arkworks::shamir::all_lagrange_denominators(
            self.batch_dom,
            fft_size,
            self.includes_zero,
        );

        // 如果 `include_zero` 为 true，追加 f(0)。
        let mut extra = Vec::with_capacity(1);
        if self.includes_zero {
            extra.push(f_0);
        }

        // 计算 $v_i f(\omega^i), \forall i \in [0, n)$；若 `include_zero` 为 true，
        // 还计算 $v_n f(0)$。
        debug_assert_eq!(f_evals.len() + extra.len(), v.len());
        f_evals
            .iter()
            .chain(extra.iter())
            .zip(v.iter())
            .map(|(v, f)| v.mul(f))
            .collect::<Vec<F>>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::arkworks::shamir::ShamirThresholdConfig;
    use ark_bn254::Fr;
    use ark_ff::PrimeField;
    use ark_std::vec::Vec;
    use rand::thread_rng;

    /// 通过采样系数来模拟采样随机多项式的 helper。
    fn sample_random_polynomial<F: PrimeField, R: rand::Rng>(degree: usize, rng: &mut R) -> Vec<F> {
        random::sample_field_elements(degree + 1, rng)
    }

    #[test]
    fn test_ldt_correctness() {
        let mut rng = thread_rng();

        // TODO: 将 get_threshold_configs_for_testing() 和 ThresholdConfig trait 移到 aptos-crypto。
        for t in 1..8 {
            for n in (t + 1)..(3 * t + 1) {
                let sc = ShamirThresholdConfig::new(t, n);

                // degree 为 t-1 的多项式 p(X)。
                let p = sample_random_polynomial::<Fr, _>(t - 1, &mut rng);

                let mut evals = sc.domain.fft(&p);
                evals.truncate(n);

                // 给定 N = n.next_power_of_two() roots of unity 的 domain 上 n 个 roots of unity
                // 处的 evals，测试 deg(p) < t。
                let ldt = LowDegreeTest::random(&mut rng, sc.t, sc.n, false, &sc.domain);
                assert!(ldt.low_degree_test(&evals).is_ok());

                if sc.t < sc.n {
                    // 给定 roots of unity 处的 evals，测试 deg(p) < t + 1。
                    let ldt = LowDegreeTest::random(&mut rng, sc.t + 1, sc.n, false, &sc.domain);
                    assert!(ldt.low_degree_test(&evals).is_ok());
                }

                // 给定 roots of unity 处的 evals 以及 p(0)，测试 deg(p) < t。
                evals.push(p[0]);
                let ldt = LowDegreeTest::random(&mut rng, sc.t, sc.n + 1, true, &sc.domain);
                assert!(ldt.low_degree_test(&evals).is_ok());
            }
        }
    }

    #[test]
    fn test_ldt_soundness() {
        let mut rng = thread_rng();

        for t in 1..8 {
            for n in (t + 1)..(3 * t + 1) {
                let sc = ShamirThresholdConfig::new(t, n);

                // degree 为 t 的多项式 f(X)，比 LDT 期望的 degree 高 1。
                let p = sample_random_polynomial::<Fr, _>(t, &mut rng);

                let mut evals = sc.domain.fft(&p);
                evals.truncate(n);

                // 给定 roots of unity 处的 evals，测试 deg(p) < t。
                // 这应失败，因为 deg(p) = t。
                let ldt = LowDegreeTest::random(&mut rng, sc.t, sc.n, false, &sc.domain);
                assert!(
                    ldt.low_degree_test(&evals).is_err(),
                    "LDT unexpectedly passed. n: {}, t: {}",
                    n,
                    t
                );

                // 给定 roots of unity 处的 evals 以及 p(0)，测试 deg(p) < t。
                // 这应失败，因为 deg(p) = t。
                evals.push(p[0]);
                let ldt = LowDegreeTest::random(&mut rng, sc.t, sc.n + 1, true, &sc.domain); // 这里使用 n+1，因为添加了 p(0)。
                assert!(
                    ldt.low_degree_test(&evals).is_err(),
                    "LDT unexpectedly passed. n: {}, t: {}",
                    n,
                    t
                );
            }
        }
    }
}
