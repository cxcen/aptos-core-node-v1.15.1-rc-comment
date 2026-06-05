// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 这里大量代码来自 `jolt-core`。TODO: 需要与原实现做 benchmark 对比。

// WARNING: 该代码尚未经过完整审计，只应用于 benchmark 或实验路径。

use crate::{
    fiat_shamir::PolynomialCommitmentScheme as _,
    pcs::{
        traits::PolynomialCommitmentScheme,
        univariate_hiding_kzg::{self, CommitmentRandomness},
    },
    sigma_protocol::homomorphism::TrivialShape,
    Scalar,
};
use anyhow::Result;
use aptos_crypto::{
    arkworks::{
        msm::MsmInput,
        random::{sample_field_element, sample_field_elements},
        srs::SrsType,
        GroupGenerators,
    },
    utils::powers,
};
use ark_ec::{pairing::Pairing, AffineRepr, CurveGroup, VariableBaseMSM};
use ark_ff::batch_inversion;
use ark_poly::{
    evaluations::multivariate::multilinear::DenseMultilinearExtension,
    polynomial::univariate::DensePolynomial as UniPoly, DenseUVPolynomial, MultilinearExtension,
    Polynomial,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use ark_std::{One, Zero};
use core::fmt::Debug;
use itertools::izip;
use rand_core::{CryptoRng, RngCore};
use rayon::prelude::*;
use std::{iter, marker::PhantomData};

#[derive(Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ZeromorphProverKey<P: Pairing> {
    pub hiding_kzg_pp: univariate_hiding_kzg::CommitmentKey<P>,
    /// 打开 batched polynomial `f` 时使用的 offset。
    /// 原 `jolt-core` 代码里有一份名为 `open_pp` 的 public parameters copy，
    /// 其中 basis 已经平移到该 offset。
    pub open_offset: usize,
}

#[allow(non_snake_case)]
#[derive(Copy, Clone, Debug, CanonicalSerialize, CanonicalDeserialize)]
pub struct ZeromorphVerifierKey<P: Pairing> {
    pub hkzg_vk: univariate_hiding_kzg::VerificationKey<P>,
    pub tau_N_max_sub_2_N: P::G2Affine,
}

#[derive(Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize, Clone)]
pub struct ZeromorphCommitment<P: Pairing>(P::G1);

impl<P: Pairing> ZeromorphCommitment<P> {
    /// 返回内部 G1 element 的引用，例如 batch verify 合并时使用。
    pub fn as_inner(&self) -> &P::G1 {
        &self.0
    }

    /// 从 G1 element 构造 commitment，例如 batch verify 中的 combined commitment。
    pub fn from_g1(g: P::G1) -> Self {
        Self(g)
    }
}

impl<P: Pairing> Default for ZeromorphCommitment<P> {
    fn default() -> Self {
        Self(P::G1::zero())
    }
}

/// verifier 输入类型；Zeromorph 当前不做 MSM merging，因此与 commitment 相同。
#[derive(Clone, Debug, PartialEq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ZeromorphVerifierCommitment<P: Pairing>(pub ZeromorphCommitment<P>);

impl<P: Pairing> From<ZeromorphCommitment<P>> for ZeromorphVerifierCommitment<P> {
    fn from(c: ZeromorphCommitment<P>) -> Self {
        Self(c)
    }
}

#[derive(Clone, CanonicalSerialize, CanonicalDeserialize, Debug)]
pub struct ZeromorphProofProjective<P: Pairing> {
    pub pi: univariate_hiding_kzg::OpeningProofProjective<P>,
    pub q_hat_com: univariate_hiding_kzg::Commitment<P>, // 由 `q_k` 构造的 batched lifted-degree polynomial 的 KZG commitment。
    pub q_k_com: Vec<univariate_hiding_kzg::Commitment<P>>, // `q_k` 的 KZG commitments vector，底层类型为 `Vec<P::G1>`。
}

#[derive(Clone, CanonicalSerialize, CanonicalDeserialize, Debug)]
pub struct ZeromorphProof<P: Pairing> {
    pub pi: univariate_hiding_kzg::OpeningProof<P>,
    pub q_hat_com: univariate_hiding_kzg::CommitmentNormalised<P>,
    pub q_k_com: Vec<univariate_hiding_kzg::CommitmentNormalised<P>>,
}

impl<P: Pairing> From<ZeromorphProofProjective<P>> for ZeromorphProof<P> {
    fn from(p: ZeromorphProofProjective<P>) -> Self {
        let mut batch = vec![p.pi.pi_1.0, p.pi.pi_2];
        batch.push(p.q_hat_com.0);
        batch.extend(p.q_k_com.iter().map(|c| c.0));
        let normalized = P::G1::normalize_batch(&batch);
        Self {
            pi: univariate_hiding_kzg::OpeningProof {
                pi_1: normalized[0],
                pi_2: normalized[1],
            },
            q_hat_com: univariate_hiding_kzg::CommitmentNormalised(normalized[2]),
            q_k_com: normalized[3..]
                .iter()
                .map(|&a| univariate_hiding_kzg::CommitmentNormalised(a))
                .collect(),
        }
    }
}

/// Zeromorph opening 产生的 batched instance：包含 univariate polynomial `f`、opening point、
/// claimed value 和 randomness。可直接用 `open_batched_instance_with_hkzg` 打开，
/// 也可先与其他 instances 合并，再执行一次 univariate KZG open。
#[derive(Clone, Debug)]
pub struct ZeromorphBatchedOpeningInstance<P: Pairing> {
    pub f_coeffs: Vec<P::ScalarField>,
    pub rho: P::ScalarField,
    pub x: P::ScalarField,
    pub y: P::ScalarField,
    pub s: CommitmentRandomness<P::ScalarField>,
}

/// 为给定 polynomial 和 evaluation point 计算 multilinear quotient polynomials。
///
/// 给定 `n` 个 variables 上的 multilinear polynomial `poly`，以及
/// `point = [x_0, ..., x_{n-1}]`，该函数返回 `(quotients, eval)`：
///
/// - `quotients` 是 univariate polynomials `[q_0, q_1, ..., q_{n-1}]`，每个 polynomial
///   表示某个 variable 方向上的 quotient，并满足：
///
///     poly(X) - poly(point) = sum_{k=0}^{n-1} (X_k - point_k) * q_k(X_0, ..., X_{k-1})
///
/// - `eval` 是 polynomial 在该 point 上的 evaluation，即 `poly(point)`。
fn compute_multilinear_quotients<P: Pairing>(
    poly: &DenseMultilinearExtension<P::ScalarField>,
    point: &[P::ScalarField],
) -> (Vec<UniPoly<P::ScalarField>>, P::ScalarField) {
    let num_vars = poly.num_vars;
    assert_eq!(num_vars, point.len());

    // 该算法按 MSB 到 LSB 处理 variables（`i=0` 处理 split 最大的第一个 variable）。
    // `DenseMultilinearExtension::to_evaluations()` 返回的 evaluations 中 variable 0 是 LSB。
    // 原始 `DensePolynomial.Z` 很可能把 variable 0 当作 MSB。
    // 因此需要反转 point，使其与 MSB 到 LSB 的处理顺序一致。
    let mut remainder = poly.to_evaluations();

    // 反转 point，使 `point[0]` 对应 MSB，也就是原始顺序中的最后一个 variable。
    let mut point_reversed = point.to_vec();
    point_reversed.reverse();

    let mut quotients: Vec<_> = point_reversed
        .iter()
        .enumerate()
        .map(|(i, x_i)| {
            let (remainder_lo, remainder_hi) = remainder.split_at_mut(1 << (num_vars - 1 - i));
            let mut quotient = vec![P::ScalarField::zero(); remainder_lo.len()];

            quotient
                .par_iter_mut()
                .zip(&*remainder_lo)
                .zip(&*remainder_hi)
                .for_each(|((q, r_lo), r_hi)| {
                    *q = *r_hi - *r_lo;
                });

            remainder_lo
                .par_iter_mut()
                .zip(remainder_hi)
                .for_each(|(r_lo, r_hi)| {
                    *r_lo += (*r_hi - *r_lo) * *x_i;
                });

            remainder.truncate(1 << (num_vars - 1 - i));

            UniPoly::from_coefficients_vec(quotient)
        })
        .collect();
    quotients.reverse();
    (quotients, remainder[0])
}

/// 计算 batched lifted-degree quotient `\hat{q}`。
///
/// 示例：
/// `num_vars = 3`
/// `N = 1 << num_vars = 8`
///
/// `q_hat` 有 8 个 coefficients：
/// indices:   0 1 2 3 4 5 6 7
/// q_hat:    [0 0 0 0 0 0 0 0]
///
/// q0 = [a]
/// q1 = [b0, b1]
/// q2 = [c0, c1, c2, c3]
///
/// indices:   0 1 2 3 4        5        6               7
/// q_hat:    [0 0 0 0 y²*c0  y²*c1  y*b0 + y²*c2  a + y*b1 + y²*c3]
fn compute_batched_lifted_degree_quotient<P: Pairing>(
    quotients: &[UniPoly<P::ScalarField>],
    y_challenge: &P::ScalarField,
) -> (UniPoly<P::ScalarField>, usize) {
    let num_vars = quotients.len();

    // 计算 `hat_q = sum_k y^k * X^{N - d_k - 1} * q_k`。
    let mut scalar = P::ScalarField::one(); // `y^k`。

    // 不显式计算 `q_k` 平移 `N - d_k - 1`（即乘以 `X^{N - d_k - 1}`）后再累加；
    // 这里直接在 `hat_q` 的 offset `N - d_k - 1` 处累加 `y^k*q_k`。
    let q_hat = quotients.iter().enumerate().fold(
        vec![P::ScalarField::zero(); 1 << num_vars], // coefficient vector。
        |mut q_hat, (k, q)| {
            let q_hat_iter = q_hat[(1 << num_vars) - (1 << k)..].par_iter_mut();
            q_hat_iter.zip(&q.coeffs).for_each(|(q_hat, q)| {
                *q_hat += scalar * *q;
            });
            scalar *= *y_challenge;
            q_hat
        },
    );

    (UniPoly::from_coefficients_vec(q_hat), 1 << (num_vars - 1))
}

/// replay Zeromorph verifier transcript，获得 challenges `(y, x, z)`。
/// 由 [`Zeromorph::verify`] 以及把 Zeromorph 与其他 openings 合并的上层协议（例如 Dekart）使用。
pub fn replay_challenges<P: Pairing>(
    trs: &mut merlin::Transcript,
    q_k_com: &[P::G1Affine],
    q_hat_com: &P::G1Affine,
) -> (P::ScalarField, P::ScalarField, P::ScalarField) {
    trs.append_sep(Zeromorph::<P>::protocol_name());
    for c in q_k_com {
        trs.append_point(c);
    }
    let y_challenge = trs.challenge_scalar();
    trs.append_point(q_hat_com);
    let x_challenge = trs.challenge_scalar();
    let z_challenge = trs.challenge_scalar();
    (y_challenge, x_challenge, z_challenge)
}

/// 为 Zeromorph verification 计算 `zeta_z` commitment，并以 MSM input 形式返回。
/// `combined_comm` 是被打开 polynomial 的（可能已 batch）commitment MSM input；
/// `eval` 是该 polynomial 在 point 上的 evaluation。layout 与原 single-point 版本一致：
/// `(q_hat_com, 1)`、`combined_comm` terms 乘以 `z_challenge`、
/// `(g1, eval_scalar*eval)`、`(q_k_com, q_scalars)`。
/// 由 [`Zeromorph::verify`] 以及 batch 场景中的 Dekart 使用。
pub fn zeta_z_com<P: Pairing>(
    q_hat_com: P::G1Affine,
    combined_comm: MsmInput<P::G1Affine, P::ScalarField>,
    g1: P::G1Affine,
    q_k_com: &[P::G1Affine],
    y_challenge: P::ScalarField,
    x_challenge: P::ScalarField,
    z_challenge: P::ScalarField,
    point_reversed: &[P::ScalarField],
    eval: P::ScalarField,
) -> MsmInput<P::G1Affine, P::ScalarField> {
    let (eval_scalar, (mut q_scalars, zmpoly_q_scalars)) =
        eval_and_quotient_scalars::<P>(y_challenge, x_challenge, z_challenge, point_reversed);
    q_scalars
        .iter_mut()
        .zip(zmpoly_q_scalars)
        .for_each(|(s, zm)| *s += zm);
    // 原始 layout：`(q_hat_com, 1)`、`(combined_comm, z_challenge)`、
    // `(g1, eval_scalar*eval)`、`(q_k_com, q_scalars)`。
    // 展开 `combined_comm` 后，每个 base 都乘以 `(scalar * z_challenge)`，
    // 不再保留单独的 `z_challenge` 项。
    let combined_scalars: Vec<P::ScalarField> = combined_comm
        .scalars()
        .iter()
        .map(|s| *s * z_challenge)
        .collect();
    let scalars: Vec<P::ScalarField> = [
        vec![P::ScalarField::one()],
        combined_scalars,
        vec![eval_scalar * eval],
        q_scalars,
    ]
    .concat();
    let mut bases = vec![q_hat_com];
    bases.extend(combined_comm.bases().iter().copied());
    bases.push(g1);
    bases.extend(q_k_com.iter().copied());
    MsmInput::new(bases, scalars).expect("Zeromorph zeta_z MSM input")
}

/// 供 Dekart multivariate verifier replay Zeromorph，并构造 `zeta_z_com`。
pub(crate) fn eval_and_quotient_scalars<P: Pairing>(
    y_challenge: P::ScalarField,
    x_challenge: P::ScalarField,
    z_challenge: P::ScalarField,
    challenges: &[P::ScalarField],
) -> (P::ScalarField, (Vec<P::ScalarField>, Vec<P::ScalarField>)) {
    let num_vars = challenges.len();

    // `x` 的平方序列：`[x, x^2, .., x^{2^k}, .., x^{2^num_vars}]`。
    let squares_of_x: Vec<_> = std::iter::successors(Some(x_challenge), |&x| Some(x * x))
        .take(num_vars + 1)
        .collect();

    // 这些是 `x` 的 powers 的 reverse cumulative products：
    //      ```text
    //      offsets_of_x[k] = Π_{j=k+1}^{n-1} x^{2^j}
    //      ```
    // 例如 `num_vars = 3` 且 `x_challenge = x` 时：
    //      ```text
    //      squares_of_x = [x, x^2, x^4, x^8]
    //      offsets_of_x = [x^7, x^6, x^4]
    let offsets_of_x = {
        let mut offsets_of_x = squares_of_x
            .iter()
            .rev()
            .skip(1)
            .scan(P::ScalarField::one(), |acc, pow_x| {
                *acc *= *pow_x;
                Some(*acc)
            })
            .collect::<Vec<_>>();
        offsets_of_x.reverse();
        offsets_of_x
    };

    // `vs[i] = (x^{2^n} - 1)/(x^{2^i} - 1)`。
    let vs = {
        let v_numer = squares_of_x[num_vars] - P::ScalarField::one();
        let mut v_denoms = squares_of_x
            .iter()
            .map(|squares_of_x| *squares_of_x - P::ScalarField::one())
            .collect::<Vec<_>>();
        batch_inversion(&mut v_denoms);
        v_denoms
            .iter()
            .map(|v_denom| v_numer * *v_denom)
            .collect::<Vec<_>>()
    };

    let q_scalars = izip!(
        iter::successors(Some(P::ScalarField::one()), |acc| Some(*acc * y_challenge))
            .take(num_vars),
        offsets_of_x,
        squares_of_x,
        &vs,
        &vs[1..],
        challenges.iter().rev()
    )
    .map(|(power_of_y, offset_of_x, square_of_x, v_i, v_j, u_i)| {
        (
            -(power_of_y * offset_of_x),
            -(z_challenge * (square_of_x * *v_j - *u_i * *v_i)),
        )
    })
    .unzip();
    // `-vs[0] * z = -z * (x^(2^num_vars) - 1) / (x - 1) = -z * Phi_n(x)`。
    (-vs[0] * z_challenge, q_scalars)
}

#[derive(Clone)]
pub struct Zeromorph<P: Pairing> {
    _phantom: PhantomData<P>,
}

impl<P> Zeromorph<P>
where
    P: Pairing,
{
    pub fn protocol_name() -> &'static [u8] {
        b"Zeromorph"
    }

    // 对 hypercube 上的 evaluations 做 commitment。
    pub fn commit(
        pp: &ZeromorphProverKey<P>,
        poly: &DenseMultilinearExtension<P::ScalarField>,
        r: P::ScalarField,
    ) -> ZeromorphCommitment<P> {
        // TODO: 恢复 key length 检查。
        // if pp.commit_pp.g1_powers().len() < poly.len() {
        //     return Err(ProofVerifyError::KeyLengthError(
        //         pp.commit_pp.g1_powers().len(),
        //         poly.len(),
        //     ));
        // }
        ZeromorphCommitment(
            univariate_hiding_kzg::commit_with_randomness(
                &pp.hiding_kzg_pp,
                &poly.to_evaluations(),
                &Scalar(r),
            )
            .0,
        )
    }

    /// 生成将由 univariate hiding KZG 打开的 batched opening instance（以及 commitments）。
    /// 可调用 `open_batched_instance_with_hkzg` 获得 opening proof，也可以先把该 instance
    /// 与其他 instances 合并。
    pub fn open_to_batched_instance<R: RngCore + CryptoRng>(
        pp: &ZeromorphProverKey<P>,
        poly: &DenseMultilinearExtension<P::ScalarField>,
        point: &[P::ScalarField],
        eval: P::ScalarField,
        s: CommitmentRandomness<P::ScalarField>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> (
        ZeromorphBatchedOpeningInstance<P>,
        univariate_hiding_kzg::Commitment<P>,
        Vec<univariate_hiding_kzg::Commitment<P>>,
    ) {
        trs.append_sep(Self::protocol_name());

        // TODO: 恢复 key length 检查。
        // if pp.commit_pp.msm_basis.len() < poly.len() {
        //     return Err(ProofVerifyError::KeyLengthError(
        //         pp.commit_pp.g1_powers().len(),
        //         poly.len(),
        //     ));
        // }

        // assert_eq!(poly.evaluate(point), *eval);

        let (quotients, _): (Vec<UniPoly<P::ScalarField>>, P::ScalarField) =
            compute_multilinear_quotients::<P>(poly, point);
        assert_eq!(quotients.len(), poly.num_vars);
        // TODO: 恢复 `remainder == eval` 的一致性断言。

        // Step 1: 对所有 `q_k` 做 commitment。
        let rs: Vec<Scalar<P::ScalarField>> =
            Scalar::vec_from_inner(sample_field_elements::<P::ScalarField, _>(
                quotients.len(),
                rng,
            ));

        //let r = Scalar(sample_field_element::<P::ScalarField>(rng));
        let q_k_com: Vec<univariate_hiding_kzg::Commitment<P>> = quotients
            .iter()
            .zip(rs.iter())
            .map(|(quotient, r)| {
                univariate_hiding_kzg::commit_with_randomness(
                    &pp.hiding_kzg_pp,
                    &quotient.coeffs,
                    r,
                )
            })
            .collect();

        // Step 2: verifier challenge，用于聚合 degree-bound proofs。
        q_k_com
            .iter()
            .for_each(|c| trs.append_point(&c.0.into_affine()));
        let y_challenge: P::ScalarField = trs.challenge_scalar();

        // Step 3: 将 shifted `q_k` 聚合为 `hat_q` 并计算 commitment。

        // 计算 batched lifted-degree quotient `hat_q`：
        // `q_hat = sum_{i=0}^{num_vars-1} y^i * X^(2^num_vars - d_k - 1) * q_i(x)`。
        let (q_hat, offset) = compute_batched_lifted_degree_quotient::<P>(&quotients, &y_challenge);

        // 计算并吸收 commitment `C_q = [hat_q]`。
        let r = Scalar(sample_field_element::<P::ScalarField, _>(rng));
        let q_hat_com = univariate_hiding_kzg::commit_with_randomness_and_offset(
            &pp.hiding_kzg_pp,
            &q_hat.coeffs,
            &r,
            offset,
        );
        trs.append_point(&q_hat_com.0.into_affine());

        // Step 4/6: 获取用于 evaluation 的 `x` challenge，以及用于聚合两个 challenges 的 `z` challenge。
        let x_challenge = trs.challenge_scalar();
        let z_challenge = trs.challenge_scalar();

        // Step 5/7: 计算该 batched polynomial。

        // `eval_and_quotient_scalars` 使用 `challenges.iter().rev()`；若直接传 `point`，
        // 得到的是 variable `n-1-k` 的 `q_scalars[k]`。这里传反转后的 point，使
        // `q_scalars[k]` 对齐 variable `k`，从而匹配 `quotients[k]`。
        let point_reversed_for_scalars: Vec<P::ScalarField> = point.iter().rev().cloned().collect();
        let (eval_scalar, (degree_check_q_scalars, zmpoly_q_scalars)): (
            P::ScalarField,
            (Vec<P::ScalarField>, Vec<P::ScalarField>),
        ) = eval_and_quotient_scalars::<P>(
            y_challenge,
            x_challenge,
            z_challenge,
            &point_reversed_for_scalars,
        );
        // `f = z * poly.Z + q_hat + (-z * Phi_n(x) * e) + sum_k (q_scalars_k * q_k)`。
        let mut f = UniPoly::from_coefficients_vec(poly.to_evaluations());
        f = f * z_challenge;
        f += &q_hat;
        f[0] += eval_scalar * eval;
        let q_scalars_for_s: Vec<P::ScalarField> = degree_check_q_scalars
            .iter()
            .zip(zmpoly_q_scalars.iter())
            .map(|(a, b)| *a + *b)
            .collect();
        let s_combined = r.0
            + z_challenge * s.0
            + q_scalars_for_s
                .iter()
                .zip(rs.iter())
                .map(|(scalar, rk)| *scalar * rk.0)
                .sum::<P::ScalarField>();

        quotients
            .into_iter()
            .zip(degree_check_q_scalars)
            .zip(zmpoly_q_scalars)
            .for_each(|((mut q, degree_check_scalar), zm_poly_scalar)| {
                q = q * (degree_check_scalar + zm_poly_scalar);
                f += &q;
            });
        debug_assert_eq!(
            f.evaluate(&x_challenge),
            P::ScalarField::zero(),
            "batched polynomial f must vanish at x_challenge"
        );

        let s_combined_scalar = Scalar(s_combined);
        let batched_instance = ZeromorphBatchedOpeningInstance {
            f_coeffs: f.coeffs,
            rho: s_combined,
            x: x_challenge,
            y: P::ScalarField::zero(),
            s: s_combined_scalar,
        };

        (batched_instance, q_hat_com, q_k_com)
    }

    /// 对 batched instance 运行 univariate hiding KZG open（例如来自 `open_to_batched_instance`）。
    /// 可用于完成单个 Zeromorph open，也可在与更多 instances batch 后统一打开。
    pub fn open_batched_instance_with_hkzg(
        pp: &ZeromorphProverKey<P>,
        instance: &ZeromorphBatchedOpeningInstance<P>,
    ) -> univariate_hiding_kzg::OpeningProofProjective<P> {
        univariate_hiding_kzg::CommitmentHomomorphism::open(
            &pp.hiding_kzg_pp,
            instance.f_coeffs.clone(),
            instance.rho,
            instance.x,
            instance.y,
            &instance.s,
            pp.open_offset,
        )
    }

    pub fn open<R: RngCore + CryptoRng>(
        pp: &ZeromorphProverKey<P>,
        poly: &DenseMultilinearExtension<P::ScalarField>,
        point: &[P::ScalarField],
        eval: P::ScalarField, // 可由调用方计算。
        s: CommitmentRandomness<P::ScalarField>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> ZeromorphProofProjective<P> {
        let (batched_instance, q_hat_com, q_k_com) =
            Self::open_to_batched_instance(pp, poly, point, eval, s, rng, trs);
        let pi = Self::open_batched_instance_with_hkzg(pp, &batched_instance);
        ZeromorphProofProjective {
            pi,
            q_hat_com,
            q_k_com,
        }
    }

    pub fn verify(
        vk: &ZeromorphVerifierKey<P>,
        comm: &ZeromorphCommitment<P>,
        point: &[P::ScalarField],
        eval: &P::ScalarField,
        proof: &ZeromorphProof<P>,
        trs: &mut merlin::Transcript,
        batch: bool,
    ) -> anyhow::Result<()> {
        // 使用调用方提供的 transcript，使 verification 绑定到与 prover 相同的 protocol context；
        // 否则 proof 可能在共享同一 DST 的不同上下文间 replay。
        if batch {
            let _gamma: P::ScalarField = trs.challenge_scalar(); // 消耗 `gamma`，使状态与 `batch_open` 匹配。
        }
        let q_k_affine: Vec<P::G1Affine> = proof.q_k_com.iter().map(|c| c.0).collect();
        let q_hat_affine = proof.q_hat_com.0; // TODO: 当前写法略冗长。
        let (y_challenge, x_challenge, z_challenge) =
            replay_challenges::<P>(trs, &q_k_affine, &q_hat_affine);

        // 必须与 prover 匹配：使用反转后的 point，使 `q_scalars[k]` 与 `quotients[k]` 对齐。
        let point_reversed_for_scalars: Vec<P::ScalarField> = point.iter().rev().cloned().collect();
        let combined_comm = MsmInput::new(vec![comm.0.into_affine()], vec![P::ScalarField::one()])
            .expect("Zeromorph single commitment MSM input");
        let zeta_z_msm = zeta_z_com::<P>(
            q_hat_affine,
            combined_comm,
            vk.hkzg_vk.group_generators.g1,
            &q_k_affine,
            y_challenge,
            x_challenge,
            z_challenge,
            &point_reversed_for_scalars,
            *eval,
        );
        let zeta_z_com = P::G1::msm(&zeta_z_msm.bases, &zeta_z_msm.scalars)
            .expect("Zeromorph zeta_z MSM")
            .into_affine();

        // 委托标准 hiding KZG verify：
        // `e(C - y*[1]_1, [1]_2) + e(-pi_1, [tau-x]_2) + e(-pi_2, xi_2) = 0`。
        // TODO: 当 offset 非零时，这里需要纳入 offset。
        // commitment 类型是 `TrivialShape<P::G1>`；由于 batched polynomial 在 `x` 处为 0，因此 `y = 0`。
        let zeta_z_commitment = TrivialShape(zeta_z_com.into_group());
        univariate_hiding_kzg::CommitmentHomomorphism::verify(
            vk.hkzg_vk,
            zeta_z_commitment,
            x_challenge,
            P::ScalarField::zero(),
            proof.pi.clone().into(),
        )?;

        Ok(())
    }
}

impl<P> PolynomialCommitmentScheme for Zeromorph<P>
where
    P: Pairing,
{
    type Commitment = ZeromorphCommitment<P>;
    type CommitmentKey = ZeromorphProverKey<P>;
    type CommitmentNormalised = ZeromorphVerifierCommitment<P>;
    type OpeningProof = ZeromorphProof<P>;
    type OpeningProofProjective = ZeromorphProofProjective<P>;
    type Polynomial = DenseMultilinearExtension<P::ScalarField>;
    type VerificationKey = ZeromorphVerifierKey<P>;
    type WitnessField = P::ScalarField;

    fn polynomial_from_vec(vec: Vec<Self::WitnessField>) -> Self::Polynomial {
        let len = vec.len();
        let next_pow2 = len.next_power_of_two();
        let mut vec2 = vec.clone();

        // 必要时补零，使 evaluation vector 长度达到 2 的幂。
        if len < next_pow2 {
            vec2.resize(next_pow2, Self::WitnessField::zero());
        }

        let num_vars = next_pow2.ilog2() as usize;

        DenseMultilinearExtension::from_evaluations_vec(num_vars, vec2)
    }

    // TODO: 使用类似 ZK Samaritan 的 batch_mul 算法。
    fn setup<R: RngCore + CryptoRng>(
        degree_bounds: Vec<usize>,
        rng: &mut R,
    ) -> (Self::CommitmentKey, Self::VerificationKey) {
        let number_of_coefficients = degree_bounds
            .iter()
            .map(|&x| x + 1)
            .product::<usize>()
            .next_power_of_two();

        let trapdoor = univariate_hiding_kzg::Trapdoor::<P>::rand(rng);
        // setup_extra 要求 m 是 2 的幂；number_of_coefficients 此处已经是 2 的幂。
        // 取 m = N 让 offset = 0，且 tau_N_max_sub_2_N = g2_powers[0] = [1]_2，
        // 从而得到标准 hiding KZG check：
        // e(zeta_z_com, [1]_2) = e(pi_1, [τ-x]_2) * e(pi_2, xi_2)。
        let m = number_of_coefficients; // SRS 大小；实际部署中不一定总与 coefficient 数一致。
        let (hkzg_vk_pp, hkzg_commit_pp) = univariate_hiding_kzg::setup_extra(
            m,
            SrsType::PowersOfTau,
            GroupGenerators::default(),
            trapdoor,
        );

        let offset = m - number_of_coefficients; // 这里为 0，表示按精确 max_degree 设置 powers-of-tau。
        let prover_key = ZeromorphProverKey {
            hiding_kzg_pp: hkzg_commit_pp,
            open_offset: offset,
        };
        let vk = ZeromorphVerifierKey {
            hkzg_vk: hkzg_vk_pp.vk,
            tau_N_max_sub_2_N: hkzg_vk_pp.g2_powers[offset],
        };

        (prover_key, vk)
    }

    fn commit(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        r: Option<Self::WitnessField>,
    ) -> Self::Commitment {
        let r = r.expect("Should not be empty");
        Zeromorph::commit(&ck, &poly, r)
    }

    fn open<R: RngCore + CryptoRng>(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        challenge: Vec<Self::WitnessField>,
        r: Option<Self::WitnessField>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective {
        let s = Scalar(r.expect("open(): expected randomness r, got None"));

        let eval = Self::evaluate_point(&poly, &challenge);
        Zeromorph::open(&ck, &poly, &challenge, eval, s, rng, trs)
    }

    // TODO: 在 dekart_univariate_v2 中也实现，或直接委托给 hiding KZG。
    fn batch_open<R: RngCore + CryptoRng>(
        ck: Self::CommitmentKey,
        polys: Vec<Self::Polynomial>,
        //   coms: Vec<Commitment>,
        challenge: Vec<Self::WitnessField>,
        rs: Option<Vec<Self::WitnessField>>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective {
        let rs = rs.expect("rs must be present");
        debug_assert_eq!(rs.len(), polys.len(), "rs must have same length as polys");

        let gamma = trs.challenge_scalar();
        let gammas = powers(gamma, polys.len());

        let combined_poly = polys
            .iter()
            .zip(gammas.iter())
            .fold(Self::Polynomial::zero(), |acc, (poly, gamma_i)| {
                acc + poly * gamma_i
            });
        let eval = Self::evaluate_point(&combined_poly, &challenge);

        let s = rs
            .iter()
            .zip(gammas.iter())
            .fold(Self::WitnessField::zero(), |acc, (r, gamma_i)| {
                acc + (*r * gamma_i)
            });

        Zeromorph::open(&ck, &combined_poly, &challenge, eval, Scalar(s), rng, trs)
    }

    fn verify(
        vk: &Self::VerificationKey,
        com: impl Into<Self::CommitmentNormalised>,
        challenge: Vec<Self::WitnessField>,
        eval: Self::WitnessField,
        proof: Self::OpeningProof,
        trs: &mut merlin::Transcript,
        batch: bool,
    ) -> anyhow::Result<()> {
        let com = com.into();
        Zeromorph::verify(&vk, &com.0, &challenge, &eval, &proof, trs, batch)
    }

    fn random_witness<R: RngCore + CryptoRng>(rng: &mut R) -> Self::WitnessField {
        sample_field_element(rng)
    }

    fn evaluate_point(
        poly: &Self::Polynomial,
        point: &Vec<Self::WitnessField>,
    ) -> Self::WitnessField {
        poly.evaluate(point)
    }

    fn scheme_name() -> &'static [u8] {
        b"Zeromorph"
    }
}

#[allow(non_snake_case)]
#[cfg(test)]
mod test {
    use super::*;
    use ark_bn254::{Bn254, Fr};
    use ark_ff::{BigInt, Field, Zero};
    use ark_std::{test_rng, UniformRand};
    use rand::{rngs::StdRng, SeedableRng};

    // 用直接但低效的公式计算 Phi_k(x) = \sum_{i=0}^k x^i。
    fn phi<P: Pairing>(challenge: &P::ScalarField, subscript: usize) -> P::ScalarField {
        let len = (1 << subscript) as u64;
        (0..len).fold(P::ScalarField::zero(), |mut acc, i| {
            // 这里故意保留直接求幂，便于测试中对照高效公式。
            acc += challenge.pow(BigInt::<1>::from(i));
            acc
        })
    }

    /// 测试给定 multilinear `f` 时 `q_k` 的构造。
    ///
    /// 给定 `𝑓(𝑋₀, …, 𝑋ₙ₋₁)`，以及满足 `f(u) = v` 的 `(𝑢, 𝑣)`，计算 `qₖ(𝑋₀, …, 𝑋ₖ₋₁)`，
    /// 使下面的恒等式成立：
    ///
    /// `𝑓(𝑋₀, …, 𝑋ₙ₋₁) − 𝑣 = ∑ₖ₌₀ⁿ⁻¹ (𝑋ₖ − 𝑢ₖ) qₖ(𝑋₀, …, 𝑋ₖ₋₁)`
    #[test]
    fn quotient_construction() {
        // 定义测试规模参数。
        let num_vars = 4;
        let n: u64 = 1 << num_vars;

        // 构造随机 multilinear polynomial f，以及满足 f(u) = v 的 (u, v)。
        let mut rng = test_rng();
        let evals: Vec<_> = (0..n).map(|_| Fr::rand(&mut rng)).collect();
        // 使用本代码库创建 polynomial 的标准入口 polynomial_from_vec。
        let multilinear_f = Zeromorph::<Bn254>::polynomial_from_vec(evals.clone());
        let u_challenge = (0..num_vars)
            .map(|_| Fr::rand(&mut rng))
            .collect::<Vec<_>>();
        let v_evaluation = multilinear_f.evaluate(&u_challenge);

        // 校验 polynomial 创建正确：检查 hypercube evaluations 的顺序。
        // evaluations 顺序应为 f(0,0,...,0), f(1,0,...,0), f(0,1,...,0), ..., f(1,1,...,1)。
        // 对 index i，其二进制表示给出 hypercube point；bit j（LSB = 0）对应 variable j。
        let poly_evals = multilinear_f.to_evaluations();
        assert_eq!(poly_evals.len(), evals.len(), "Evaluation count mismatch");
        for (i, &expected_eval) in evals.iter().enumerate() {
            // 为 index i 重建 hypercube point：LSB bit 0 是 variable 0，bit 1 是 variable 1，依此类推。
            let mut point = Vec::new();
            for j in 0..num_vars {
                point.push(
                    if (i >> j) & 1 == 1 {
                        Fr::one()
                    } else {
                        Fr::zero()
                    },
                );
            }
            let computed_eval = multilinear_f.evaluate(&point);
            // 同时检查 evaluate() 正确，以及 to_evaluations() 返回顺序正确。
            if expected_eval != computed_eval || poly_evals[i] != expected_eval {
                panic!(
                    "Evaluation mismatch at index {}: expected={:?}, computed={:?}, to_evals={:?}, point={:?}",
                    i, expected_eval, computed_eval, poly_evals[i], point
                );
            }
        }

        // 计算 multilinear quotients `qₖ(𝑋₀, …, 𝑋ₖ₋₁)`；函数内部处理 variable 顺序。
        let (quotients, constant_term) =
            compute_multilinear_quotients::<Bn254>(&multilinear_f, &u_challenge);

        // constant term 应等于 u_challenge 处的 evaluation。
        assert_eq!(
            constant_term, v_evaluation,
            "The constant term equal to the evaluation of the polynomial at challenge point. \
             constant_term={:?}, v_evaluation={:?}",
            constant_term, v_evaluation
        );

        // 为证明 q_k 构造正确，在随机 multilinear challenge 上验证恒等式：
        // 𝑓(𝑧) − 𝑣 − ∑ₖ₌₀ᵈ⁻¹ (𝑧ₖ − 𝑢ₖ)𝑞ₖ(𝑧) = 0。
        let z_challenge = (0..num_vars)
            .map(|_| Fr::rand(&mut rng))
            .collect::<Vec<_>>();

        let mut res = multilinear_f.evaluate(&z_challenge);
        res -= v_evaluation;

        // quotients[k] 对应 variable k，并依赖 variables 0..k-1。
        for (k, q_k_uni) in quotients.iter().enumerate() {
            // q_k 依赖前 k 个 variables：X_0, ..., X_{k-1}。
            let z_partial = if k > 0 {
                &z_challenge[0..k]
            } else {
                // k=0 时 q_0 是常量，没有 variables 需要 evaluate。
                &[]
            };
            // 这些 univariate polynomials 实际来自 multilinear commitment 的 lagrange basis，
            // 因此测试中把它们作为 multilinear polynomial evaluate。
            // q_k_uni 有 2^k 个 coefficients，表示 k-variable hypercube 上的 evaluations。
            let q_k_ml = DenseMultilinearExtension::from_evaluations_vec(k, q_k_uni.coeffs.clone());
            let q_k_eval = if k > 0 {
                q_k_ml.evaluate(&z_partial.to_vec())
            } else {
                // k=0 时 q_0 是常量，直接使用 coefficient。
                q_k_uni.coeffs[0]
            };

            // 乘以 (z_k - u_k)，其中 k 是 variable index。
            res -= (z_challenge[k] - u_challenge[k]) * q_k_eval;
        }
        assert!(res.is_zero());
    }

    /// 测试 batched lifted degree quotient 的构造：
    ///  ̂q = ∑ₖ₌₀ⁿ⁻¹ yᵏ Xᵐ⁻ᵈᵏ⁻¹ ̂qₖ, 𝑑ₖ = deg(̂q), 𝑚 = 𝑁
    #[test]
    fn batched_lifted_degree_quotient() {
        let num_vars = 3;
        let n = 1 << num_vars;

        // 定义 mock qₖ，使 deg(qₖ) = 2ᵏ⁻¹。
        let q_0 = UniPoly::from_coefficients_vec(vec![Fr::one()]);
        let q_1 = UniPoly::from_coefficients_vec(vec![Fr::from(2u64), Fr::from(3u64)]);
        let q_2 = UniPoly::from_coefficients_vec(vec![
            Fr::from(4u64),
            Fr::from(5u64),
            Fr::from(6u64),
            Fr::from(7u64),
        ]);
        let quotients = vec![q_0, q_1, q_2];

        let mut rng = test_rng();
        let y_challenge = Fr::rand(&mut rng);

        // 计算 batched quotient ̂q。
        let (batched_quotient, _) =
            compute_batched_lifted_degree_quotient::<Bn254>(&quotients, &y_challenge);

        // 显式定义 q_k_lifted = X^{N-2^k} * q_k，并计算期望的 batched 结果。
        let q_0_lifted = UniPoly::from_coefficients_vec(vec![
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::one(),
        ]);
        let q_1_lifted = UniPoly::from_coefficients_vec(vec![
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::from(2u64),
            Fr::from(3u64),
        ]);
        let q_2_lifted = UniPoly::from_coefficients_vec(vec![
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::zero(),
            Fr::from(4u64),
            Fr::from(5u64),
            Fr::from(6u64),
            Fr::from(7u64),
        ]);

        // 显式计算 ̂q，也就是 lifted polynomials 的 RLC。
        let mut batched_quotient_expected = UniPoly::from_coefficients_vec(vec![Fr::zero(); n]);

        batched_quotient_expected += &q_0_lifted;
        batched_quotient_expected += &(q_1_lifted * y_challenge);
        batched_quotient_expected += &(q_2_lifted * (y_challenge * y_challenge));
        assert_eq!(batched_quotient, batched_quotient_expected);
    }

    /// 测试 evaluated quotient `\zeta_x`。
    ///
    /// 𝜁 = 𝑓 − ∑ₖ₌₀ⁿ⁻¹𝑦ᵏ𝑥ʷˢ⁻ʷ⁺¹𝑓ₖ  = 𝑓 − ∑_{d ∈ {d₀, ..., dₙ₋₁}} X^{d* - d + 1}  − ∑{k∶ dₖ=d} yᵏ fₖ , where d* = lifted degree
    ///
    /// 𝜁 =  ̂q - ∑ₖ₌₀ⁿ⁻¹ yᵏ Xᵐ⁻ᵈᵏ⁻¹ ̂qₖ, m = N
    #[test]
    fn partially_evaluated_quotient_zeta() {
        let num_vars = 3;
        let n: u64 = 1 << num_vars;

        let mut rng = test_rng();
        let x_challenge = Fr::rand(&mut rng);
        let y_challenge = Fr::rand(&mut rng);

        let challenges: Vec<_> = (0..num_vars).map(|_| Fr::rand(&mut rng)).collect();
        let z_challenge = Fr::rand(&mut rng);

        let (_, (zeta_x_scalars, _)) =
            eval_and_quotient_scalars::<Bn254>(y_challenge, x_challenge, z_challenge, &challenges);

        // 手工用计算出的 powers 验证 zeta 的首几项是否符合期望：
        // 𝜁 =  ̂q - ∑ₖ₌₀ⁿ⁻¹ yᵏ Xᵐ⁻ᵈᵏ⁻¹ ̂qₖ, m = N
        assert_eq!(
            zeta_x_scalars[0],
            -x_challenge.pow(BigInt::<1>::from(n - 1))
        );

        assert_eq!(
            zeta_x_scalars[1],
            -y_challenge * x_challenge.pow(BigInt::<1>::from(n - 1 - 1))
        );

        assert_eq!(
            zeta_x_scalars[2],
            -y_challenge * y_challenge * x_challenge.pow(BigInt::<1>::from(n - 3 - 1))
        );
    }

    /// 测试高效计算 𝛷ₖ(x) = ∑ᵢ₌₀ᵏ⁻¹xⁱ。
    /// 𝛷ₖ(𝑥) = ∑ᵢ₌₀ᵏ⁻¹𝑥ⁱ = (𝑥²^ᵏ − 1) / (𝑥 − 1)
    #[test]
    fn phi_n_x_evaluation() {
        const N: u64 = 8u64;
        let log_N = (N as usize).ilog2() as usize;

        // 𝛷ₖ(𝑥)
        let mut rng = test_rng();
        let x_challenge = Fr::rand(&mut rng);

        let efficient = (x_challenge.pow(BigInt::<1>::from((1 << log_N) as u64)) - Fr::one())
            / (x_challenge - Fr::one());
        let expected: Fr = phi::<Bn254>(&x_challenge, log_N);
        assert_eq!(efficient, expected);
    }

    /// 测试高效计算 𝛷ₖ(x) = ∑ᵢ₌₀ᵏ⁻¹xⁱ。
    /// 𝛷ₙ₋ₖ₋₁(𝑥²^ᵏ⁺¹) = (𝑥²^ⁿ − 1) / (𝑥²^ᵏ⁺¹ − 1)
    #[test]
    fn phi_n_k_1_x_evaluation() {
        const N: u64 = 8u64;
        let log_N = (N as usize).ilog2() as usize;

        // 𝛷ₖ(𝑥)
        let mut rng = test_rng();
        let x_challenge = Fr::rand(&mut rng);
        let k = 2;

        //𝑥²^ᵏ⁺¹
        let x_pow = x_challenge.pow(BigInt::<1>::from((1 << (k + 1)) as u64));

        //(𝑥²^ⁿ − 1) / (𝑥²^ᵏ⁺¹ − 1)
        let efficient = (x_challenge.pow(BigInt::<1>::from((1 << log_N) as u64)) - Fr::one())
            / (x_pow - Fr::one());
        let expected: Fr = phi::<Bn254>(&x_challenge, log_N - k - 1);
        assert_eq!(efficient, expected);
    }

    /// 测试 𝑍ₓ 的构造。
    /// 𝑍ₓ =  ̂𝑓 − 𝑣 ∑ₖ₌₀ⁿ⁻¹(𝑥²^ᵏ𝛷ₙ₋ₖ₋₁(𝑥ᵏ⁺¹)− 𝑢ₖ𝛷ₙ₋ₖ(𝑥²^ᵏ)) ̂qₖ
    #[test]
    fn partially_evaluated_quotient_z_x() {
        let num_vars = 3;

        // 构造随机 multilinear polynomial f，以及满足 f(u) = v 的 (u, v)。
        let mut rng = test_rng();
        let challenges: Vec<_> = (0..num_vars).map(|_| Fr::rand(&mut rng)).collect();

        let u_rev = {
            let mut res = challenges.clone();
            res.reverse();
            res
        };

        let x_challenge = Fr::rand(&mut rng);
        let y_challenge = Fr::rand(&mut rng);
        let z_challenge = Fr::rand(&mut rng);

        // 构造 Z_x scalars。
        let (_, (_, z_x_scalars)) =
            eval_and_quotient_scalars::<Bn254>(y_challenge, x_challenge, z_challenge, &challenges);

        for k in 0..num_vars {
            let x_pow_2k = x_challenge.pow(BigInt::<1>::from((1 << k) as u64)); // x^{2^k}
            let x_pow_2kp1 = x_challenge.pow(BigInt::<1>::from((1 << (k + 1)) as u64)); // x^{2^{k+1}}
                                                                                        // x^{2^k} * \Phi_{n-k-1}(x^{2^{k+1}}) - u_k * \Phi_{n-k}(x^{2^k})
            let mut scalar = x_pow_2k * phi::<Bn254>(&x_pow_2kp1, num_vars - k - 1)
                - u_rev[k] * phi::<Bn254>(&x_pow_2k, num_vars - k);
            scalar *= z_challenge;
            scalar *= Fr::from(-1);
            assert_eq!(z_x_scalars[k], scalar);
        }
    }

    #[test]
    fn zeromorph_commit_prove_verify() {
        for num_vars in [4, 5, 6] {
            let mut rng = StdRng::seed_from_u64(num_vars as u64);
            let mut ark_rng = test_rng();

            let poly = DenseMultilinearExtension::rand(num_vars, &mut ark_rng);
            let point: Vec<<Bn254 as Pairing>::ScalarField> = (0..num_vars)
                .map(|_| <Bn254 as Pairing>::ScalarField::rand(&mut ark_rng))
                .collect();
            let eval = poly.evaluate(&point);

            // degree_bounds 应是 degree，而不是 coefficient 数量。
            // 对含 num_vars 个 variables 的 multilinear polynomial，degree 是 (1 << num_vars) - 1。
            let degree = (1 << num_vars) - 1;
            let (pk, vk) = Zeromorph::<Bn254>::setup(vec![degree], &mut rng);
            let r = <Bn254 as Pairing>::ScalarField::rand(&mut ark_rng);
            let commitment = Zeromorph::<Bn254>::commit(&pk, &poly, r);

            // batch=false 时使用与 verify() 相同的 DST，确保 challenges 匹配。
            let dst = <Zeromorph<Bn254> as crate::pcs::traits::PolynomialCommitmentScheme>::transcript_dst_for_single_open();
            let mut prover_transcript = merlin::Transcript::new(dst);
            let s = Scalar(r);
            let proof = Zeromorph::<Bn254>::open(
                &pk,
                &poly,
                &point,
                eval,
                s,
                &mut rng,
                &mut prover_transcript,
            );

            // 验证 proof；verifier 会从相同 DST 的内部 transcript 派生 challenges。
            let mut verifier_transcript = merlin::Transcript::new(dst);
            Zeromorph::<Bn254>::verify(
                &vk,
                &commitment,
                &point,
                &eval,
                &proof.clone().into(),
                &mut verifier_transcript,
                false,
            )
            .unwrap();

            // 修改 opening point/evaluation，确认错误 proof 会被拒绝，覆盖基本 soundness。
            let altered_verifier_point = point
                .iter()
                .map(|s| *s + <Bn254 as Pairing>::ScalarField::one())
                .collect::<Vec<_>>();
            let altered_verifier_eval = poly.evaluate(&altered_verifier_point);
            let mut verifier_transcript = merlin::Transcript::new(dst);
            assert!(Zeromorph::<Bn254>::verify(
                &vk,
                &commitment,
                &altered_verifier_point,
                &altered_verifier_eval,
                &proof.into(),
                &mut verifier_transcript,
                false,
            )
            .is_err())
        }
    }
}
