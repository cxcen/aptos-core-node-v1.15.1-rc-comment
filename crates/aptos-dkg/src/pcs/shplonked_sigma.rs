// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Shplonked ZK-PCS opening proof 使用的 sigma protocol：证明 prover 知道
// `(rho, evals, u)`，使得 `com_y = commitment(rho, evals)`、
// `V = taus_1[0] * sum(alphas_i * evals_i) + xi_1 * u`，并且
// `φ(hidden_evals) = hom(hidden_evals)`。这里通过 `CurveGroupTupleHomomorphism`
// 组合 `(com_y, V)`，再通过 `TupleHomomorphism` 组合 scalar homomorphism
// (`SumHom` 或 `EvalHomLifted`)。该文件只维护 proof 形状与局部关系；调用方仍需保证
// PCS/SHPLONK public parameters、evaluation sets、domain separator 与 Fiat-Shamir transcript 一致。

// TODO: 可考虑把该模块移入 `shplonked.rs`，作为 `sigma_protocol` 子模块。

use crate::{
    pcs::{shplonked::Srs, univariate_hiding_kzg},
    sigma_protocol::{
        self,
        homomorphism::{
            self, fixed_base_msms, fixed_base_msms::Trait, tuple::CurveGroupTupleHomomorphism,
            Trait as HomTrait, TrivialShape as CodomainShape,
        },
        Trait as SigmaTrait, Witness,
    },
    Scalar,
};
use anyhow::{anyhow, ensure, Result};
use aptos_crypto::arkworks::{
    msm::MsmInput,
    random::{sample_field_element, sample_field_elements},
};
use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
use ark_ff::{PrimeField, Zero};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use homomorphism::tuple::TupleHomomorphism;
use rand_core::{CryptoRng, RngCore};
use std::{fmt::Debug, marker::PhantomData};

/// Shplonked opening sigma protocol 的 witness：`(rho, evals, u)`，满足
/// `C_y^hid = xi_1*rho + MSM(taus_1, hidden_evals)`、
/// `C_eval_hid = taus_1[0]*g_hid + xi_1*u`，且 `y_sum = sum(hidden_evals)`。
/// `evals` 按 polynomial 分组，形如 `{ y_i^hid }_i`；完整 `C_eval` 由 verifier
/// 用 `C_eval_hid + g_rev * τ_0` 构造后进入 pairing check。
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ShplonkedSigmaWitness<F: PrimeField> {
    pub C_y_hid_randomness: F,
    /// 按 polynomial 分组的 hidden evaluations：`{ y_i^hid }_i`。
    pub hidden_evals: Vec<Vec<F>>,
    pub C_evals_randomness: F,
}

impl<F: PrimeField> Witness<F> for ShplonkedSigmaWitness<F> {
    fn scaled_add(self, other: &Self, c: F) -> Self {
        let evals = self
            .hidden_evals
            .into_iter()
            .zip(other.hidden_evals.iter())
            .map(|(a, b)| {
                a.into_iter()
                    .zip(b.iter())
                    .map(|(x, y)| x + c * y)
                    .collect()
            })
            .collect();
        Self {
            C_y_hid_randomness: self.C_y_hid_randomness + c * other.C_y_hid_randomness,
            hidden_evals: evals,
            C_evals_randomness: self.C_evals_randomness + c * other.C_evals_randomness,
        }
    }

    fn rand<R: RngCore + CryptoRng>(&self, rng: &mut R) -> Self {
        Self {
            C_y_hid_randomness: sample_field_element(rng),
            hidden_evals: self
                .hidden_evals
                .iter()
                .map(|v| sample_field_elements(v.len(), rng))
                .collect(),
            C_evals_randomness: sample_field_element(rng),
        }
    }
}

fn project_to_kzg_witness<F: PrimeField>(
    w: &ShplonkedSigmaWitness<F>,
) -> univariate_hiding_kzg::Witness<F> {
    // 为生成 `C_y^hid`，先把按 polynomial 分组的 evals 展平成一个 vector。
    let values: Vec<F> = w.hidden_evals.iter().flatten().cloned().collect();

    univariate_hiding_kzg::Witness {
        hiding_randomness: Scalar(w.C_y_hid_randomness),
        values: Scalar::vec_from_inner(values),
    }
}

/// `C_y^hid` 的 homomorphism：`(rho, evals, u) -> commitment(rho, evals)`，忽略 `u`。
pub type ComYHom<'a, E> = homomorphism::LiftHomomorphism<
    univariate_hiding_kzg::CommitmentHomomorphism<'a, E>,
    ShplonkedSigmaWitness<<E as Pairing>::ScalarField>,
>;

/// 使用前 `taus_1.len()` 个 bases 构造 `C_y^hid` homomorphism，也就是 lifted commitment。
pub fn com_y_hom<'a, E: Pairing>(taus_1: &'a [E::G1Affine], xi_1: E::G1Affine) -> ComYHom<'a, E> {
    let inner = univariate_hiding_kzg::CommitmentHomomorphism::<E> {
        msm_basis: taus_1,
        xi_1,
    };
    homomorphism::LiftHomomorphism {
        hom: inner,
        projection: project_to_kzg_witness::<E::ScalarField>,
    }
}

/// `C_eval_hid` 的 homomorphism：`g_hid * τ_0 + ρ_eval * ξ_1`。
/// 其中 `g_hid = ∑_j weights[j] * (∑_i lagrange_at_x[j][i] * y_j^hid[i])`，
/// 数据来自 witness。verifier 会构造完整
/// `C_eval = C_eval_hid + g_rev * τ_0`，再执行 batch pairing check。
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct EvalPointCommitHom<E: Pairing> {
    pub tau_0: E::G1Affine,
    pub xi_1: E::G1Affine,
    /// 每个 polynomial 一个 weight，形如 `c^{j-1} Z_{S\\S_j}(x)`。
    pub weights: Vec<E::ScalarField>,
    /// 每个 `(j, i)` 在 `x` 处的 Lagrange basis：
    /// `lagrange_at_x[j][i] = L_{j,s_i}(x)`，其中 `s_i in S_j^hid`。
    /// 主流程已计算过 `tilde_f_is`，但 sigma proof 的局部 relation 需要在这里重做。
    pub lagrange_at_x: Vec<Vec<E::ScalarField>>,
}

impl<E: Pairing> EvalPointCommitHom<E> {
    /// 从 SRS 构造；实际只使用 `taus_1[0]` 和 `xi_1`。
    #[allow(dead_code)]
    pub fn from_srs(
        srs: &Srs<E>,
        weights: Vec<E::ScalarField>,
        lagrange_at_x: Vec<Vec<E::ScalarField>>,
    ) -> Self {
        Self::new(srs.taus_1[0], srs.xi_1, weights, lagrange_at_x)
    }

    /// 从最小所需 bases 构造：`tau_0` 和 `xi_1`，避免传入完整 SRS。
    pub fn new(
        tau_0: E::G1Affine,
        xi_1: E::G1Affine,
        weights: Vec<E::ScalarField>,
        lagrange_at_x: Vec<Vec<E::ScalarField>>,
    ) -> Self {
        Self {
            tau_0,
            xi_1,
            weights,
            lagrange_at_x,
        }
    }
}

impl<E: Pairing> HomTrait for EvalPointCommitHom<E> {
    type Codomain = CodomainShape<E::G1>;
    type CodomainNormalized = CodomainShape<E::G1Affine>;
    type Domain = ShplonkedSigmaWitness<E::ScalarField>;

    fn apply(&self, w: &Self::Domain) -> Result<Self::Codomain> {
        let input = self.msm_terms(w)?.0;
        let out = Self::msm_eval(input)?;
        Ok(CodomainShape(out))
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        CodomainShape(value.0.into_affine())
    }
}

impl<E: Pairing> fixed_base_msms::Trait for EvalPointCommitHom<E> {
    type Base = E::G1Affine;
    type CodomainShape<T>
        = CodomainShape<T>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = E::G1;
    type Scalar = E::ScalarField;

    fn msm_terms(
        &self,
        witness: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        // `C_eval_hid = g_hid * τ_0 + ρ_eval * ξ_1`。
        ensure!(
            self.weights.len() == witness.hidden_evals.len(),
            "weights and evals must have the same length (one per polynomial)"
        );
        ensure!(
            self.lagrange_at_x.len() == witness.hidden_evals.len(),
            "lagrange_at_x and evals must have the same length"
        );
        let inners: Vec<E::ScalarField> = witness
            .hidden_evals
            .iter()
            .zip(self.weights.iter())
            .zip(self.lagrange_at_x.iter())
            .map(|((y_j_hid, &w_j), l_j)| {
                ensure!(
                    l_j.len() == y_j_hid.len(),
                    "lagrange_at_x[j].len() == evals[j].len()"
                );
                let inner: E::ScalarField = y_j_hid
                    .iter()
                    .zip(l_j.iter())
                    .map(|(&y_ji, &l_ji)| l_ji * y_ji)
                    .fold(E::ScalarField::zero(), |a, b| a + b);
                Ok(w_j * inner)
            })
            .collect::<Result<Vec<_>>>()?;
        let g_hid = inners.iter().fold(E::ScalarField::zero(), |a, b| a + b);
        let bases = vec![self.tau_0, self.xi_1];
        let scalars = vec![g_hid, witness.C_evals_randomness];
        Ok(CodomainShape(
            MsmInput::new(bases, scalars).expect("EvalPointCommitHom MSM"),
        ))
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        E::G1::msm(input.bases(), input.scalars())
            .map_err(|e| anyhow!("MSM failed: length mismatch (min length {})", e))
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        E::G1::normalize_batch(&msm_output)
    }
}

impl<E: Pairing> sigma_protocol::CurveGroupTrait for EvalPointCommitHom<E> {
    type Group = E::G1;

    fn dst(&self) -> Vec<u8> {
        b"ShplonkedSigma_VHom".to_vec()
    }
}

/// 将 `(com_y, V)` 表示为 curve-group tuple homomorphism。
pub type FirstTupleHom<'a, E> =
    CurveGroupTupleHomomorphism<<E as Pairing>::G1, ComYHom<'a, E>, EvalPointCommitHom<E>>;

/// `y_sum` 的 homomorphism：`(rho, evals, u) -> sum(evals)`。
/// 它作为 `TupleHomomorphism` 的第三个 component，用于绑定 hidden evaluations 的和。
#[derive(Clone, Debug, Default, PartialEq, Eq, CanonicalSerialize)]
pub struct SumHom<F: PrimeField>(PhantomData<F>);

impl<F: PrimeField> HomTrait for SumHom<F> {
    type Codomain = F;
    type CodomainNormalized = F;
    type Domain = ShplonkedSigmaWitness<F>;

    fn apply(&self, w: &Self::Domain) -> Result<Self::Codomain> {
        Ok(w.hidden_evals
            .iter()
            .flatten()
            .fold(F::zero(), |acc, x| acc + x))
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        value
    }
}

impl<F: PrimeField> SigmaTrait for SumHom<F> {
    type Scalar = F;

    fn dst(&self) -> Vec<u8> {
        b"ShplonkedSigma_SumEvalsHom".to_vec()
    }

    fn verify_with_challenge<R: RngCore + CryptoRng>(
        &self,
        public_statement: &F,
        prover_commitment: &F,
        challenge: F,
        response: &ShplonkedSigmaWitness<F>,
        _rng: &mut R,
    ) -> anyhow::Result<()> {
        let sum_z = response
            .hidden_evals
            .iter()
            .flatten()
            .fold(F::zero(), |acc, x| acc + x);
        let expected = *prover_commitment + challenge * public_statement;
        anyhow::ensure!(sum_z == expected, "SumEvalsHom sigma check failed");
        Ok(())
    }
}

/// 将 domain 为 `Vec<Vec<F>>`（hidden evals）的 homomorphism `φ` lift 到完整 sigma witness：
/// `apply(w) = hom.apply(&w.hidden_evals)`，因此 `φ` 可作为 witness 上的 homomorphism。
#[derive(CanonicalSerialize, Clone, Debug)]
pub struct EvalHomLifted<
    F: PrimeField,
    H: HomTrait<Domain = Vec<Vec<F>>, Codomain = F, CodomainNormalized = F>,
> {
    pub hom: H,
}

impl<F: PrimeField, H: HomTrait<Domain = Vec<Vec<F>>, Codomain = F, CodomainNormalized = F>>
    HomTrait for EvalHomLifted<F, H>
{
    type Codomain = F;
    type CodomainNormalized = F;
    type Domain = ShplonkedSigmaWitness<F>;

    fn apply(&self, w: &Self::Domain) -> Result<Self::Codomain> {
        self.hom.apply(&w.hidden_evals)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        value
    }
}

impl<F: PrimeField, H: HomTrait<Domain = Vec<Vec<F>>, Codomain = F, CodomainNormalized = F>>
    SigmaTrait for EvalHomLifted<F, H>
{
    type Scalar = F;

    fn dst(&self) -> Vec<u8> {
        b"ShplonkedSigma_EvalHomLifted".to_vec()
    }

    fn verify_with_challenge<R: RngCore + CryptoRng>(
        &self,
        public_statement: &F,
        prover_commitment: &F,
        challenge: F,
        response: &ShplonkedSigmaWitness<F>,
        _rng: &mut R,
    ) -> anyhow::Result<()> {
        let phi_z = self.hom.apply(&response.hidden_evals)?;
        let expected = *prover_commitment + challenge * public_statement;
        anyhow::ensure!(
            phi_z == expected,
            "EvalHomLifted sigma check failed (φ(z) = r + c·φ(y))"
        );
        Ok(())
    }
}

/// 完整 sigma homomorphism，scalar part 为 hidden evals 的和；用于 proof 存储和反序列化。
pub type ShplonkedSigmaHom<'a, E> =
    TupleHomomorphism<FirstTupleHom<'a, E>, SumHom<<E as Pairing>::ScalarField>>;

/// 完整 sigma homomorphism，scalar part 为任意 `φ(hidden_evals)`；用于 prove/verify 路径。
pub type ShplonkedSigmaHomWithEval<'a, E, H> =
    TupleHomomorphism<FirstTupleHom<'a, E>, EvalHomLifted<<E as Pairing>::ScalarField, H>>;
