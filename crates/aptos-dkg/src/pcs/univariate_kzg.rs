// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::sigma_protocol::{
    homomorphism,
    homomorphism::{fixed_base_msms, fixed_base_msms::Trait, TrivialShape as CodomainShape},
};
use anyhow::{anyhow, ensure, Result};
use aptos_crypto::arkworks::msm::MsmInput;
use ark_ec::{pairing::Pairing, CurveGroup, VariableBaseMSM};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use std::fmt::Debug;

/// 使用 Lagrange basis 的 univariate KZG commitment homomorphism。
///
/// # 说明
/// - 将 domain 中的 values 与 randomness 映射到 G1 group element。
/// - 输入 domain：
///   - `E::ScalarField`: blinding factor，可视为 `f(omega^0)`。
///   - `Vec<E::ScalarField>`: 后续 values，对应 `i > 0` 的 `f(omega^i)`。
/// - 使用 `lagr_g1`，因为输入表示 **evaluations** 而不是 coefficients。
///
/// 该 helper 只表达 PCS/KZG commitment 的局部 MSM 关系；调用方仍需保证 public parameters、
/// evaluation domain、Fiat-Shamir transcript 和打开点上下文一致。后续若需要更模块化，可以把
/// blinding factor 与 values 拼成单个 vector，再交给只接收 values 的 homomorphism。
#[derive(CanonicalSerialize)]
pub struct Homomorphism<'a, E: Pairing> {
    pub lagr_g1: &'a [E::G1Affine],
}

impl<'a, E: Pairing> homomorphism::Trait for Homomorphism<'a, E> {
    type Codomain = CodomainShape<E::G1>;
    type CodomainNormalized = CodomainShape<E::G1Affine>;
    /// 输入 domain：`(blinding factor, remaining values)`。
    type Domain = (E::ScalarField, Vec<E::ScalarField>);

    fn apply(&self, input: &Self::Domain) -> Result<Self::Codomain> {
        self.apply_msm(self.msm_terms(input)?)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        <Homomorphism<E> as fixed_base_msms::Trait>::normalize_output(value)
    }
}

impl<'a, E: Pairing> fixed_base_msms::Trait for Homomorphism<'a, E> {
    type Base = E::G1Affine;
    type CodomainShape<T>
        = CodomainShape<T>
    where
        T: CanonicalSerialize + CanonicalDeserialize + Clone + Debug + Eq;
    type MsmOutput = E::G1;
    type Scalar = E::ScalarField;

    fn msm_terms(
        &self,
        input: &Self::Domain,
    ) -> Result<Self::CodomainShape<MsmInput<Self::Base, Self::Scalar>>> {
        ensure!(
            self.lagr_g1.len() > input.1.len(),
            "Not enough Lagrange basis elements for univariate KZG: required {}, got {}",
            input.1.len() + 1,
            self.lagr_g1.len()
        );

        let mut scalars = Vec::with_capacity(input.1.len() + 1);
        scalars.push(input.0);
        scalars.extend_from_slice(&input.1);

        Ok(CodomainShape(MsmInput {
            bases: self.lagr_g1[..1 + input.1.len()].to_vec(),
            scalars,
        }))
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        E::G1::msm(input.bases(), input.scalars())
            .map_err(|e| anyhow!("MSM failed: length mismatch (min length {})", e))
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        E::G1::normalize_batch(&msm_output)
    }
}
