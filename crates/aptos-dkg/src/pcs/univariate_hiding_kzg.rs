// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    algebra::polynomials,
    sigma_protocol,
    sigma_protocol::{
        homomorphism,
        homomorphism::{fixed_base_msms, fixed_base_msms::Trait as FixedBaseMsmsTrait, Trait},
    },
    Scalar,
};
use anyhow::{anyhow, ensure, Result};
#[allow(unused_imports)] // 该 import 实际被派生/宏路径使用，但当前 compiler 可能无法识别。
use aptos_crypto::arkworks::random::UniformRand;
use aptos_crypto::{
    arkworks::{
        msm::MsmInput,
        random::{sample_field_element, unsafe_random_point},
        srs::{convert_to_lagrange_basis, lagrange_basis, powers_of_tau, SrsBasis, SrsType},
        GroupGenerators,
    },
    utils,
};
use aptos_crypto_derive::SigmaProtocolWitness;
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    AdditiveGroup, AffineRepr, CurveGroup, VariableBaseMSM,
};
use ark_ff::{Field, PrimeField, Zero};
use ark_poly::{
    polynomial::univariate::DensePolynomial, univariate::DenseOrSparsePolynomial, EvaluationDomain,
};
use ark_serialize::{
    CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError, Write,
};
use rand_core::{CryptoRng, RngCore};
use sigma_protocol::homomorphism::TrivialShape as CodomainShape;
use std::{borrow::Cow, fmt::Debug};

pub type Commitment<E> = CodomainShape<<E as Pairing>::G1>;

/// newtype wrapper，用于在不触发 coherence 冲突的情况下实现 `From<Commitment<E>>`。
#[derive(CanonicalSerialize, CanonicalDeserialize, Debug, Clone, PartialEq, Eq)]
pub struct CommitmentNormalised<E: Pairing>(pub E::G1Affine);

impl<E: Pairing> From<Commitment<E>> for CommitmentNormalised<E> {
    fn from(c: Commitment<E>) -> CommitmentNormalised<E> {
        CommitmentNormalised(c.0.into_affine())
    }
}

pub type CommitmentRandomness<F> = Scalar<F>;

#[derive(CanonicalSerialize, CanonicalDeserialize, Debug, PartialEq, Eq, Clone)]
pub struct OpeningProofProjective<E: Pairing> {
    pub(crate) pi_1: Commitment<E>,
    pub(crate) pi_2: E::G1,
}

impl<E: Pairing> From<OpeningProofProjective<E>> for OpeningProof<E> {
    fn from(p: OpeningProofProjective<E>) -> OpeningProof<E> {
        let normalized = E::G1::normalize_batch(&[p.pi_1.0, p.pi_2]);
        OpeningProof {
            pi_1: normalized[0],
            pi_2: normalized[1],
        }
    }
}

#[derive(CanonicalSerialize, CanonicalDeserialize, Debug, PartialEq, Eq, Clone)]
pub struct OpeningProof<E: Pairing> {
    pub(crate) pi_1: E::G1Affine,
    pub(crate) pi_2: E::G1Affine,
}

impl<E: Pairing> OpeningProof<E> {
    /// 生成外形随机但无效的 opening proof。
    /// 仅用于测试和 benchmark；TODO: 之后可考虑通过宏派生这类 fixture helper。
    pub fn generate<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            pi_1: unsafe_random_point(rng),
            pi_2: unsafe_random_point(rng),
        }
    }
}

#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerificationKey<E: Pairing> {
    pub xi_2: E::G2Affine,
    pub tau_2: E::G2Affine,
    pub group_generators: GroupGenerators<E>,
}

// Zeromorph 等 batched opening 还需要 G2 上的 powers of tau。
#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct VerificationKeyExtra<E: Pairing> {
    pub vk: VerificationKey<E>,
    pub g2_powers: Vec<E::G2Affine>,
}

#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct CommitmentKey<E: Pairing> {
    pub xi_1: E::G1Affine,
    pub tau_1: E::G1Affine,
    pub msm_basis: SrsBasis<E::G1>,
    pub eval_dom: ark_poly::Radix2EvaluationDomain<E::ScalarField>,
    pub roots_of_unity_in_eval_dom: Vec<E::ScalarField>,
    pub g1: E::G1Affine,
    pub m_inv: E::ScalarField,
}

#[derive(CanonicalSerialize, Debug, Clone)]
pub struct Trapdoor<E: Pairing> {
    pub xi: E::ScalarField,
    pub tau: E::ScalarField,
}

impl<E: Pairing> Trapdoor<E> {
    pub fn rand<R: RngCore + CryptoRng>(rng: &mut R) -> Self {
        Self {
            xi: sample_field_element(rng),
            tau: sample_field_element(rng),
        }
    }
}

pub fn setup<E: Pairing>(
    powers_of_tau: &[E::G1Affine],
    tau_g2: E::G2Affine,
    xi_g1: E::G1Affine,
    xi_g2: E::G2Affine,
) -> (VerificationKey<E>, CommitmentKey<E>) {
    let m = powers_of_tau.len();
    utils::assert_power_of_two(m as u64);

    let group_generators = GroupGenerators {
        g1: E::G1Affine::generator(),
        g2: E::G2Affine::generator(),
    };

    let eval_dom = ark_poly::Radix2EvaluationDomain::<E::ScalarField>::new(m)
        .expect("Could not construct evaluation domain");

    let msm_basis = SrsBasis::Lagrange {
        lagr: convert_to_lagrange_basis::<E::G1>(powers_of_tau, eval_dom),
    };

    let roots_of_unity_in_eval_dom = eval_dom.elements().collect();
    let m_inv = E::ScalarField::from(m as u64).inverse().unwrap();

    (
        VerificationKey {
            xi_2: xi_g2,
            tau_2: tau_g2,
            group_generators,
        },
        CommitmentKey {
            xi_1: xi_g1,
            tau_1: powers_of_tau[1],
            msm_basis,
            eval_dom,
            roots_of_unity_in_eval_dom,
            g1: group_generators.g1,
            m_inv,
        },
    )
}

pub fn setup_with_trapdoor<E: Pairing>(
    m: usize, // 最大 polynomial degree 上界，要求为 2 的幂。
    basis_type: SrsType,
    group_generators: GroupGenerators<E>,
    trapdoor: Trapdoor<E>,
) -> (VerificationKey<E>, CommitmentKey<E>) {
    utils::assert_power_of_two(m as u64);

    let GroupGenerators { g1, g2 } = group_generators;
    let Trapdoor { xi, tau } = trapdoor;

    let (xi_1, tau_1) = ((g1 * xi).into_affine(), (g1 * tau).into_affine());
    let (xi_2, tau_2) = ((g2 * xi).into_affine(), (g2 * tau).into_affine());

    let eval_dom = ark_poly::Radix2EvaluationDomain::<E::ScalarField>::new(m)
        .expect("Could not construct evaluation domain");

    let msm_basis = match basis_type {
        SrsType::Lagrange => SrsBasis::Lagrange {
            lagr: lagrange_basis::<E::G1>(g1.into(), tau, m, eval_dom),
        },
        SrsType::PowersOfTau => SrsBasis::PowersOfTau {
            tau_powers: powers_of_tau::<E::G1>(g1.into(), tau, m),
        },
    };

    let roots_of_unity_in_eval_dom = eval_dom.elements().collect();
    let m_inv = E::ScalarField::from(m as u64).inverse().unwrap();

    (
        VerificationKey {
            xi_2,
            tau_2,
            group_generators,
        },
        CommitmentKey {
            xi_1,
            tau_1,
            msm_basis,
            eval_dom,
            roots_of_unity_in_eval_dom,
            g1,
            m_inv,
        },
    )
}

// 例如 Zeromorph 需要 G2 上的 powers of tau，因此这里额外返回 `VerificationKeyExtra`。
pub fn setup_extra<E: Pairing>(
    m: usize, // 最大 polynomial degree 上界，要求为 2 的幂。
    basis_type: SrsType,
    group_generators: GroupGenerators<E>,
    trapdoor: Trapdoor<E>,
) -> (VerificationKeyExtra<E>, CommitmentKey<E>) {
    assert!(
        matches!(basis_type, SrsType::PowersOfTau),
        "setup_extra requires powers-of-tau basis type... for now"
    );
    let tau = trapdoor.tau;

    let (vk, ck) = setup_with_trapdoor(m, basis_type, group_generators, trapdoor);

    let g2_powers = powers_of_tau::<E::G2>(vk.group_generators.g2.into(), tau, m);

    (VerificationKeyExtra { vk, g2_powers }, ck)
}

pub fn commit_with_randomness<E: Pairing>(
    ck: &CommitmentKey<E>,
    values: &[E::ScalarField],
    r: &CommitmentRandomness<E::ScalarField>,
) -> Commitment<E> {
    commit_with_randomness_and_offset(ck, values, r, 0)
}

pub fn commit_with_randomness_and_offset<E: Pairing>(
    ck: &CommitmentKey<E>,
    values: &[E::ScalarField],
    r: &CommitmentRandomness<E::ScalarField>,
    offset: usize,
) -> Commitment<E> {
    let msm_basis: &[E::G1Affine] = match &ck.msm_basis {
        SrsBasis::Lagrange { lagr: lagr_g1 } => &lagr_g1[offset..],
        SrsBasis::PowersOfTau {
            tau_powers: tau_powers_g1,
        } => &tau_powers_g1[offset..],
    };
    let commitment_hom: CommitmentHomomorphism<'_, E> = CommitmentHomomorphism {
        msm_basis,
        xi_1: ck.xi_1,
    };

    let input = Witness {
        hiding_randomness: r.clone(),
        values: Scalar::vec_from_inner_slice(&values[offset..]),
    };

    commitment_hom.apply(&input).expect("KZG commit")
}

impl<'a, E: Pairing> CommitmentHomomorphism<'a, E> {
    /// 在 `(x, y)` 处打开 commitment。
    /// 当 `offset > 0` 时，quotient commitment 使用 `[τ^offset, τ^{offset+1}, ...]`
    /// 作为 basis，供 Zeromorph batched opening 使用。调用方必须保证 `f_vals` 的语义
    /// 与 `ck.msm_basis` 匹配，且 `(x, y)`、randomness、public parameters 来自同一 PCS transcript。
    pub fn open(
        ck: &CommitmentKey<E>,
        f_vals: Vec<E::ScalarField>, // 根据 `ck.msm_basis`，表示 evaluations 或 coefficients。
        rho: E::ScalarField,         // `f` 的 commitment randomness。
        x: E::ScalarField,
        y: E::ScalarField,
        s: &CommitmentRandomness<E::ScalarField>, // quotient 的 commitment randomness。
        offset: usize,
    ) -> OpeningProofProjective<E> {
        let q_vals = match &ck.msm_basis {
            SrsBasis::Lagrange { .. } => {
                // Lagrange basis 要求 `f_vals` 是 evaluations，这里返回的 `q_vals` 也保持 evaluation 形式。
                // `quotient_evaluations_batch()` 会对每个 m-th root of unity `theta_i` 计算 `(theta_i - x)` 分母。
                if ck.roots_of_unity_in_eval_dom.contains(&x) {
                    panic!("x is not allowed to be a root of unity");
                }
                polynomials::quotient_evaluations_batch(
                    &f_vals,
                    &ck.roots_of_unity_in_eval_dom,
                    x,
                    y,
                )
            },
            SrsBasis::PowersOfTau { .. } => {
                // Powers-of-Tau basis 要求 `f_vals` 是 coefficients，这里返回的 `q_vals` 也保持 coefficient 形式。
                // arkworks 当前只在 `DenseOrSparsePolynomial` 上实现了 `divide_with_q_and_r()`。
                let f_dense = DensePolynomial { coeffs: f_vals };
                let f = DenseOrSparsePolynomial::DPolynomial(Cow::Owned(f_dense));
                let divisor_dense = DensePolynomial {
                    coeffs: vec![-x, E::ScalarField::ONE],
                };
                let divisor = DenseOrSparsePolynomial::DPolynomial(Cow::Owned(divisor_dense));
                let (q, _) = f
                    .divide_with_q_and_r(&divisor)
                    .expect("division by (X - x) is nonzero");
                q.coeffs
            },
        };

        let pi_1 = if offset == 0 {
            commit_with_randomness(ck, &q_vals, s)
        } else {
            let mut padded = vec![E::ScalarField::zero(); offset];
            padded.extend(q_vals);
            commit_with_randomness_and_offset(ck, &padded, s, offset)
        };

        // 对这个很小的 MSM，直接算看起来比调用 `E::G1::msm()` 更快。
        let pi_2 = (ck.g1 * rho) - (ck.tau_1 - ck.g1 * x) * s.0;

        OpeningProofProjective { pi_1, pi_2 }
    }

    #[allow(non_snake_case)]
    pub fn pairing_for_verify(
        vk: VerificationKey<E>,
        C: Commitment<E>,
        x: E::ScalarField,
        y: E::ScalarField,
        pi: OpeningProof<E>,
    ) -> (Vec<E::G1Affine>, Vec<E::G2Affine>) {
        // 这里立即 normalize，便于 verifier 直接构造 multi-pairing 输入。
        let VerificationKey {
            xi_2,
            tau_2,
            group_generators:
                GroupGenerators {
                    g1: one_1,
                    g2: one_2,
                },
        } = vk;
        let OpeningProof { pi_1, pi_2 } = pi; // `OpeningProof` 已经保存为 affine。

        (
            E::G1::normalize_batch(&[C.0 - one_1 * y, -pi_1.into_group(), -pi_2.into_group()]),
            vec![one_2, (tau_2 - one_2 * x).into_affine(), xi_2], // TODO: 可评估是否直接存储 `-xi_2`，以减少验证端取负处理。
        )
    }

    #[allow(non_snake_case)]
    pub fn verify(
        vk: VerificationKey<E>,
        C: Commitment<E>,
        x: E::ScalarField,
        y: E::ScalarField,
        pi: OpeningProof<E>,
    ) -> anyhow::Result<()> {
        let (first_comp, second_comp) = Self::pairing_for_verify(vk, C, x, y, pi);
        // TODO: 之后可考虑在 affine/serialization 层面组织 pairing 输入，减少转换成本。
        let check = E::multi_pairing(first_comp, second_comp);
        ensure!(
            PairingOutput::<E>::ZERO == check,
            "Hiding KZG verification failed"
        );

        Ok(())
    }
}

/// 用于计算 *Hiding KZG (HKZG)* commitment 的 fixed-base homomorphism。
///
/// # 概览
///
/// 该结构把 scalars（polynomial evaluations 与 blinding factor）映射到 elliptic curve point，
/// 生成 Zeromorph [^KT23e] 风格 HKZG scheme 中使用的 commitment。
///
/// homomorphism 实现如下公式：
///
/// \\[
/// C = \rho \cdot \xi_1 + \sum_i f(\theta^i) \cdot \ell_i(\tau)_1
/// \\]
///
/// 其中：
/// - `ρ` 是 blinding scalar。
/// - `ξ₁` 是由 trapdoor `ξ` 得到的 fixed base。
/// - `f(ωᵢ)` 是 roots of unity `ωᵢ` 上的 polynomial evaluations。
/// - `ℓᵢ(τ)₁` 是 Lagrange basis polynomials 在 trapdoor `τ` 上的 group encoding。
///
/// 该关系可表达为 fixed bases 上的 *multi-scalar multiplication (MSM)*，
/// 因此可复用 `fixed_base_msms` 框架和 sigma protocol helper。
///
///
/// # 字段
///
/// - `msm_basis`: 预计算 basis，通常是 \\(\ell_i(\tau) \cdot g_1\\) 或 powers of tau，
///   用于承诺 polynomial evaluations/cofficients。
/// - `xi_1`: blinding term 对应的 base point \\(\xi_1 = ξ \cdot g_1\\)。
///
///
/// # 实现说明
///
/// 为与 `univariate_kzg.rs` 和 sigma protocol 复用保持一致，这里通过
/// `fixed_base_msms::Trait` 把 homomorphism 表示为一组 `(base, scalar)`：
/// - 第一项编码 hiding term `(ξ₁, ρ)`。
/// - 后续项编码 polynomial evaluation commitments `(ℓᵢ(τ)₁, f(ωᵢ))`。
///
/// MSM evaluation 最后由 `E::G1::msm()` 执行。
///
/// 该 helper 只验证 HKZG/KZG commitment 的局部线性关系，不会自动绑定 PCS public parameters、
/// domain separator 或 Fiat-Shamir transcript；这些上下文仍由调用方负责。
/// TODO: 这段代码和普通 KZG 很接近，之后可考虑合并重复逻辑。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommitmentHomomorphism<'a, E: Pairing> {
    pub msm_basis: &'a [E::G1Affine],
    pub xi_1: E::G1Affine,
}

// 自定义 `CanonicalSerialize`，因为为 Fiat-Shamir challenge 序列化完整 powers-of-tau basis
// 成本较高；这里仅写入 `[1]_1`、`[tau]_1` 与 `xi_1` 作为该 homomorphism 的 public data。
// 安全性仍依赖调用方确保 transcript 还绑定正确的 PCS public parameters 与协议上下文。
impl<'a, E: Pairing> CanonicalSerialize for CommitmentHomomorphism<'a, E> {
    fn serialize_with_mode<W: Write>(
        &self,
        mut writer: W,
        compress: Compress,
    ) -> Result<(), SerializationError> {
        self.xi_1.serialize_with_mode(&mut writer, compress)?;
        for entry in self.msm_basis.iter().take(2) {
            entry.serialize_with_mode(&mut writer, compress)?;
        }
        Ok(())
    }

    fn serialized_size(&self, compress: Compress) -> usize {
        let basis_count = self.msm_basis.len().min(2);
        let g1_size = self.xi_1.serialized_size(compress);
        (1 + basis_count) * g1_size
    }
}

#[derive(
    SigmaProtocolWitness, CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq,
)]
pub struct Witness<F: PrimeField> {
    pub hiding_randomness: CommitmentRandomness<F>,
    pub values: Vec<Scalar<F>>,
}

impl<E: Pairing> homomorphism::Trait for CommitmentHomomorphism<'_, E> {
    type Codomain = CodomainShape<E::G1>;
    type CodomainNormalized = CodomainShape<E::G1Affine>;
    type Domain = Witness<E::ScalarField>;

    fn apply(&self, input: &Self::Domain) -> Result<Self::Codomain> {
        self.apply_msm(self.msm_terms(input)?)
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        <CommitmentHomomorphism<E> as fixed_base_msms::Trait>::normalize_output(value)
    }
}

impl<E: Pairing> fixed_base_msms::Trait for CommitmentHomomorphism<'_, E> {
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
            self.msm_basis.len() >= input.values.len(),
            "Not enough Lagrange basis elements for univariate hiding KZG: required {}, got {}",
            input.values.len(),
            self.msm_basis.len()
        );

        let mut scalars = Vec::with_capacity(input.values.len() + 1);
        scalars.push(input.hiding_randomness.0);
        scalars.extend(input.values.iter().map(|s| s.0.clone()));

        let mut bases = Vec::with_capacity(input.values.len() + 1);
        bases.push(self.xi_1);
        bases.extend(&self.msm_basis[..input.values.len()]);

        Ok(CodomainShape(MsmInput { bases, scalars }))
    }

    fn msm_eval(input: MsmInput<Self::Base, Self::Scalar>) -> Result<Self::MsmOutput> {
        E::G1::msm(input.bases(), input.scalars())
            .map_err(|e| anyhow!("MSM failed: length mismatch (min length {})", e))
    }

    fn batch_normalize(msm_output: Vec<Self::MsmOutput>) -> Vec<Self::Base> {
        E::G1::normalize_batch(&msm_output)
    }
}

impl<'a, E: Pairing> sigma_protocol::CurveGroupTrait for CommitmentHomomorphism<'a, E> {
    type Group = E::G1;

    fn dst(&self) -> Vec<u8> {
        b"APTOS_HIDING_KZG_SIGMA_PROTOCOL_DST".to_vec()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::arkworks::random::{sample_field_element, sample_field_elements};
    use ark_ec::{pairing::Pairing, PrimeGroup as _};
    use ark_poly::{univariate::DensePolynomial, Polynomial};
    use rand::thread_rng;

    // TODO: Should set up a PCS trait, then make these tests generic?
    // This test does not involve the `offset` parameter, but this is probably tested as part of Zeromorph
    fn assert_kzg_opening_correctness<E: Pairing>() {
        let mut rng = thread_rng();
        let group_data = GroupGenerators::default();

        type Fr<E> = <E as Pairing>::ScalarField;

        let m = 64;
        let xi = sample_field_element(&mut rng);
        let tau = sample_field_element(&mut rng);
        let (vk, ck) =
            setup_with_trapdoor::<E>(m, SrsType::Lagrange, group_data, Trapdoor { xi, tau });

        let f_coeffs: Vec<Fr<E>> = sample_field_elements(m, &mut rng);
        let poly = DensePolynomial::<Fr<E>> { coeffs: f_coeffs };

        // Polynomial values at the roots of unity
        let f_evals: Vec<Fr<E>> = ck
            .roots_of_unity_in_eval_dom
            .iter()
            .map(|&gamma| poly.evaluate(&gamma))
            .collect();

        let rho = CommitmentRandomness::rand(&mut rng);
        let s = CommitmentRandomness::rand(&mut rng);
        let x = sample_field_element(&mut rng);
        let y =
            polynomials::barycentric_eval(&f_evals, &ck.roots_of_unity_in_eval_dom, x, ck.m_inv);

        // Commit to f
        let comm = super::commit_with_randomness(&ck, &f_evals, &rho);

        // Open at x, will fail when x is a root of unity but the odds of that should be negligible
        let proof = CommitmentHomomorphism::<E>::open(&ck, f_evals, rho.0, x, y, &s, 0);

        // Verify proof
        let verification = CommitmentHomomorphism::<E>::verify(vk, comm, x, y, proof.into());

        assert!(
            verification.is_ok(),
            "Verification should succeed for correct proof"
        );
    }

    macro_rules! kzg_roundtrip_test {
        ($name:ident, $curve:ty) => {
            #[test]
            fn $name() {
                assert_kzg_opening_correctness::<$curve>();
            }
        };
    }

    kzg_roundtrip_test!(assert_kzg_opening_correctness_for_bn254, ark_bn254::Bn254);
    kzg_roundtrip_test!(
        assert_kzg_opening_correctness_for_bls12_381,
        ark_bls12_381::Bls12_381
    );

    use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine};

    #[test]
    fn test_setup_equivalence() {
        let m = 4;

        let mut rng = thread_rng();

        let tau: Fr = sample_field_element(&mut rng);
        let xi: Fr = sample_field_element(&mut rng);
        let powers_of_tau = powers_of_tau(G1Projective::generator(), tau, m);
        println!("{}", powers_of_tau.len());
        let tau_g2 = (G2Affine::generator() * tau).into_affine();
        let xi_g1 = (G1Affine::generator() * xi).into_affine();
        let xi_g2 = (G2Affine::generator() * xi).into_affine();

        let s1 = setup::<Bls12_381>(&powers_of_tau, tau_g2, xi_g1, xi_g2);
        let s2 = setup_with_trapdoor::<Bls12_381>(
            m,
            SrsType::Lagrange,
            GroupGenerators {
                g1: G1Affine::generator(),
                g2: G2Affine::generator(),
            },
            Trapdoor { xi, tau },
        );

        assert_eq!(s1, s2);
    }
}
