// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! SHPLONKeD opening proof：支持 optional hiding 与 homomorphism `φ` 的 generalized batch opening。
//! 参考：https://waamm.github.io/posts/shplonked/
//!
//! 按 SHPLONKeD spec 实现 `PCS.BatchOpen` 与 `PCS.BatchVerify`：对 univariate polynomials
//! `f_1,...,f_n` 在 evaluation sets `S_i = S_i^rev ⊔ S_i^hid` 上做 batch opening。
//! 输出包含 revealed evaluations `{ y_i^rev }_i`（每个 polynomial 一个 vector）、
//! homomorphism image `φ({ y_i }_i)`，以及 hidden evaluations 的 commitment `C_{y^hid}`。
//! proof `π = (π_1, π_2, C_{y^hid}, C_eval, π_PoK)`。
//! 记号：`Z_S(X) = prod_{s in S}(X-s)`；`y_i = (y_i^rev, y_i^hid)`；
//! combined polynomial 为
//! `f = sum_i c^{i-1} Z_{S\S_i}(x) f_i - Z_S(x) q - g`，
//! 其中 `g = sum_i c^{i-1} Z_{S\S_i}(x) f_tilde_i(x)`。opening 点是 `(x, 0)`；
//! verifier 计算 `C_f = sum*C_i - Z_S*pi_1 - C_eval + c^n*C_PoK`。
//! `C_eval = g*tau_0 + rho_eval*xi_1`，其中
//! `g = sum_i weight_i*f_tilde_i(x)` 覆盖所有 evals（rev + hid）。
//!
//! 该模块只维护 PCS/SHPLONK batch opening 的本地 proof 结构和数学检查；调用方仍需保证
//! public parameters、evaluation set 顺序、domain separator、Fiat-Shamir transcript、
//! player index、权重/threshold 与外层 PVSS/weighted VUF session 一致。

// WARNING: 该代码尚未经过完整审计，只应用于 benchmark 或实验路径。

use crate::{
    fiat_shamir::{PolynomialCommitmentScheme as _, SerializeForFiatShamirTranscript},
    pcs::{
        shplonked_sigma::{self, ShplonkedSigmaWitness},
        traits::PolynomialCommitmentScheme,
        univariate_hiding_kzg::{self, Trapdoor},
        EvaluationSet,
    },
    sigma_protocol::{
        homomorphism::{
            tuple::TupleCodomainShape, Trait as HomTrait, TrivialShape as CodomainShape,
        },
        CurveGroupTrait, Proof, Trait as SigmaTrait,
    },
    Scalar,
};
use anyhow::Result;
use aptos_crypto::{
    arkworks::{
        msm,
        msm::{merge_msm_inputs_with_scales, MsmInput},
        random::sample_field_element,
        srs::{SrsBasis, SrsType},
        vanishing_poly, GroupGenerators,
    },
    utils::powers,
};
use ark_ec::{
    pairing::{Pairing, PairingOutput},
    AffineRepr, CurveGroup, VariableBaseMSM,
};
use ark_ff::{batch_inversion, AdditiveGroup, FftField, Field, Zero};
use ark_poly::{
    univariate::{DenseOrSparsePolynomial as DOSPoly, DensePolynomial},
    DenseUVPolynomial, EvaluationDomain, Polynomial, Radix2EvaluationDomain,
};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize, Compress, SerializationError};
use rand::{CryptoRng, RngCore};
use std::fmt::Debug;
#[cfg(feature = "range_proof_timing_multivariate")]
use std::time::{Duration, Instant};

/// Shplonked opening sigma protocol 使用的 domain separation tag，也就是 Fiat-Shamir context。
pub const SHPLONKED_SIGMA_DST: &[u8; 19] = b"Shplonked_Sigma_Dst";

/// Shplonked PCS 的 type marker，表示 univariate batch opening 支持。
pub struct Shplonked<E: Pairing>(core::marker::PhantomData<E>);

/// 给定集合 `S`，返回 zero polynomial `Z_S(X) = prod_{s in S}(X - s)`。
#[allow(non_snake_case)]
pub fn zero_poly_S<F: FftField>(s: &[F]) -> DensePolynomial<F> {
    vanishing_poly::from_roots(s)
}

/// 对给定 evaluation sets 中全部 points 做 set-theoretic union，并去重。
fn union_of_evaluation_sets<F: CanonicalSerialize + Eq + Clone>(
    sets: &[EvaluationSet<F>],
) -> Vec<F> {
    let mut out = Vec::new();
    for set in sets.iter() {
        for p in set.all_points() {
            let p = p.clone();
            if !out.contains(&p) {
                out.push(p);
            }
        }
    }
    out
}

/// 对每个 `i` 返回 `Z_{S \ S_i}(x)`，即 `Z_S(x) / Z_{S_i}(x)`。
/// 这里直接求值：先算一次 `Z_S(x)`，再对每个 `i` 计算
/// `Z_{S_i}(x) = prod_{s in S_i}(x-s)` 并除以它。
/// 成本为 `O(|S|) + O(sum_i |S_i|)`，避免对每个 `i` 做 polynomial division。
#[allow(non_snake_case)]
fn evaluate_z_S_minus_S_is<F: Field>(z_S_at_x: F, s_per_poly: &[impl AsRef<[F]>], x: F) -> Vec<F> {
    let mut z_S_i_vals: Vec<F> = s_per_poly
        .iter()
        .map(|s_i| {
            let s_i = s_i.as_ref();
            if s_i.is_empty() {
                F::ONE // 占位，避免 batch_inversion 反转 zero。
            } else {
                s_i.iter().map(|&s| x - s).product()
            }
        })
        .collect();
    batch_inversion(&mut z_S_i_vals);
    z_S_i_vals.into_iter().map(|inv| z_S_at_x * inv).collect()
}

/// 根据预先反转的 denominators 构造 Lagrange basis polynomials：
/// `L_s = (Z_{S_i}(X)/(X-s)) * inv_s`。
#[allow(non_snake_case)]
fn lagrange_basis_polys_from_inverted_denoms<F: FftField>(
    s_i: &[F],
    inv_denoms: &[F],
) -> Vec<DensePolynomial<F>> {
    debug_assert_eq!(s_i.len(), inv_denoms.len());
    if s_i.is_empty() {
        return Vec::new();
    }
    let z_S_i = vanishing_poly::from_roots(s_i);
    let z_S_i_dos = DOSPoly::from(z_S_i.clone());
    s_i.iter()
        .enumerate()
        .map(|(idx, &s)| {
            let divisor = DOSPoly::from(DensePolynomial::from_coefficients_vec(vec![-s, F::one()]));
            let (l_s_poly, r) = z_S_i_dos.clone().divide_with_q_and_r(&divisor).unwrap();
            debug_assert!(r.is_zero());
            let mut l_s: DensePolynomial<F> = l_s_poly.into();
            l_s = &l_s * inv_denoms[idx];
            l_s
        })
        .collect()
}

/// 为多个 point sets 构造 Lagrange basis polynomials，并对全部 denominators 做一次 batch inversion。
/// 返回值中每个 `unique_sets` 条目对应一个 `Vec<DensePolynomial<F>>`。
#[allow(non_snake_case)]
fn lagrange_basis_polys_batched<F: FftField>(unique_sets: &[&[F]]) -> Vec<Vec<DensePolynomial<F>>> {
    if unique_sets.is_empty() {
        return Vec::new();
    }
    let mut all_denoms: Vec<F> = Vec::new();
    for s_i in unique_sets.iter() {
        for &s in s_i.iter() {
            let denom = s_i
                .iter()
                .filter(|&&t| t != s) // TODO: 可否通过前置条件排除重复点？
                .fold(F::one(), |a, &t| a * (s - t));
            all_denoms.push(denom);
        }
    }
    batch_inversion(&mut all_denoms);
    let mut offset = 0;
    unique_sets
        .iter()
        .map(|s_i| {
            let len = s_i.len();
            let inv_denoms = &all_denoms[offset..offset + len];
            offset += len;
            lagrange_basis_polys_from_inverted_denoms(s_i, inv_denoms)
        })
        .collect()
}

/// 默认 homomorphism：`φ(hidden_evals) = sum_j hidden_evals_j`，即所有 hidden evaluations 求和。
/// domain 只包含 hidden evals，因此 `φ` 可作为 sigma witness 上的 homomorphism。
#[derive(Clone, Debug, Default, CanonicalSerialize)]
pub struct SumEvalHom<F>(core::marker::PhantomData<F>);

impl<F: Field> HomTrait for SumEvalHom<F> {
    type Codomain = F;
    type CodomainNormalized = F;
    type Domain = Vec<Vec<F>>;

    fn apply(&self, hidden_evals: &Self::Domain) -> Result<Self::Codomain> {
        Ok(hidden_evals.iter().flatten().fold(F::zero(), |a, &b| a + b))
    }

    fn normalize(&self, value: Self::Codomain) -> Self::CodomainNormalized {
        value
    }
}

/// 为给定 point sets（每个 polynomial 一个）构造 canonical indices 与 Lagrange basis cache。
/// 返回 `(canonical, lagrange_cache)`；当 `canonical[i] == i` 时，`lagrange_cache[i]` 为 `Some(bases)`。
#[allow(non_snake_case)]
fn build_lagrange_cache<F: FftField>(
    s_per_poly: &[Vec<F>],
) -> (Vec<usize>, Vec<Option<Vec<DensePolynomial<F>>>>) {
    let n = s_per_poly.len();
    let canonical: Vec<usize> = (0..n)
        .map(|i| (0..=i).find(|&j| s_per_poly[j] == s_per_poly[i]).unwrap())
        .collect();
    let unique_indices: Vec<usize> = (0..n).filter(|&i| canonical[i] == i).collect();
    let unique_sets: Vec<&[F]> = unique_indices
        .iter()
        .map(|&i| s_per_poly[i].as_slice())
        .collect();
    let lagrange_bases_batched = lagrange_basis_polys_batched(&unique_sets);
    let mut lagrange_cache: Vec<Option<Vec<DensePolynomial<F>>>> = vec![None; n];
    for (bases, &idx) in lagrange_bases_batched
        .into_iter()
        .zip(unique_indices.iter())
    {
        lagrange_cache[idx] = Some(bases);
    }
    (canonical, lagrange_cache)
}

#[derive(CanonicalSerialize, CanonicalDeserialize, Clone, Debug, PartialEq, Eq)]
pub struct Srs<E: Pairing> {
    pub(crate) taus_1: Vec<E::G1Affine>,
    pub(crate) xi_1: E::G1Affine,
    pub(crate) g_2: E::G2Affine,
    pub(crate) tau_2: E::G2Affine,
    pub(crate) xi_2: E::G2Affine,
}

/// Fiat-Shamir transcript 使用的最小 public bytes：只写入前两个 tau powers 与 G2 elements，
/// 不写入完整 `taus_1`。
impl<E: Pairing> SerializeForFiatShamirTranscript for Srs<E> {
    fn serialize_compressed_for_transcript<W: std::io::Write>(
        &self,
        w: &mut W,
    ) -> Result<(), SerializationError> {
        for entry in self.taus_1.iter().take(2) {
            entry.serialize_with_mode(&mut *w, Compress::Yes)?;
        }
        self.xi_1.serialize_with_mode(&mut *w, Compress::Yes)?;
        self.g_2.serialize_with_mode(&mut *w, Compress::Yes)?;
        self.tau_2.serialize_with_mode(&mut *w, Compress::Yes)?;
        self.xi_2.serialize_with_mode(&mut *w, Compress::Yes)?;
        Ok(())
    }
}

/// sigma protocol statement 的类型：`(com_y_hid, C_eval, φ(y))`。
type ShplonkedSigmaStatement<E> =
    <shplonked_sigma::ShplonkedSigmaHom<'static, E> as HomTrait>::CodomainNormalized;

/// spec 中的 generalized batch opening proof：`π = (π_1, π_2, π_PoK)`。
/// `π_1` 是 `q` 的 commitment；`π_2` 是在 `x` 处的 opening（quotient commitment
/// 与 hiding compensation）。`C_{y^hid}`、`C_eval`、`φ(y)` 保存在 `sigma_proof_statement`。
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ShplonkedBatchProof<E: Pairing> {
    /// `π_1`：quotient polynomial `q` 的 commitment（旧命名中为 `W`）。
    pub pi_1: E::G1Affine,
    /// `π_2`：来自 `PCS.Open` 的 quotient commitment，即在 `x` 处打开。
    pub pi_2: (E::G1Affine, E::G1Affine),
    /// `π_PoK`：sigma protocol proof，证明知道 `y^hid`。statement 是
    /// `(com_y_hid, C_eval, φ(y))`。
    pub sigma_proof: Proof<E::ScalarField, shplonked_sigma::ShplonkedSigmaHom<'static, E>>,
    /// sigma protocol statement：`(com_y_hid, C_eval, φ(y))`。
    pub sigma_proof_statement: ShplonkedSigmaStatement<E>,
}

#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ShplonkedBatchProofProjective<E: Pairing> {
    /// `π_1`：quotient polynomial `q` 的 commitment（旧命名中为 `W`）。
    pub pi_1: E::G1Affine,
    /// `π_2`：来自 `PCS.Open` 的 quotient commitment，即在 `x` 处打开。
    pub pi_2: (E::G1, E::G1),
    /// `π_PoK`：sigma protocol proof，证明知道 `y^hid`。statement 是
    /// `(com_y_hid, C_eval, φ(y))`。
    pub sigma_proof: Proof<E::ScalarField, shplonked_sigma::ShplonkedSigmaHom<'static, E>>,
    /// sigma protocol statement：`(com_y_hid, C_eval, φ(y))`。
    pub sigma_proof_statement: ShplonkedSigmaStatement<E>,
}

impl<E: Pairing> From<ShplonkedBatchProofProjective<E>> for ShplonkedBatchProof<E> {
    fn from(p: ShplonkedBatchProofProjective<E>) -> Self {
        let normalized = E::G1::normalize_batch(&[p.pi_2.0, p.pi_2.1]);
        Self {
            pi_1: p.pi_1,
            pi_2: (normalized[0], normalized[1]),
            sigma_proof: p.sigma_proof,
            sigma_proof_statement: p.sigma_proof_statement,
        }
    }
}

impl<E: Pairing> From<ShplonkedBatchOpeningProjective<E>> for ShplonkedBatchOpening<E> {
    fn from(p: ShplonkedBatchOpeningProjective<E>) -> Self {
        Self {
            evals: p.evals,
            proof: p.proof.into(),
        }
    }
}

/// batch opening 输出：revealed evaluations 加 batch proof。
/// 输出 `{ y_i^rev }_i`，即每个 polynomial 一个 revealed evals vector。
#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct ShplonkedBatchOpening<E: Pairing> {
    /// revealed evaluations `{ y_i^rev }_i`：每个 polynomial `i` 在 `S_i^rev` 上的 evaluations。
    pub evals: Vec<Vec<E::ScalarField>>,
    /// batch opening proof `π`。
    pub proof: ShplonkedBatchProof<E>,
}

#[allow(non_snake_case)]
#[derive(Clone, Debug)]
pub struct ShplonkedBatchOpeningProjective<E: Pairing> {
    /// revealed evaluations `{ y_i^rev }_i`：每个 polynomial `i` 在 `S_i^rev` 上的 evaluations。
    pub evals: Vec<Vec<E::ScalarField>>,
    /// batch opening proof `π`。
    pub proof: ShplonkedBatchProofProjective<E>,
}

impl<E: Pairing> ShplonkedBatchOpening<E> {
    /// 返回每个 polynomial 的 revealed evaluations：`{ y_i^rev }_i`。
    pub fn get_evals(&self) -> &[Vec<E::ScalarField>] {
        &self.evals
    }

    /// 返回 `φ(y)`，例如全部 evaluations 的和。
    pub fn get_phi_eval(&self) -> E::ScalarField {
        self.proof.sigma_proof_statement.1
    }
}

/// 从 Shplonked SRS 构造 `PCS.Open` 使用的 commitment key（PowersOfTau basis）。
#[allow(non_snake_case)]
fn commitment_key_from_srs<E: Pairing>(srs: &Srs<E>) -> univariate_hiding_kzg::CommitmentKey<E>
where
    E::ScalarField: FftField,
{
    let m = srs.taus_1.len();
    let eval_dom = Radix2EvaluationDomain::<E::ScalarField>::new(m)
        .expect("SRS size m must be a power of two");
    let roots_of_unity_in_eval_dom = eval_dom.elements().collect();
    let m_inv = E::ScalarField::from(m as u64).inverse().expect("m nonzero");
    univariate_hiding_kzg::CommitmentKey {
        xi_1: srs.xi_1,
        tau_1: srs.taus_1[1],
        msm_basis: SrsBasis::PowersOfTau {
            tau_powers: srs.taus_1.clone(),
        },
        eval_dom,
        roots_of_unity_in_eval_dom,
        g1: srs.taus_1[0],
        m_inv,
    }
}

/// 整个 batch statement 使用单一 label，使 prover/verifier 哈希完全相同的 bytes。
//const SHPLONKED_FS_STATEMENT_DST: &[u8] = b"shplonked-fs-statement-dst";

/// 将 batch-open statement 写入 Fiat-Shamir transcript（Step 1b）。
/// 使用 canonical 顺序，使 prover/verifier 派生相同的 `c` 与 `x`。
fn append_batch_statement_to_transcript<E: Pairing>(
    trs: &mut merlin::Transcript,
    sets: &[EvaluationSet<E::ScalarField>],
    y_rev: &[Vec<E::ScalarField>],
    phi_y: E::ScalarField,
    c_y_hid: &E::G1Affine,
) {
    for set in sets {
        trs.append_evaluation_set::<E::ScalarField>(set);
    }
    for y_i_rev in y_rev {
        trs.append_evaluation_points(y_i_rev);
    }
    trs.append_homomorphism_image(&phi_y);
    trs.append_point(c_y_hid);
    //trs.append_message(SHPLONKED_FS_STATEMENT_DST, &buf);
}

/// 根据 weights、Lagrange cache 与 `y_rev` 计算
/// `g_rev = sum_j weight_j * (sum_{i in rev} L_{j,i}(x) * y_j^rev[i])`。
#[allow(non_snake_case)]
fn compute_g_rev<E: Pairing>(
    n: usize,
    sets: &[EvaluationSet<E::ScalarField>],
    weights: &[E::ScalarField],
    canonical: &[usize],
    lagrange_cache: &[Option<Vec<DensePolynomial<E::ScalarField>>>],
    x: E::ScalarField,
    y_rev: &[Vec<E::ScalarField>],
) -> E::ScalarField {
    (0..n)
        .map(|j| {
            let bases = lagrange_cache[canonical[j]].as_ref().unwrap();
            let n_rev = sets[j].rev.len();
            let rev_part: E::ScalarField = (0..n_rev)
                .map(|i| bases[i].evaluate(&x) * y_rev[j][i])
                .sum();
            weights[j] * rev_part
        })
        .sum()
}

/// 计算 `Z_S(x)` 以及 `weights[i] = c_powers[i] * Z_{S\S_i}(x)`。
#[allow(non_snake_case)]
fn compute_weights<E: Pairing>(
    z_S: &DensePolynomial<E::ScalarField>,
    s_per_poly: &[Vec<E::ScalarField>],
    x: E::ScalarField,
    c_powers: &[E::ScalarField],
) -> (E::ScalarField, Vec<E::ScalarField>) {
    let z_S_val = z_S.evaluate(&x);
    let z_S_minus_S_i_vals = evaluate_z_S_minus_S_is(z_S_val, s_per_poly, x);

    debug_assert_eq!(c_powers.len(), z_S_minus_S_i_vals.len());
    let weights: Vec<E::ScalarField> = c_powers
        .iter()
        .zip(z_S_minus_S_i_vals.iter())
        .map(|(&c_i, &z_val)| c_i * z_val)
        .collect();
    (z_S_val, weights)
}

/// spec 中的 generalized batch open：
/// `PCS.BatchOpen(prk, {S_i}, φ; {f_i}, {ρ_i}) -> (y^rev, φ(y), π)`。
/// 支持任意 evaluation sets `S_i = S_i^rev ⊔ S_i^hid` 和 homomorphism `φ`。
/// 这里 `S = union_i S_i`（spec 中 `Z_S` 是 `S` 的 zero polynomial）；通常 `S_i` 两两不相交。
/// 该函数只构造 proof；调用方仍需把 transcript 绑定到正确的 PCS public parameters 与上层上下文。
#[allow(non_snake_case)]
pub fn batch_open_generalized<
    E: Pairing,
    R: RngCore + CryptoRng,
    H: HomTrait<
            Domain = Vec<Vec<E::ScalarField>>,
            Codomain = E::ScalarField,
            CodomainNormalized = E::ScalarField,
        > + Clone,
>(
    srs: &Srs<E>,
    sets: &[EvaluationSet<E::ScalarField>],
    polys: &[DensePolynomial<E::ScalarField>],
    rhos: &[E::ScalarField], // 每个 polynomial 的 commitment randomness。
    hom: &H,
    trs: &mut merlin::Transcript,
    rng: &mut R,
) -> ShplonkedBatchOpeningProjective<E> {
    let n = polys.len();
    assert_eq!(sets.len(), n);
    assert_eq!(rhos.len(), n);

    // Step 1a: 对每个 polynomial 计算 `{ y_i }_i = (y_i^rev, y_i^hid)`，
    // 然后计算 `φ(y_hid)` 和 `C_{y^hid}`。
    let mut y_rev_per_poly: Vec<Vec<E::ScalarField>> = Vec::with_capacity(n);
    let mut y_hid_per_poly: Vec<Vec<E::ScalarField>> = Vec::with_capacity(n);
    let mut evals_per_poly: Vec<Vec<E::ScalarField>> = Vec::with_capacity(n); // 同时构造三份数据略低效，但当前路径影响可接受。
    for (set, poly) in sets.iter().zip(polys.iter()) {
        let s_i: Vec<_> = set.all_points().cloned().collect();
        let evals_i: Vec<_> = s_i.iter().map(|s| poly.evaluate(s)).collect();
        evals_per_poly.push(evals_i.clone());
        let n_rev = set.rev.len();
        y_rev_per_poly.push(evals_i.iter().take(n_rev).cloned().collect());
        y_hid_per_poly.push(evals_i.iter().skip(n_rev).cloned().collect());
    }
    let y_hid_flat: Vec<E::ScalarField> = y_hid_per_poly.iter().flatten().cloned().collect();
    let phi_y = hom.apply(&y_hid_per_poly).expect("hom.apply");

    let c_y_hid_randomness = sample_field_element(rng);
    let com_y_hom = shplonked_sigma::com_y_hom::<E>(&srs.taus_1[..y_hid_flat.len()], srs.xi_1);
    let com_y_hid = com_y_hom
        .apply(&shplonked_sigma::ShplonkedSigmaWitness {
            C_y_hid_randomness: c_y_hid_randomness,
            hidden_evals: y_hid_per_poly.clone(),
            C_evals_randomness: E::ScalarField::zero(),
        })
        .expect("com_y_hom.apply")
        .0
        .into_affine();

    // Step 1b: 将 `{ S_i }_i`、`{ y_i^rev }_i`、`φ({ y_i }_i)` 和 `C_{y^hid}`
    // 写入 transcript。
    append_batch_statement_to_transcript::<E>(trs, sets, &y_rev_per_poly, phi_y, &com_y_hid);

    // Step 1c: 从 Fiat-Shamir transcript 派生 challenge `c`。
    let c: E::ScalarField = trs.challenge_scalar();
    let c_powers = powers(c, n);

    // Step 2a: 计算 `q(X) = sum_{i=1}^n c^{i-1} (f_i(X) - f_tilde_i(X)) / Z_{S_i}(X)`。
    // 为简化实现，所有 evaluation sets `S_i` 必须非空。
    for set in sets.iter() {
        assert!(!set.is_empty(), "all evaluation sets S_i must be nonempty");
    }
    let s_union = union_of_evaluation_sets(sets);
    let z_S = zero_poly_S(&s_union);
    // 每个 set 一个 Vec（`rev || hid`），便于 `from_roots`、`tilde_f_i_poly` 等 helper 接收 `&[F]`。
    // 数据与 `sets` 相同，只是物化为连续 slice。
    let S_is: Vec<Vec<E::ScalarField>> = sets
        .iter()
        .map(|set| set.all_points().cloned().collect())
        .collect();

    // 为每个 polynomial 建立 canonical index 与 Lagrange basis cache，并对全部 denominators 做一次 batch inversion。
    let (canonical, lagrange_cache) = build_lagrange_cache(&S_is);

    let tilde_f_is: Vec<DensePolynomial<E::ScalarField>> = (0..n)
        .map(|i| {
            let bases = lagrange_cache[canonical[i]].as_ref().unwrap();
            bases
                .iter()
                .zip(evals_per_poly[i].iter())
                .map(|(l_s, &y)| l_s * y)
                .fold(DensePolynomial::zero(), |a, b| &a + &b)
        })
        .collect();

    let f_is: Vec<DensePolynomial<E::ScalarField>> = polys
        .iter()
        .map(|p| DensePolynomial::from_coefficients_vec(p.coeffs().to_vec()))
        .collect();

    let mut z_S_is: Vec<DensePolynomial<E::ScalarField>> = Vec::with_capacity(n);
    for i in 0..n {
        let z = if canonical[i] == i {
            vanishing_poly::from_roots(&S_is[i])
        } else {
            z_S_is[canonical[i]].clone() // TODO: 这里可能不必 clone，可再次使用 `canonical[..]`。
        };
        z_S_is.push(z);
    }

    let mut q_poly = DensePolynomial::zero();
    for i in 0..n {
        let diff = &f_is[i] - &tilde_f_is[i];
        let (q_i_dos, remainder) = DOSPoly::from(diff.clone())
            .divide_with_q_and_r(&DOSPoly::from(&z_S_is[canonical[i]]))
            .expect("Z_{S_i} divides (f_i − f̃_i)");
        debug_assert!(remainder.is_zero());
        let q_i: DensePolynomial<E::ScalarField> = q_i_dos.into();
        q_poly += &(q_i * c_powers[i]);
    }

    // Step 2b: 采样 commitment randomness `rho_q`。
    let rho_q = sample_field_element(rng);

    // Step 2c: 计算 `π_1`。`q` 的 commitment 使用完整 SRS，因为 `q` 的 degree 可能大于 `h`。
    let hom_commit_q = univariate_hiding_kzg::CommitmentHomomorphism::<E> {
        msm_basis: &srs.taus_1,
        xi_1: srs.xi_1,
    };
    let pi_1 = hom_commit_q
        .apply(&univariate_hiding_kzg::Witness {
            hiding_randomness: Scalar(rho_q),
            values: Scalar::vec_from_inner(q_poly.coeffs().to_vec()),
        })
        .expect("hom_commit_q.apply")
        .0
        .into_affine();

    // Step 2d: 将 `π_1` 写入 Fiat-Shamir transcript。
    trs.append_point(&pi_1);

    // Step 3: 从 Fiat-Shamir transcript 派生 challenge `x`。
    let x: E::ScalarField = trs.challenge_scalar();

    // Step 4a: 采样 commitment randomness `rho_eval`。
    let rho_eval = sample_field_element(rng);

    // Step 4b: 计算所有 `c^{i-1} Z_{S\S_i}(x)` weights，然后计算 `g`。
    let (z_S_val, weights) = compute_weights::<E>(&z_S, &S_is, x, &c_powers);

    let g_at_x: E::ScalarField = (0..n)
        .map(|i| weights[i] * tilde_f_is[i].evaluate(&x))
        .sum();

    // Step 4c: `C_eval = g*tau_0 + rho_eval*xi_1`，其中
    // `g = sum_j weight_j*f_tilde_j(x)` 覆盖所有 evals（rev + hid）。
    // 为 hidden indices 计算 Lagrange-at-x（供 sigma 使用），并为 revealed 部分计算 `g_rev`。
    let lagrange_at_x_hid: Vec<Vec<E::ScalarField>> = (0..n)
        .map(|j| {
            let bases = lagrange_cache[canonical[j]].as_ref().unwrap();
            let n_rev = sets[j].rev.len();
            (0..sets[j].hid.len())
                .map(|i| bases[n_rev + i].evaluate(&x))
                .collect()
        })
        .collect();
    let g_rev_at_x = compute_g_rev::<E>(
        n,
        sets,
        &weights,
        &canonical,
        &lagrange_cache,
        x,
        &y_rev_per_poly,
    );
    let g_hid_at_x: E::ScalarField = (0..n)
        .map(|j| {
            weights[j]
                * lagrange_at_x_hid[j]
                    .iter()
                    .zip(y_hid_per_poly[j].iter())
                    .map(|(&l, &y)| l * y)
                    .sum::<E::ScalarField>()
        })
        .sum();
    debug_assert_eq!(g_at_x, g_rev_at_x + g_hid_at_x, "g = g_rev + g_hid");

    let eval_point_commit_hom = shplonked_sigma::EvalPointCommitHom::new(
        srs.taus_1[0],
        srs.xi_1,
        weights.clone(),
        lagrange_at_x_hid,
    );
    let witness_for_C_eval_hid = shplonked_sigma::ShplonkedSigmaWitness {
        C_y_hid_randomness: E::ScalarField::zero(),
        hidden_evals: y_hid_per_poly.clone(),
        C_evals_randomness: rho_eval,
    };
    let C_eval_hid_proj: E::G1 = eval_point_commit_hom
        .apply(&witness_for_C_eval_hid)
        .expect("eval_point_commit_hom.apply")
        .0;

    // Step 5a: `f = sum_i c^{i-1} Z_{S\S_i}(x) f_i - Z_S(x) q - g`。
    let mut f_poly = DensePolynomial::zero();
    for i in 0..n {
        f_poly += &(&f_is[i] * weights[i]);
    }
    f_poly -= &(&q_poly * z_S_val);
    f_poly -= &DensePolynomial::from_coefficients_vec(vec![g_at_x]);

    // Step 5b: `rho = sum_i c^{i-1} Z_{S\S_i}(x) rho_i - Z_S(x) rho_q - rho_eval`。
    let mut rho = E::ScalarField::zero();
    for i in 0..n {
        rho += weights[i] * rhos[i];
    }
    rho -= z_S_val * rho_q;
    rho -= rho_eval;

    // Step 5c: `π_2 <- PCS.Open(prk, f, x; rho)`。由于 `f(x) = 0`，opening 点为 `(x, 0)`。
    let ck = commitment_key_from_srs::<E>(srs);
    let s = sample_field_element(rng);
    let opening = univariate_hiding_kzg::CommitmentHomomorphism::<E>::open(
        &ck,
        f_poly.coeffs().to_vec(),
        rho,
        x,
        E::ScalarField::zero(),
        &Scalar(s),
        0,
    );

    // Step 5d: sigma proof 证明 `(com_y_hid, C_eval_hid)`，
    // 其中 `C_eval_hid = g_hid*tau_0 + rho*xi_1`。
    let witness = ShplonkedSigmaWitness {
        C_y_hid_randomness: c_y_hid_randomness,
        hidden_evals: y_hid_per_poly.clone(),
        C_evals_randomness: rho_eval,
    };
    let com_y_eval_hom = shplonked_sigma::FirstTupleHom::<E> {
        hom1: com_y_hom,
        hom2: eval_point_commit_hom,
        _group: std::marker::PhantomData,
    };
    // 使用调用方提供的 homomorphism `φ`，使 sigma proof 证明 `φ(y_hid) = phi_y`，
    // 而不是仅证明求和关系。
    let sum_hom = shplonked_sigma::EvalHomLifted::<E::ScalarField, H> { hom: hom.clone() };
    let full_hom = shplonked_sigma::ShplonkedSigmaHomWithEval::<E, H> {
        hom1: com_y_eval_hom,
        hom2: sum_hom,
    };
    let statement_proj = TupleCodomainShape(
        TupleCodomainShape(
            CodomainShape(com_y_hid.into()),
            CodomainShape(C_eval_hid_proj),
        ),
        phi_y,
    );
    let (sigma_protocol_proof, sigma_statement) = full_hom
        .prove(&witness, statement_proj, SHPLONKED_SIGMA_DST, rng)
        .expect("full_hom.prove");
    let sigma_proof =
        sigma_protocol_proof.change_lifetime::<shplonked_sigma::ShplonkedSigmaHom<'static, E>>();

    // `π_2` 来自 `PCS.Open`：`pi_2` 是 quotient commitment，`pi_2_extra` 是 hiding compensation。

    let proof = ShplonkedBatchProofProjective {
        pi_1,
        pi_2: (opening.pi_1.0, opening.pi_2),
        sigma_proof,
        sigma_proof_statement: sigma_statement,
    };
    ShplonkedBatchOpeningProjective {
        evals: y_rev_per_poly,
        proof,
    }
}

/// spec 中的 generalized batch verify：
/// `PCS.BatchVerify(vk, {S_i}, φ, {C_i}; { y_i^rev }_i, φ(y), π) -> {0,1}`。
/// commitments `C_i` 可用 MSM 表示传入，verify 时会展开进同一个 equation。
/// TODO: 该方法可能应该直接进入 trait。
#[allow(non_snake_case)]
pub fn batch_verify_generalized<
    E: Pairing,
    R: RngCore + CryptoRng,
    H: HomTrait<
            Domain = Vec<Vec<E::ScalarField>>,
            Codomain = E::ScalarField,
            CodomainNormalized = E::ScalarField,
        > + Clone,
>(
    srs: &Srs<E>,
    sets: &[EvaluationSet<E::ScalarField>],
    hom: &H,
    commitment_msms: &[MsmInput<E::G1Affine, E::ScalarField>],
    y_rev: &[Vec<E::ScalarField>],
    phi_y: E::ScalarField,
    proof: &ShplonkedBatchProof<E>,
    trs: &mut merlin::Transcript,
    rng: &mut R,
) -> anyhow::Result<()> {
    let (g1_terms, g2_terms) = batch_pairing_for_verify_generalized(
        srs,
        sets,
        hom,
        commitment_msms,
        y_rev,
        phi_y,
        proof,
        trs,
        rng,
    )?;
    let check = E::multi_pairing(g1_terms, g2_terms);
    anyhow::ensure!(PairingOutput::<E>::ZERO == check);
    Ok(())
}

/// 返回 pairing check 需要的 `(g1_terms, g2_terms)`，便于调用方与其他 pairing checks 合并。
/// 该函数只生成当前 proof 的局部 pairing 输入，不会自动验证上层 transcript 或 session 一致性。
#[allow(non_snake_case)]
pub fn batch_pairing_for_verify_generalized<
    E: Pairing,
    R: RngCore + CryptoRng,
    H: HomTrait<
            Domain = Vec<Vec<E::ScalarField>>,
            Codomain = E::ScalarField,
            CodomainNormalized = E::ScalarField,
        > + Clone,
>(
    srs: &Srs<E>,
    sets: &[EvaluationSet<E::ScalarField>],
    hom: &H,
    commitment_msms: &[MsmInput<E::G1Affine, E::ScalarField>],
    y_rev: &[Vec<E::ScalarField>],
    phi_y: E::ScalarField,
    proof: &ShplonkedBatchProof<E>,
    trs: &mut merlin::Transcript,
    rng: &mut R,
) -> anyhow::Result<(Vec<E::G1Affine>, Vec<E::G2Affine>)> {
    #[cfg(feature = "range_proof_timing_multivariate")]
    let mut cumulative = Duration::ZERO;
    #[cfg(feature = "range_proof_timing_multivariate")]
    let mut print_cumulative = |name: &str, duration: Duration| {
        cumulative += duration;
        println!(
            "  {:>10.2} ms  ({:>10.2} ms cum.)  [batch_pairing] {}",
            duration.as_secs_f64() * 1000.0,
            cumulative.as_secs_f64() * 1000.0,
            name
        );
    };

    let ShplonkedBatchProof {
        pi_1,
        pi_2: (pi_2_W_prime, pi_2_Y),
        sigma_proof,
        sigma_proof_statement,
    } = proof;
    anyhow::ensure!(
        phi_y == sigma_proof_statement.1,
        "φ(y) does not match proof"
    );

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let (com_y_hid, c_eval_hid) = (
        &sigma_proof_statement.0 .0 .0,
        &sigma_proof_statement.0 .1 .0,
    );
    append_batch_statement_to_transcript::<E>(trs, sets, y_rev, phi_y, com_y_hid);
    let c: E::ScalarField = trs.challenge_scalar();
    trs.append_point(pi_1);
    let x: E::ScalarField = trs.challenge_scalar();
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("transcript + challenges (c, x)", start.elapsed());

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let n = sets.len();
    anyhow::ensure!(
        commitment_msms.len() == n,
        "commitment count must match evaluation set count"
    );
    for set in sets.iter() {
        anyhow::ensure!(!set.is_empty(), "all evaluation sets S_i must be nonempty");
    }

    // 使用 `h` 做 SRS indexing 前，先用 `sets` 验证 proof 中 `hidden_evals` 的维度。
    // 否则恶意 proof 可设置巨大的 hidden_evals，导致 `srs.taus_1[..h]` panic。
    let expected_h: usize = sets.iter().map(|s| s.hid.len()).sum();
    anyhow::ensure!(
        sigma_proof.z.hidden_evals.len() == n,
        "hidden_evals must have one vector per evaluation set"
    );
    for (j, evals) in sigma_proof.z.hidden_evals.iter().enumerate() {
        anyhow::ensure!(
            evals.len() == sets[j].hid.len(),
            "hidden_evals length for set {} must match set hid length",
            j
        );
    }
    anyhow::ensure!(
        expected_h <= srs.taus_1.len(),
        "SRS has insufficient tau_1 powers for hidden evaluations"
    );
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("validations", start.elapsed());

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let s_union = union_of_evaluation_sets(sets);
    let z_S = zero_poly_S(&s_union);
    let s_per_poly: Vec<Vec<E::ScalarField>> = sets
        .iter()
        .map(|set| set.all_points().cloned().collect())
        .collect();
    let c_powers = powers(c, n);
    let (z_S_val, weights) = compute_weights::<E>(&z_S, &s_per_poly, x, &c_powers);
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative(
        "z_S, weights (union, zero_poly, compute_weights)",
        start.elapsed(),
    );

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let merged = merge_msm_inputs_with_scales(&commitment_msms, &weights)?;

    let msm_pi1 = MsmInput::new(vec![*pi_1], vec![-z_S_val]).expect("MSM pi_1");
    let merged_minus_pi1 = merge_msm_inputs_with_scales(&[merged, msm_pi1], &[
        E::ScalarField::ONE,
        E::ScalarField::ONE,
    ])?;
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("merge MSMs (merged, merged_minus_pi1)", start.elapsed());

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let h: usize = sigma_proof
        .z
        .hidden_evals
        .iter()
        .map(|v: &Vec<E::ScalarField>| v.len())
        .sum();
    let com_y_hom = shplonked_sigma::com_y_hom(&srs.taus_1[..h], srs.xi_1);
    // 每个 polynomial 一个 weight。Lagrange at x 通过 cached basis polynomials 计算（Horner）。
    let (canonical, lagrange_cache) = build_lagrange_cache(&s_per_poly);
    let lagrange_at_x: Vec<Vec<E::ScalarField>> = (0..n)
        .map(|j| {
            let bases = lagrange_cache[canonical[j]].as_ref().unwrap();
            let n_rev = sets[j].rev.len();
            (0..sets[j].hid.len())
                .map(|i| bases[n_rev + i].evaluate(&x))
                .collect()
        })
        .collect();
    let g_rev_at_x = compute_g_rev::<E>(n, sets, &weights, &canonical, &lagrange_cache, x, y_rev);
    let eval_point_commit_hom = shplonked_sigma::EvalPointCommitHom::new(
        srs.taus_1[0],
        srs.xi_1,
        weights.clone(),
        lagrange_at_x,
    );
    let first_tuple_hom = shplonked_sigma::FirstTupleHom::<E> {
        hom1: com_y_hom,
        hom2: eval_point_commit_hom,
        _group: std::marker::PhantomData,
    };
    // 使用与 prover 相同的 `φ`，确保 Fiat-Shamir challenge `c_sigma` 匹配。
    let sum_hom = shplonked_sigma::EvalHomLifted::<E::ScalarField, H> { hom: hom.clone() };
    let full_hom = shplonked_sigma::ShplonkedSigmaHomWithEval::<E, H> {
        hom1: first_tuple_hom,
        hom2: sum_hom,
    };
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative(
        "lagrange + hom (build_lagrange_cache, com_y, eval_point_commit, full_hom)",
        start.elapsed(),
    );

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let statement_curve_for_merge =
        TupleCodomainShape(CodomainShape(*com_y_hid), CodomainShape(*c_eval_hid));

    let prover_commitment = sigma_proof
        .prover_commitment()
        .expect("batch verify: expected commitment");
    let c_sigma = full_hom.fiat_shamir_challenge_for_sigma_protocol(
        SHPLONKED_SIGMA_DST,
        sigma_proof_statement,
        prover_commitment,
    );

    let r_sum_ys = prover_commitment.1;
    full_hom
        .hom2
        .verify_with_challenge(&phi_y, &r_sum_ys, c_sigma, &sigma_proof.z, rng)?;
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("c_sigma + verify_with_challenge", start.elapsed());

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let hom1_msm_terms = full_hom.hom1.msm_terms_for_verify_with_challenge(
        &statement_curve_for_merge,
        &prover_commitment.0,
        &sigma_proof.z,
        c_sigma,
    )?;
    let hom1_merged = msm::merge_msm_inputs(&hom1_msm_terms, rng)?;
    // batch pairing check 使用 `C_eval = C_eval_hid + g_rev*tau_0`。
    let c_eval = (c_eval_hid.into_group() + srs.taus_1[0].into_group() * g_rev_at_x).into_affine();
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("hom1_msm_terms + hom1_merged + c_eval", start.elapsed());

    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    // Spec Step 4: 来自 `π_PoK` 的 deferred G1 MSM；Step 5a:
    // `C_f = sum_i c^{i-1} Z_{S\S_i}(x)*C_i - Z_S(x)*pi_1 - C_eval + c^n*C_PoK`。
    // 将 `C_f` 合成一个 MSM：`merged_minus_pi1`（scale 1）、
    // `-c_eval`（scale 1）和 `hom1_merged`（scale `c^n`）。
    let c_n = (0..n).fold(E::ScalarField::ONE, |acc, _| acc * c);
    let msm_minus_c_eval =
        MsmInput::new(vec![c_eval], vec![-E::ScalarField::ONE]).expect("MSM -c_eval");
    let c_f_msm =
        merge_msm_inputs_with_scales(&[merged_minus_pi1, msm_minus_c_eval, hom1_merged], &[
            E::ScalarField::ONE,
            E::ScalarField::ONE,
            c_n,
        ])?;
    let C_f = E::G1::msm(c_f_msm.bases(), c_f_msm.scalars()).expect("batch verify: C_f MSM");
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("C_f (single merged MSM)", start.elapsed());

    // Step 5b: `PCS.Verify(vk, x, C_f, 0, π_2)`，也就是在 `(x, 0)` 处验证 opening。
    #[cfg(feature = "range_proof_timing_multivariate")]
    let start = Instant::now();
    let g1_terms = E::G1::normalize_batch(&[C_f, -pi_2_W_prime.into_group(), -pi_2_Y.into_group()]); // TODO: 若消除符号处理，可能只需一次 normalization。
    let g2_terms = vec![
        srs.g_2,
        (srs.tau_2.into_group() - srs.g_2.into_group() * x).into_affine(),
        srs.xi_2,
    ];
    #[cfg(feature = "range_proof_timing_multivariate")]
    print_cumulative("normalize_batch + g2_terms", start.elapsed());
    Ok((g1_terms, g2_terms))
}

// ---------------------------------------------------------------------------
// `PolynomialCommitmentScheme` trait 实现（univariate, single point）
// ---------------------------------------------------------------------------

/// 单个 univariate polynomial 的 commitment（一个 G1 element）。
#[derive(Clone, Debug, PartialEq, Eq, CanonicalSerialize, CanonicalDeserialize)]
pub struct ShplonkedCommitment<E: Pairing>(pub E::G1);

/// verifier 输入：MSM representation，便于 verify 时合并进一个大 MSM。
pub type ShplonkedVerifierCommitment<E> =
    MsmInput<<E as Pairing>::G1Affine, <E as Pairing>::ScalarField>;

impl<E: Pairing> From<ShplonkedCommitment<E>> for ShplonkedVerifierCommitment<E> {
    fn from(com: ShplonkedCommitment<E>) -> Self {
        MsmInput::new(vec![com.0.into_affine()], vec![E::ScalarField::ONE])
            .expect("single base and scalar")
    }
}

impl<E> PolynomialCommitmentScheme for Shplonked<E>
where
    E: Pairing,
{
    type Commitment = ShplonkedCommitment<E>;
    type CommitmentKey = Srs<E>;
    type CommitmentNormalised = ShplonkedVerifierCommitment<E>;
    type OpeningProof = ShplonkedBatchProof<E>;
    type OpeningProofProjective = ShplonkedBatchProofProjective<E>;
    type Polynomial = DensePolynomial<E::ScalarField>;
    type VerificationKey = Srs<E>;
    // 这不理想，但验证 sigma protocol proof 需要使用 SRS 的一部分。
    type WitnessField = E::ScalarField;

    fn setup<R: rand_core::RngCore + rand_core::CryptoRng>(
        degree_bounds: Vec<usize>,
        rng: &mut R,
    ) -> (Self::CommitmentKey, Self::VerificationKey) {
        // 至少需要 5 个 tau powers：`π_2` 使用 `[1]_1`、`[tau]_1`；
        // `q` 与 quotient 的 commitments 需要 `degree+1`（例如 degree 4 -> 5）。
        let m = degree_bounds
            .iter()
            .map(|&d| d + 1)
            .max()
            .unwrap_or(1)
            .next_power_of_two()
            .max(8); // 5 rounded up to next power of 2
        let trapdoor = Trapdoor::<E>::rand(rng);
        let (vk_extra, ck) = univariate_hiding_kzg::setup_extra(
            m,
            SrsType::PowersOfTau,
            GroupGenerators::default(),
            trapdoor,
        );
        let taus_1 = match &ck.msm_basis {
            SrsBasis::PowersOfTau { tau_powers } => tau_powers.clone(),
            SrsBasis::Lagrange { .. } => panic!("Shplonked PCS requires PowersOfTau SRS"),
        };
        let srs = Srs {
            taus_1,
            xi_1: ck.xi_1,
            g_2: vk_extra.vk.group_generators.g2,
            tau_2: vk_extra.vk.tau_2,
            xi_2: vk_extra.vk.xi_2,
        };
        (srs.clone(), srs)
    }

    fn commit(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        r: Option<Self::WitnessField>,
    ) -> Self::Commitment {
        let r = r.expect("Shplonked::commit requires commitment randomness");
        let hom = univariate_hiding_kzg::CommitmentHomomorphism::<E> {
            msm_basis: &ck.taus_1,
            xi_1: ck.xi_1,
        };
        let comm = hom
            .apply(&univariate_hiding_kzg::Witness {
                hiding_randomness: Scalar(r),
                values: Scalar::vec_from_inner(poly.coeffs.clone()),
            })
            .expect("Shplonked commit")
            .0;
        ShplonkedCommitment(comm)
    }

    fn open<R: RngCore + CryptoRng>(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        challenge: Vec<Self::WitnessField>,
        r: Option<Self::WitnessField>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective {
        let r = r.expect("Shplonked::open requires commitment randomness");
        let point = challenge
            .first()
            .copied()
            .expect("Shplonked univariate open requires one challenge point");
        let sets = vec![EvaluationSet {
            rev: vec![],
            hid: vec![point],
        }];
        let polys = vec![poly];
        let rho_i = vec![r];
        let opening = batch_open_generalized::<E, R, SumEvalHom<E::ScalarField>>(
            ck,
            &sets,
            &polys,
            &rho_i,
            &SumEvalHom::<E::ScalarField>::default(),
            trs,
            rng,
        );
        opening.proof
    }

    fn batch_open<R: RngCore + CryptoRng>(
        ck: Self::CommitmentKey,
        polys: Vec<Self::Polynomial>,
        challenge: Vec<Self::WitnessField>,
        rs: Option<Vec<Self::WitnessField>>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective {
        let rs = rs.expect("Shplonked::batch_open requires randomness per polynomial");
        let point = challenge
            .first()
            .copied()
            .expect("Shplonked univariate requires one challenge point");
        let eval_points: Vec<E::ScalarField> = (0..polys.len()).map(|_| point).collect();
        let sets: Vec<EvaluationSet<E::ScalarField>> = eval_points
            .iter()
            .map(|&z| EvaluationSet {
                rev: vec![],
                hid: vec![z],
            })
            .collect();
        let opening = batch_open_generalized::<E, R, SumEvalHom<E::ScalarField>>(
            &ck,
            &sets,
            &polys,
            &rs,
            &SumEvalHom::<E::ScalarField>::default(),
            trs,
            rng,
        );
        opening.proof
    }

    fn verify(
        vk: &Self::VerificationKey,
        com: impl Into<Self::CommitmentNormalised>,
        challenge: Vec<Self::WitnessField>,
        eval: Self::WitnessField,
        proof: Self::OpeningProof,
        trs: &mut merlin::Transcript,
        _batch: bool,
    ) -> anyhow::Result<()> {
        let point = challenge
            .first()
            .copied()
            .ok_or_else(|| anyhow::anyhow!("Shplonked verify: expected one challenge point"))?;
        let phi_y: E::ScalarField = proof.sigma_proof_statement.1;
        anyhow::ensure!(eval == phi_y, "claimed eval does not match opening proof");
        let mut rng = rand::thread_rng();
        let sets = vec![EvaluationSet {
            rev: vec![],
            hid: vec![point],
        }];
        let y_rev: Vec<Vec<E::ScalarField>> = sets.iter().map(|_| vec![]).collect();
        batch_verify_generalized::<E, _, SumEvalHom<E::ScalarField>>(
            vk,
            &sets,
            &SumEvalHom::<E::ScalarField>::default(),
            &[com.into()],
            &y_rev,
            eval,
            &proof,
            trs,
            &mut rng,
        )
    }

    fn random_witness<R: rand_core::RngCore + rand_core::CryptoRng>(
        rng: &mut R,
    ) -> Self::WitnessField {
        sample_field_element::<E::ScalarField, _>(rng)
    }

    fn polynomial_from_vec(vec: Vec<Self::WitnessField>) -> Self::Polynomial {
        DensePolynomial::from_coefficients_vec(vec)
    }

    fn evaluate_point(
        poly: &Self::Polynomial,
        point: &Vec<Self::WitnessField>,
    ) -> Self::WitnessField {
        let x = point
            .first()
            .copied()
            .expect("univariate point must have one element");
        poly.evaluate(&x)
    }

    fn scheme_name() -> &'static [u8] {
        b"Shplonked"
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::arkworks::random::sample_field_element;
    use ark_bn254::{Bn254, Fr};
    use ark_poly::Polynomial;
    use rand_core::OsRng;

    /// 最小 batch open/verify：两个 polynomials，每个 set 含一个或两个 hidden points。
    #[test]
    fn test_batch_open_verify_generalized_single_point_per_poly() {
        let mut rng = OsRng;
        let (srs, _vk) = Shplonked::<Bn254>::setup(vec![4, 4], &mut rng);

        let polys: Vec<DensePolynomial<Fr>> = vec![
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
        ];
        // 第一个 set 是单点；第二个 set 是两个点，避免只覆盖 singleton sets。
        let p0 = sample_field_element(&mut rng);
        let p10 = sample_field_element(&mut rng);
        let p11 = sample_field_element(&mut rng);
        let sets: Vec<EvaluationSet<Fr>> = vec![
            EvaluationSet {
                rev: vec![],
                hid: vec![p0],
            },
            EvaluationSet {
                rev: vec![],
                hid: vec![p10, p11],
            },
        ];
        let rho_i: Vec<Fr> = (0..polys.len())
            .map(|_| sample_field_element(&mut rng))
            .collect();

        let mut trs = merlin::Transcript::new(b"shplonked_test");
        let opening = batch_open_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &polys,
            &rho_i,
            &SumEvalHom::<Fr>::default(),
            &mut trs,
            &mut rng,
        );
        let opening: ShplonkedBatchOpening<Bn254> = opening.into();
        assert!(opening.get_evals().iter().all(|v| v.is_empty()));
        let expected_phi =
            polys[0].evaluate(&p0) + polys[1].evaluate(&p10) + polys[1].evaluate(&p11);
        assert_eq!(opening.get_phi_eval(), expected_phi);

        let commitments: Vec<ark_bn254::G1Projective> = polys
            .iter()
            .zip(rho_i.iter())
            .map(|(p, &r)| Shplonked::<Bn254>::commit(&srs, p.clone(), Some(r)).0)
            .collect();
        let commitment_msms: Vec<MsmInput<ark_bn254::G1Affine, Fr>> = commitments
            .iter()
            .map(|c| MsmInput::new(vec![c.into_affine()], vec![Fr::ONE]).expect("msm"))
            .collect();

        let mut trs_v = merlin::Transcript::new(b"shplonked_test");
        let ok = batch_verify_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &SumEvalHom::<Fr>::default(),
            &commitment_msms,
            opening.get_evals(),
            opening.get_phi_eval(),
            &opening.proof,
            &mut trs_v,
            &mut rng,
        );
        assert!(ok.is_ok(), "batch verify: {:?}", ok.err());
    }

    /// 通用 batch open/verify 测试：更多 polynomials、每个 set 多个 hidden points，
    /// 且 set size 不同（全部为 hidden points）。
    #[test]
    fn test_batch_open_verify_generalized_multi_point_per_poly() {
        let mut rng = OsRng;
        let (srs, _vk) = Shplonked::<Bn254>::setup(vec![8, 8, 8, 8], &mut rng);

        // 四个 degree 不同的 polynomials。
        let polys: Vec<DensePolynomial<Fr>> = vec![
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
        ];

        // evaluation sets 全部为 hidden，但每个 polynomial 分别有 1、2、3、2 个 points。
        let sets: Vec<EvaluationSet<Fr>> = vec![
            EvaluationSet {
                rev: vec![],
                hid: vec![sample_field_element(&mut rng)],
            },
            EvaluationSet {
                rev: vec![],
                hid: vec![
                    sample_field_element(&mut rng),
                    sample_field_element(&mut rng),
                ],
            },
            EvaluationSet {
                rev: vec![],
                hid: vec![
                    sample_field_element(&mut rng),
                    sample_field_element(&mut rng),
                    sample_field_element(&mut rng),
                ],
            },
            EvaluationSet {
                rev: vec![],
                hid: vec![
                    sample_field_element(&mut rng),
                    sample_field_element(&mut rng),
                ],
            },
        ];

        let rho_i: Vec<Fr> = (0..polys.len())
            .map(|_| sample_field_element(&mut rng))
            .collect();

        let mut trs = merlin::Transcript::new(b"shplonked_multi_point_test");
        let opening = batch_open_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &polys,
            &rho_i,
            &SumEvalHom::<Fr>::default(),
            &mut trs,
            &mut rng,
        );
        let opening: ShplonkedBatchOpening<Bn254> = opening.into();

        assert!(opening.get_evals().iter().all(|v| v.is_empty()));

        // `SumEvalHom`: `φ(y)` 等于所有 hidden evals 的和。
        let expected_phi_y: Fr = sets
            .iter()
            .zip(polys.iter())
            .map(|(set, poly)| set.hid.iter().map(|p| poly.evaluate(p)).sum::<Fr>())
            .sum();
        assert_eq!(
            opening.get_phi_eval(),
            expected_phi_y,
            "φ(y) = sum of hidden evals"
        );

        let commitments: Vec<ark_bn254::G1Projective> = polys
            .iter()
            .zip(rho_i.iter())
            .map(|(p, &r)| Shplonked::<Bn254>::commit(&srs, p.clone(), Some(r)).0)
            .collect();
        let commitment_msms: Vec<MsmInput<ark_bn254::G1Affine, Fr>> = commitments
            .iter()
            .map(|c| MsmInput::new(vec![c.into_affine()], vec![Fr::ONE]).expect("msm"))
            .collect();

        let mut trs_v = merlin::Transcript::new(b"shplonked_multi_point_test");
        let ok = batch_verify_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &SumEvalHom::<Fr>::default(),
            &commitment_msms,
            opening.get_evals(),
            opening.get_phi_eval(),
            &opening.proof,
            &mut trs_v,
            &mut rng,
        );
        assert!(ok.is_ok(), "batch verify: {:?}", ok.err());
    }

    /// mixed revealed/hidden evaluation sets 的 batch open/verify；`C_eval` 使用全部 evals。
    #[test]
    fn test_batch_open_verify_generalized_mixed_rev_hid() {
        let mut rng = OsRng;
        let (srs, _vk) = Shplonked::<Bn254>::setup(vec![8, 8, 8, 8], &mut rng);

        let polys: Vec<DensePolynomial<Fr>> = vec![
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
            DensePolynomial::from_coefficients_vec(vec![
                sample_field_element(&mut rng),
                sample_field_element(&mut rng),
            ]),
        ];

        let p00 = sample_field_element(&mut rng);
        let p01 = sample_field_element(&mut rng);
        let p02 = sample_field_element(&mut rng);
        let p10 = sample_field_element(&mut rng);
        let p11 = sample_field_element(&mut rng);
        let p20 = sample_field_element(&mut rng);
        let p21 = sample_field_element(&mut rng);
        let p22 = sample_field_element(&mut rng);
        let p30 = sample_field_element(&mut rng);
        let p31 = sample_field_element(&mut rng);

        let sets: Vec<EvaluationSet<Fr>> = vec![
            EvaluationSet {
                rev: vec![p00, p01],
                hid: vec![p02],
            },
            EvaluationSet {
                rev: vec![],
                hid: vec![p10, p11],
            },
            EvaluationSet {
                rev: vec![p20],
                hid: vec![p21, p22],
            },
            EvaluationSet {
                rev: vec![p30, p31],
                hid: vec![],
            },
        ];

        let rho_i: Vec<Fr> = (0..polys.len())
            .map(|_| sample_field_element(&mut rng))
            .collect();

        let mut trs = merlin::Transcript::new(b"shplonked_mixed_rev_hid_test");
        let opening = batch_open_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &polys,
            &rho_i,
            &SumEvalHom::<Fr>::default(),
            &mut trs,
            &mut rng,
        );
        let opening: ShplonkedBatchOpening<Bn254> = opening.into();

        let expected_y_rev: Vec<Vec<Fr>> = sets
            .iter()
            .zip(polys.iter())
            .map(|(set, poly)| set.rev.iter().map(|p| poly.evaluate(p)).collect())
            .collect();
        assert_eq!(opening.get_evals(), &expected_y_rev[..]);

        let expected_phi_y: Fr = polys[0].evaluate(&p02)
            + polys[1].evaluate(&p10)
            + polys[1].evaluate(&p11)
            + polys[2].evaluate(&p21)
            + polys[2].evaluate(&p22);
        assert_eq!(opening.get_phi_eval(), expected_phi_y);

        let commitments: Vec<ark_bn254::G1Projective> = polys
            .iter()
            .zip(rho_i.iter())
            .map(|(p, &r)| Shplonked::<Bn254>::commit(&srs, p.clone(), Some(r)).0)
            .collect();
        let commitment_msms: Vec<MsmInput<ark_bn254::G1Affine, Fr>> = commitments
            .iter()
            .map(|c| MsmInput::new(vec![c.into_affine()], vec![Fr::ONE]).expect("msm"))
            .collect();

        let mut trs_v = merlin::Transcript::new(b"shplonked_mixed_rev_hid_test");
        let ok = batch_verify_generalized::<Bn254, _, _>(
            &srs,
            &sets,
            &SumEvalHom::<Fr>::default(),
            &commitment_msms,
            opening.get_evals(),
            opening.get_phi_eval(),
            &opening.proof,
            &mut trs_v,
            &mut rng,
        );
        assert!(
            ok.is_ok(),
            "batch verify with mixed rev/hid: {:?}",
            ok.err()
        );
    }
}
