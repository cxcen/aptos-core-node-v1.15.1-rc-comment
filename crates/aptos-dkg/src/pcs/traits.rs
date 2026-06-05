// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PCS trait 抽象 KZG、hiding KZG、SHPLONKed 和 Zeromorph 等 polynomial commitment
//! scheme 的 commit/open/verify 边界。该模块只维护类型级接口和测试 helper，不保存线上状态。
//! 调用方必须保证 commitment key、verification key、degree bound、evaluation point、
//! Fiat-Shamir transcript 和 public parameters 属于同一协议实例。

// 部分接口参考 https://www.ietf.org/archive/id/draft-zkproof-polycommit-00.html。
// TODO: 该 trait 仍处于演进中，当前签名偏向本 crate 的证明组合需求。

use crate::fiat_shamir::PolynomialCommitmentScheme as _;
use rand_core::{CryptoRng, RngCore};
use std::fmt::Debug;

pub trait PolynomialCommitmentScheme {
    type CommitmentKey: Clone;
    type VerificationKey: Clone;
    type Polynomial: Clone;
    type WitnessField: Copy + From<u64> + Debug + Eq; // polynomial domain 表示为 `Vec<WitnessField>`。
                                                      // 小域场景可能需要增加 ChallengeField 并定义从 WitnessField 的转换。
    /// prover 生成的 commitment，例如一个 group element。
    type Commitment: Clone + Into<Self::CommitmentNormalised>;
    /// verifier 接受的 commitment 表示，例如可合并进单个 MSM 的 `MsmInput`。
    type CommitmentNormalised: Clone;
    type OpeningProofProjective: Clone + Into<Self::OpeningProof>;
    type OpeningProof: Clone;

    fn setup<R: RngCore + CryptoRng>(
        // security_bits: usize, // 是否应改成 Option<usize> 需要后续设计。
        degree_bounds: Vec<usize>,
        rng: &mut R,
    ) -> (Self::CommitmentKey, Self::VerificationKey);

    fn commit(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        r: Option<Self::WitnessField>,
    ) -> Self::Commitment;

    fn open<R: RngCore + CryptoRng>(
        ck: &Self::CommitmentKey,
        poly: Self::Polynomial,
        // com: Self::Commitment,
        //com_state: CommitmentState,
        challenge: Vec<Self::WitnessField>,
        // 未来可能把 `eval` 放入参数，避免重复计算。
        r: Option<Self::WitnessField>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective;

    fn batch_open<R: RngCore + CryptoRng>(
        ck: Self::CommitmentKey,
        polys: Vec<Self::Polynomial>,
        //   coms: Vec<Commitment>,
        challenge: Vec<Self::WitnessField>,
        rs: Option<Vec<Self::WitnessField>>,
        rng: &mut R,
        trs: &mut merlin::Transcript,
    ) -> Self::OpeningProofProjective;

    fn verify(
        vk: &Self::VerificationKey,
        com: impl Into<Self::CommitmentNormalised>,
        challenge: Vec<Self::WitnessField>,
        eval: Self::WitnessField,
        proof: Self::OpeningProof,
        trs: &mut merlin::Transcript,
        batch: bool,
    ) -> anyhow::Result<()>;

    fn random_witness<R: RngCore + CryptoRng>(rng: &mut R) -> Self::WitnessField;

    fn polynomial_from_vec(vec: Vec<Self::WitnessField>) -> Self::Polynomial;

    fn evaluate_point(
        poly: &Self::Polynomial,
        point: &Vec<Self::WitnessField>,
    ) -> Self::WitnessField;

    fn scheme_name() -> &'static [u8];

    /// single open/verify 使用的 transcript domain separator。
    /// `verify(..., batch: false)` 时 prover 与 verifier 必须使用相同 DST，才能从 proof
    /// 和 statement 重建相同的 Fiat-Shamir challenge。
    fn transcript_dst_for_single_open() -> &'static [u8] {
        b"pcs_single_open_test"
    }

    /// batch open/verify 使用的 transcript domain separator。
    fn transcript_dst_for_batch_open() -> &'static [u8] {
        b"pcs_batch_open_test"
    }
}

/// 生成一个随机 polynomial，系数数量为 `len`，每个值可选限制到 `ell` bit。
///
/// - `len` 控制生成 polynomial 的值数量。
/// - `ell`: `Some(ell)` 时每个值只取 `ell` bit，通常不应超过 64；`None` 时通过
///   `random_witness` 采样完整 witness field 元素。
pub fn random_poly<PCS: PolynomialCommitmentScheme, R: RngCore + CryptoRng>(
    rng: &mut R,
    len: u32, // 限制为 u32 是为了避免大多数 commitment scheme 上不现实的规模。
    ell: Option<u8>,
) -> PCS::Polynomial {
    let coeffs: Vec<PCS::WitnessField> = (0..len)
        .map(|_| match ell {
            None => PCS::random_witness(rng),
            Some(ell_bits) => {
                let val = rng.next_u64() >> (64 - ell_bits);
                PCS::WitnessField::from(val)
            },
        })
        .collect();

    PCS::polynomial_from_vec(coeffs)
}

/// 在 FF^n 中生成随机 evaluation point。
///
/// 这对应 polynomial opening 的 evaluation point；`num_vars` 通常应等于 polynomial
/// 长度的 log2。调用方必须确保该维度与具体 PCS 的输入约束一致。
pub fn random_point<CS: PolynomialCommitmentScheme, R: RngCore + CryptoRng>(
    rng: &mut R,
    num_vars: u32, // 如果 point 位于 `FF^n`，这里就是 `n`。
) -> Vec<CS::WitnessField> {
    (0..num_vars).map(|_| CS::random_witness(rng)).collect()
}

/// 从带给定 DST 的新 transcript 中返回第一个 Fiat-Shamir challenge。
///
/// **仅用于测试和 batch 测试。**真实协议中的 verifier challenge 依赖 prover 的第一条消息
/// 以及其他 transcript 内容，而不只依赖 DST。该 helper 只提供确定性 scalar，不能模拟完整
/// Fiat-Shamir transcript 绑定。
pub fn first_transcript_challenge<F: ark_ff::PrimeField>(dst: &[u8]) -> F {
    let mut t = merlin::Transcript::new(dst);
    t.challenge_scalar()
}
