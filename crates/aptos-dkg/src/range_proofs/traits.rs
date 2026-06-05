// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! batched range proof 的 trait 边界。调用方必须保证 public statement、commitment、
//! `n`、`ell`、PCS/KZG public parameters 和 Fiat-Shamir transcript 都来自同一协议实例。
//! `verify` 只检查承诺值满足局部 range proof 关系，不会自动证明输入来自正确 player、
//! 权重配置或 DKG session。

use crate::{fiat_shamir::SerializeForFiatShamirTranscript, pcs::univariate_hiding_kzg};
use aptos_crypto::arkworks::{random::UniformRand, GroupGenerators};
use ark_ec::pairing::{Pairing, PairingOutput};
use ark_ff::AdditiveGroup;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand::{CryptoRng, RngCore};
use std::fmt::Debug;

// TODO: 是否拆成 `BatchedRangeProof` 与 `PairingBatchedRangeProof: BatchedRangeProof`，
// 或者暂时只保留 Pairing 版本，需要后续决定。
pub trait BatchedRangeProof<E: Pairing>: Clone + CanonicalSerialize + CanonicalDeserialize {
    type PublicStatement: CanonicalSerialize; // 经常写入 Fiat-Shamir transcript，因此需要可序列化。
    type ProverKey: CanonicalSerialize + CanonicalDeserialize + Eq + Debug;
    type VerificationKey: CanonicalSerialize
        + CanonicalDeserialize
        + Eq
        + Debug
        + Clone
        + SerializeForFiatShamirTranscript; // verifier key 经常写入 Fiat-Shamir transcript。
    type Input: From<u64>; // 用于 `range_proof_random_instance()` 生成指定 bit size 的输入 chunk。
    type Commitment: Clone + Into<Self::CommitmentNormalised>;
    type CommitmentNormalised: Clone;
    type CommitmentRandomness: UniformRand;
    type CommitmentKey;
    type ProofProjective: Into<Self>; // TODO: 可考虑暴露 projective 元素并由 affine 化结果构造 `Self`。

    const DST: &[u8];

    fn commitment_key_from_prover_key(pk: &Self::ProverKey) -> Self::CommitmentKey;

    /// 生成 batched range proof 使用的 prover key 与 verifier key。
    /// `max_ell`、`vk_hkzg` 和 `ck_S` 必须与后续 proof 的 PCS/KZG public parameters 匹配。
    #[allow(non_snake_case)]
    fn setup(
        max_ell: usize,
        vk_hkzg: univariate_hiding_kzg::VerificationKey<E>,
        ck_S: univariate_hiding_kzg::CommitmentKey<E>,
    ) -> (Self::ProverKey, Self::VerificationKey);

    /// 为测试生成 prover key 与 verifier key。
    /// 该接口可使用临时生成的 group generator，不应被视为生产 public parameters。
    fn setup_for_testing<R: RngCore + CryptoRng>(
        max_n: usize,
        max_ell: usize,
        group_generators: GroupGenerators<E>,
        rng: &mut R,
    ) -> (Self::ProverKey, Self::VerificationKey);

    fn commit<R: RngCore + CryptoRng>(
        ck: &Self::CommitmentKey,
        values: &[Self::Input],
        rng: &mut R,
    ) -> (Self::Commitment, Self::CommitmentRandomness) {
        let r = Self::CommitmentRandomness::rand(rng);
        let comm = Self::commit_with_randomness(ck, values, &r);
        (comm, r)
    }

    fn commit_with_randomness(
        ck: &Self::CommitmentKey,
        values: &[Self::Input],
        r: &Self::CommitmentRandomness,
    ) -> Self::Commitment;

    fn prove<R: RngCore + CryptoRng>(
        pk: &Self::ProverKey,
        values: &[Self::Input],
        ell: usize,
        comm: &Self::CommitmentNormalised,
        r: &Self::CommitmentRandomness,
        rng: &mut R,
    ) -> Self::ProofProjective;

    fn verify<R: RngCore + CryptoRng>(
        &self,
        vk: &Self::VerificationKey,
        n: usize,
        ell: usize,
        comm: &Self::CommitmentNormalised,
        rng: &mut R,
    ) -> anyhow::Result<()> {
        let (g1_terms, g2_terms) = self.pairing_for_verify(vk, n, ell, comm, rng)?;
        let check = E::multi_pairing(g1_terms, g2_terms);
        anyhow::ensure!(PairingOutput::<E>::ZERO == check);

        Ok(())
    }

    fn pairing_for_verify<R: RngCore + CryptoRng>(
        &self,
        vk: &Self::VerificationKey,
        n: usize,
        ell: usize,
        comm: &Self::CommitmentNormalised,
        rng: &mut R,
    ) -> anyhow::Result<(Vec<E::G1Affine>, Vec<E::G2Affine>)>;

    fn maul(&mut self);
}
