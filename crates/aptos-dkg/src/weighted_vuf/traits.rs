// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Weighted VUF trait 描述 weighted public key share、augmented key share、proof share、
//! 聚合 proof 和最终 evaluation 的接口。模块不维护网络状态；调用方必须保证
//! `WeightedConfigBlstrs` 的 player index、权重、threshold、APK 目录和 message context
//! 与 DKG/PVSS 输出一致。
//!
//! 与 PVSS 不同，这里不使用通用 unweighted-to-weighted VUF 变换，因为部分 VRF scheme
//! （例如 BLS 和 [GJM+21e]）有更优化的 weighted 变换。`verify_share`/`verify_proof`
//! 只验证 share 或 aggregate proof 的局部关系，不会自动证明参与者集合或网络观察一致。

use crate::pvss::{Player, WeightedConfigBlstrs};
use rayon::ThreadPool;
use serde::Serialize;
use std::fmt::Debug;

/// Weighted verifiable/unpredictable function 的统一 trait。
pub trait WeightedVUF {
    type PublicParameters;
    type PubKey;
    type SecretKey;
    type PubKeyShare: Clone;
    type SecretKeyShare;

    type Delta: Clone;

    type AugmentedPubKeyShare: Clone + Debug + Eq;
    type AugmentedSecretKeyShare;

    type ProofShare;
    type Proof;

    /// `Evaluation` 允许 `Debug`，因为聚合 evaluation 的产生需要满足 weighted threshold。
    /// 这不是额外的安全保证；调用方仍需确认 threshold 和 stake 权重来自正确配置。
    type Evaluation: Serialize + Debug + Eq;

    fn augment_key_pair<R: rand_core::RngCore + rand_core::CryptoRng>(
        pp: &Self::PublicParameters,
        sk: Self::SecretKeyShare,
        pk: Self::PubKeyShare,
        rng: &mut R,
    ) -> (Self::AugmentedSecretKeyShare, Self::AugmentedPubKeyShare);

    fn get_public_delta(pk: &Self::AugmentedPubKeyShare) -> &Self::Delta;

    fn augment_pubkey(
        pp: &Self::PublicParameters,
        pk: Self::PubKeyShare,
        delta: Self::Delta,
    ) -> anyhow::Result<Self::AugmentedPubKeyShare>;

    fn create_share(ask: &Self::AugmentedSecretKeyShare, msg: &[u8]) -> Self::ProofShare;

    fn verify_share(
        pp: &Self::PublicParameters,
        apk: &Self::AugmentedPubKeyShare,
        msg: &[u8],
        proof: &Self::ProofShare,
    ) -> anyhow::Result<()>;

    fn aggregate_shares(
        wc: &WeightedConfigBlstrs,
        apks_and_proofs: &[(Player, Self::AugmentedPubKeyShare, Self::ProofShare)],
    ) -> Self::Proof;

    /// 仅用于测试，直接用完整 secret key 计算 evaluation。
    fn eval(sk: &Self::SecretKey, msg: &[u8]) -> Self::Evaluation;

    fn derive_eval(
        wc: &WeightedConfigBlstrs,
        pp: &Self::PublicParameters,
        msg: &[u8],
        apks: &[Option<Self::AugmentedPubKeyShare>],
        proof: &Self::Proof,
        thread_pool: &ThreadPool,
    ) -> anyhow::Result<Self::Evaluation>;

    /// 使用 `pk` 验证聚合 proof；部分 WVUF 构造还会依赖 `apks`。
    /// 这里使用 `Option`，因为不同 player 未必都观察到完整 APK 集合；若 proof 依赖缺失的
    /// APK，验证可能失败。调用方需要在上层决定缺失 APK 的网络证据和容错策略。
    fn verify_proof(
        pp: &Self::PublicParameters,
        pk: &Self::PubKey,
        apks: &[Option<Self::AugmentedPubKeyShare>],
        msg: &[u8],
        proof: &Self::Proof,
        thread_pool: &ThreadPool,
    ) -> anyhow::Result<()>;
}
