// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    algebra::{lagrange::lagrange_coefficients, polynomials::get_powers_of_tau},
    pvss,
    pvss::{Player, WeightedConfigBlstrs},
    utils::{g1_multi_exp, HasMultiExp},
    weighted_vuf::traits::WeightedVUF,
};
use anyhow::bail;
use aptos_crypto::blstrs::{multi_pairing, random_scalar};
use blstrs::{G1Projective, G2Projective, Gt, Scalar};
use ff::Field;
use group::Group;
use rand::thread_rng;
use rayon::ThreadPool;
use serde::{Deserialize, Serialize};
use std::ops::{Mul, Neg};

pub const BLS_WVUF_DST: &[u8; 18] = b"APTOS_BLS_WVUF_DST";

/// BLS 风格 weighted VUF。
/// 该实现把每个 player 的 weighted shares 展开为 virtual players，再用 threshold domain
/// 上的 Lagrange coefficients 聚合 proof share。它只检查 pairing 局部关系；调用方仍需保证
/// player index、权重、threshold、APK 目录、message 和 public parameters 来自同一配置。
pub struct BlsWUF;
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublicParameters {
    g: G2Projective,
}

impl From<&pvss::das::PublicParameters> for PublicParameters {
    fn from(pp: &pvss::das::PublicParameters) -> Self {
        PublicParameters {
            g: *pp.get_commitment_base(),
        }
    }
}

impl WeightedVUF for BlsWUF {
    type AugmentedPubKeyShare = Self::PubKeyShare;
    type AugmentedSecretKeyShare = Self::SecretKeyShare;
    type Delta = ();
    type Evaluation = G1Projective;
    type Proof = Self::Evaluation;
    type ProofShare = Vec<G1Projective>;
    type PubKey = pvss::dealt_pub_key::g2::DealtPubKey;
    type PubKeyShare = Vec<pvss::dealt_pub_key_share::g2::DealtPubKeyShare>;
    type PublicParameters = PublicParameters;
    type SecretKey = Scalar;
    type SecretKeyShare = Vec<Scalar>;

    fn augment_key_pair<R: rand_core::RngCore + rand_core::CryptoRng>(
        _pp: &Self::PublicParameters,
        sk: Self::SecretKeyShare,
        pk: Self::PubKeyShare,
        _rng: &mut R,
    ) -> (Self::AugmentedSecretKeyShare, Self::AugmentedPubKeyShare) {
        (sk, pk)
    }

    fn get_public_delta(_apk: &Self::AugmentedPubKeyShare) -> &Self::Delta {
        &()
    }

    fn augment_pubkey(
        _pp: &Self::PublicParameters,
        pk: Self::PubKeyShare,
        _delta: Self::Delta,
    ) -> anyhow::Result<Self::AugmentedPubKeyShare> {
        Ok(pk)
    }

    fn create_share(ask: &Self::AugmentedSecretKeyShare, msg: &[u8]) -> Self::ProofShare {
        let hash = Self::hash_to_curve(msg);

        ask.iter()
            .map(|sk| hash.mul(sk))
            .collect::<Vec<G1Projective>>()
    }

    fn verify_share(
        pp: &Self::PublicParameters,
        apk: &Self::AugmentedPubKeyShare,
        msg: &[u8],
        proof: &Self::ProofShare,
    ) -> anyhow::Result<()> {
        let hash = Self::hash_to_curve(msg);
        // TODO: 应改为 Fiat-Shamir challenge，避免 verifier 端随机性影响 batch verify 可复现性。
        let coeffs = get_powers_of_tau(&random_scalar(&mut thread_rng()), apk.len());

        let pks = apk
            .iter()
            .map(|pk| *pk.as_group_element())
            .collect::<Vec<G2Projective>>();
        // TODO(Perf): 即使 `|coeffs| = 1` 且 coefficient 为 1，调用 multi-exp 也会增加
        // 100+ 微秒，后续需要定位原因。
        let agg_pk = G2Projective::multi_exp_slice(pks.as_slice(), coeffs.as_slice());
        let agg_sig = G1Projective::multi_exp_slice(proof.to_vec().as_slice(), coeffs.as_slice());

        if multi_pairing(
            [&hash, &agg_sig].into_iter(),
            [&agg_pk, &pp.g.neg()].into_iter(),
        ) != Gt::identity()
        {
            bail!("BlsWVUF ProofShare failed to verify.");
        }

        Ok(())
    }

    fn aggregate_shares(
        wc: &WeightedConfigBlstrs,
        apks_and_proofs: &[(Player, Self::AugmentedPubKeyShare, Self::ProofShare)],
    ) -> Self::Proof {
        // 收集每个 player 及其权重展开后对应的 virtual player evaluation points。
        let mut sub_player_ids = Vec::with_capacity(wc.get_total_weight());

        for (player, _, _) in apks_and_proofs {
            let weight = wc
                .get_player_weight(player)
                .expect("player id is in bounds");
            for j in 0..weight {
                sub_player_ids.push(
                    wc.get_virtual_player(player, j)
                        .expect("j < weight holds by construction")
                        .id,
                );
            }
        }

        // 根据这些 evaluation points 计算 threshold interpolation 需要的 Lagrange coefficients。
        let batch_dom = wc.get_batch_evaluation_domain();
        let lagr = lagrange_coefficients(batch_dom, &sub_player_ids[..], &Scalar::ZERO);

        // 按 player/share 顺序展平 proof shares，并用 Lagrange coefficients 插值出聚合 signature。
        let mut bases = Vec::with_capacity(apks_and_proofs.len());
        for (_, _, share) in apks_and_proofs {
            // 调试时可在这里观察每个 player 被展平的 share 数量。
            bases.extend_from_slice(share.as_slice())
        }

        g1_multi_exp(bases.as_slice(), lagr.as_slice())
    }

    fn eval(sk: &Self::SecretKey, msg: &[u8]) -> Self::Evaluation {
        let h = Self::hash_to_curve(msg);
        h.mul(sk)
    }

    // NOTE: 该 VUF 的 evaluation 与 proof 使用同一个 group element。
    fn derive_eval(
        _wc: &WeightedConfigBlstrs,
        _pp: &Self::PublicParameters,
        _msg: &[u8],
        _apks: &[Option<Self::AugmentedPubKeyShare>],
        proof: &Self::Proof,
        _thread_pool: &ThreadPool,
    ) -> anyhow::Result<Self::Evaluation> {
        Ok(*proof)
    }

    /// 逐个验证 proof shares 聚合后的 pairing relation。
    fn verify_proof(
        pp: &Self::PublicParameters,
        pk: &Self::PubKey,
        _apks: &[Option<Self::AugmentedPubKeyShare>],
        msg: &[u8],
        proof: &Self::Proof,
        _thread_pool: &ThreadPool,
    ) -> anyhow::Result<()> {
        let hash = Self::hash_to_curve(msg);

        if multi_pairing(
            [&hash, proof].into_iter(),
            [pk.as_group_element(), &pp.g.neg()].into_iter(),
        ) != Gt::identity()
        {
            bail!("BlsWVUF Proof failed to verify.");
        }

        Ok(())
    }
}

impl BlsWUF {
    fn hash_to_curve(msg: &[u8]) -> G1Projective {
        G1Projective::hash_to_curve(msg, BLS_WVUF_DST, b"H(m)")
    }
}
