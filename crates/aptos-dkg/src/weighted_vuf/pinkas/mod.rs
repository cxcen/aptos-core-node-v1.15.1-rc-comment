// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    algebra::{lagrange::lagrange_coefficients, polynomials::get_powers_of_tau},
    pvss,
    pvss::{
        dealt_pub_key_share::g2::DealtPubKeyShare, traits::HasEncryptionPublicParams, Player,
        WeightedConfigBlstrs,
    },
    utils::{g1_multi_exp, g2_multi_exp, parallel_multi_pairing, random::random_nonzero_scalar},
    weighted_vuf::traits::WeightedVUF,
};
use anyhow::{anyhow, bail};
use aptos_crypto::blstrs::{multi_pairing, random_scalar};
use blstrs::{pairing, G1Projective, G2Projective, Gt, Scalar};
use ff::Field;
use group::{Curve, Group};
use rand::thread_rng;
use rayon::{
    iter::{IndexedParallelIterator, IntoParallelRefIterator, ParallelIterator},
    ThreadPool,
};
use serde::{Deserialize, Serialize};
use std::ops::{Mul, Neg, Range};

pub const PINKAS_WVUF_DST: &[u8; 21] = b"APTOS_PINKAS_WVUF_DST";

// 最坏情况（player 数更多、每个 player 的 share 更少）下，1 或 4 表现不好，因此使用 2。
pub const MIN_MULTIEXP_NUM_JOBS: usize = 2;

// TODO: 该阈值需要继续调优；size-50 batch 下 2 到 5 之间大约都是 2.5 ms。
pub const MIN_MULTIPAIR_NUM_JOBS: usize = 4;

pub struct PinkasWUF;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RandomizedPKs {
    pi: G1Projective,       // `\hat{g}^{r}`。
    rks: Vec<G1Projective>, // 所有 shares `i` 的 `g^{r \sk_i}`。
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PublicParameters {
    g: G1Projective,
    g_neg: G1Projective,
    g_hat: G2Projective,
}

impl From<&pvss::das::PublicParameters> for PublicParameters {
    fn from(pp: &pvss::das::PublicParameters) -> Self {
        let g = pp.get_encryption_public_params().message_base().clone();
        PublicParameters {
            g,
            g_neg: g.neg(),
            g_hat: pp.get_commitment_base().clone(),
        }
    }
}

/// Pinkas weighted VUF scheme 的实现，兼容具备相应 secret key/public key 形状的 PVSS scheme。
/// 该实现使用 randomized public keys、weighted player 展开和 Lagrange interpolation 导出
/// evaluation；verify helper 只检查 pairing 局部关系，不会自动保证 APK 集合、player index、
/// 权重、threshold、message 或 public parameters 来自同一配置。
impl WeightedVUF for PinkasWUF {
    type AugmentedPubKeyShare = (RandomizedPKs, Self::PubKeyShare);
    type AugmentedSecretKeyShare = (Scalar, Self::SecretKeyShare);
    // /// 注意：当前 BLS PK 位于 G1。
    // type BlsPubKey = bls12381::PublicKey;
    // type BlsSecretKey = bls12381::PrivateKey;

    type Delta = RandomizedPKs;
    type Evaluation = Gt;
    /// 通过拼接做朴素聚合；如何得到 constant-sized aggregation 仍是开放问题。
    type Proof = Vec<(Player, Self::ProofShare)>;
    type ProofShare = G2Projective;
    type PubKey = pvss::dealt_pub_key::g2::DealtPubKey;
    type PubKeyShare = Vec<pvss::dealt_pub_key_share::g2::DealtPubKeyShare>;
    type PublicParameters = PublicParameters;
    type SecretKey = pvss::dealt_secret_key::g1::DealtSecretKey;
    type SecretKeyShare = Vec<pvss::dealt_secret_key_share::g1::DealtSecretKeyShare>;

    fn augment_key_pair<R: rand_core::RngCore + rand_core::CryptoRng>(
        pp: &Self::PublicParameters,
        sk: Self::SecretKeyShare,
        pk: Self::PubKeyShare,
        // `lsk` 可用于未来绑定长期 signing key。
        rng: &mut R,
    ) -> (Self::AugmentedSecretKeyShare, Self::AugmentedPubKeyShare) {
        let r = random_nonzero_scalar(rng);

        let rpks = RandomizedPKs {
            pi: pp.g.mul(&r),
            rks: sk
                .iter()
                .map(|sk| sk.as_group_element().mul(&r))
                .collect::<Vec<G1Projective>>(),
        };

        ((r.invert().unwrap(), sk), (rpks, pk))
    }

    fn get_public_delta(apk: &Self::AugmentedPubKeyShare) -> &Self::Delta {
        let (rpks, _) = apk;

        rpks
    }

    fn augment_pubkey(
        pp: &Self::PublicParameters,
        pk: Self::PubKeyShare,
        // `lpk` 可用于未来绑定长期 public key。
        delta: Self::Delta,
    ) -> anyhow::Result<Self::AugmentedPubKeyShare> {
        if delta.rks.len() != pk.len() {
            bail!(
                "Expected PKs and RKs to be of the same length. Got {} and {}, respectively.",
                delta.rks.len(),
                pk.len()
            );
        }

        // TODO: 应改为 Fiat-Shamir transform，而不是 verifier 端临时 RNG。
        let tau = random_scalar(&mut thread_rng());

        let pks = pk
            .iter()
            .map(|pk| *pk.as_group_element())
            .collect::<Vec<G2Projective>>();
        let taus = get_powers_of_tau(&tau, pks.len());

        let pks_combined = g2_multi_exp(&pks[..], &taus[..]);
        let rks_combined = g1_multi_exp(&delta.rks[..], &taus[..]);

        if multi_pairing(
            [&delta.pi, &rks_combined].into_iter(),
            [&pks_combined, &pp.g_hat.neg()].into_iter(),
        ) != Gt::identity()
        {
            bail!("RPKs were not correctly randomized.");
        }

        Ok((delta, pk))
    }

    fn create_share(ask: &Self::AugmentedSecretKeyShare, msg: &[u8]) -> Self::ProofShare {
        let (r_inv, _) = ask;

        let hash = Self::hash_to_curve(msg);

        hash.mul(r_inv)
    }

    fn verify_share(
        pp: &Self::PublicParameters,
        apk: &Self::AugmentedPubKeyShare,
        msg: &[u8],
        proof: &Self::ProofShare,
    ) -> anyhow::Result<()> {
        let delta = Self::get_public_delta(apk);

        let h = Self::hash_to_curve(msg);

        if multi_pairing([&delta.pi, &pp.g_neg].into_iter(), [proof, &h].into_iter())
            != Gt::identity()
        {
            bail!("PinkasWVUF ProofShare failed to verify.");
        }

        Ok(())
    }

    fn aggregate_shares(
        _wc: &WeightedConfigBlstrs,
        apks_and_proofs: &[(Player, Self::AugmentedPubKeyShare, Self::ProofShare)],
    ) -> Self::Proof {
        let mut players_and_shares = Vec::with_capacity(apks_and_proofs.len());

        for (p, _, share) in apks_and_proofs {
            players_and_shares.push((p.clone(), share.clone()));
        }

        players_and_shares
    }

    fn eval(sk: &Self::SecretKey, msg: &[u8]) -> Self::Evaluation {
        let h = Self::hash_to_curve(msg).to_affine();

        pairing(&sk.as_group_element().to_affine(), &h)
    }

    // NOTE: 该 VUF 的 evaluation 可由 proof 直接导出。
    fn derive_eval(
        wc: &WeightedConfigBlstrs,
        _pp: &Self::PublicParameters,
        _msg: &[u8],
        apks: &[Option<Self::AugmentedPubKeyShare>],
        proof: &Self::Proof,
        thread_pool: &ThreadPool,
    ) -> anyhow::Result<Self::Evaluation> {
        let (rhs, rks, lagr, ranges) =
            Self::collect_lagrange_coeffs_shares_and_rks(wc, apks, proof)?;

        // 并行计算 RK multiexps。
        let lhs = Self::rk_multiexps(proof, rks, &lagr, &ranges, thread_pool);

        // 并行执行 pairing，插值出 WVUF evaluation。
        Ok(Self::multi_pairing(lhs, rhs, thread_pool))
    }

    /// 使用 batch verification 验证聚合 proof 中的 proof shares。
    fn verify_proof(
        pp: &Self::PublicParameters,
        _pk: &Self::PubKey,
        apks: &[Option<Self::AugmentedPubKeyShare>],
        msg: &[u8],
        proof: &Self::Proof,
        thread_pool: &ThreadPool,
    ) -> anyhow::Result<()> {
        if proof.len() > apks.len() {
            bail!("Number of proof shares ({}) exceeds number of APKs ({}) when verifying aggregated WVUF proof", proof.len(), apks.len());
        }

        // TODO: 应改为 Fiat-Shamir transform，而不是 verifier 端临时 RNG。
        let tau = random_scalar(&mut thread_rng());
        let taus = get_powers_of_tau(&tau, proof.len());

        // `[share_i^{tau^i}]_{i in [0, n)}`，并行化 G2 scalar multiplications。
        let shares: Vec<G2Projective> = thread_pool.install(|| {
            proof
                .par_iter()
                .zip(taus.par_iter())
                .map(|((_, share), tau)| share.mul(tau))
                .collect()
        });

        let mut pis = Vec::with_capacity(proof.len());
        for (player, _) in proof {
            if player.id >= apks.len() {
                bail!(
                    "Player index {} falls outside APK vector of length {}",
                    player.id,
                    apks.len()
                );
            }

            pis.push(
                apks[player.id]
                    .as_ref()
                    .ok_or_else(|| anyhow!("Missing APK for player {}", player.get_id()))?
                    .0
                    .pi,
            );
        }

        let h = Self::hash_to_curve(msg);
        let sum_of_taus: Scalar = taus.iter().sum();

        let h_tau = h.mul(sum_of_taus);
        if parallel_multi_pairing(
            pis.iter().chain([pp.g_neg].iter()),
            shares.iter().chain([h_tau].iter()),
            thread_pool,
            MIN_MULTIPAIR_NUM_JOBS,
        ) != Gt::identity()
        {
            bail!("Multipairing check in batched aggregate verification failed");
        }

        Ok(())
    }
}

impl PinkasWUF {
    fn hash_to_curve(msg: &[u8]) -> G2Projective {
        G2Projective::hash_to_curve(msg, &PINKAS_WVUF_DST[..], b"H(m)")
    }

    pub fn collect_lagrange_coeffs_shares_and_rks<'a>(
        wc: &WeightedConfigBlstrs,
        apks: &'a [Option<(RandomizedPKs, Vec<DealtPubKeyShare>)>],
        proof: &'a Vec<(Player, <Self as WeightedVUF>::ProofShare)>,
    ) -> anyhow::Result<(
        Vec<&'a G2Projective>,
        Vec<&'a Vec<G1Projective>>,
        Vec<Scalar>,
        Vec<Range<usize>>,
    )> {
        // 收集每个 player 的 augmented pubkey sub shares 对应的 evaluation points。
        let mut sub_player_ids = Vec::with_capacity(wc.get_total_weight());
        // G2 proof shares。
        let mut shares = Vec::with_capacity(proof.len());
        // 每个 player 的 randomized keys。
        let mut rks = Vec::with_capacity(proof.len());
        // 每个 player 在 `lagr` coefficients vector 中的起止区间。
        let mut ranges = Vec::with_capacity(proof.len());

        let mut k = 0;
        for (player, share) in proof {
            let w = wc.get_player_weight(player)?;
            for j in 0..w {
                sub_player_ids.push(
                    wc.get_virtual_player(player, j)
                        .expect("j < weight holds by construction")
                        .id,
                );
            }

            let apk = apks[player.id]
                .as_ref()
                .ok_or_else(|| anyhow!("Missing APK for player {}", player.get_id()))?;

            rks.push(&apk.0.rks);
            shares.push(share);

            ranges.push(k..k + w);
            k += w;
        }

        // 根据这些 evaluation points 计算 weighted threshold interpolation 的 Lagrange coefficients。
        let batch_dom = wc.get_batch_evaluation_domain();
        let lagr = lagrange_coefficients(batch_dom, &sub_player_ids[..], &Scalar::ZERO);
        Ok((shares, rks, lagr, ranges))
    }

    pub fn rk_multiexps(
        proof: &Vec<(Player, G2Projective)>,
        rks: Vec<&Vec<G1Projective>>,
        lagr: &Vec<Scalar>,
        ranges: &Vec<Range<usize>>,
        thread_pool: &ThreadPool,
    ) -> Vec<G1Projective> {
        thread_pool.install(|| {
            proof
                .par_iter()
                .with_min_len(MIN_MULTIEXP_NUM_JOBS)
                .enumerate()
                .map(|(idx, _)| {
                    let rks = rks[idx];
                    let lagr = &lagr[ranges[idx].clone()];
                    g1_multi_exp(rks, lagr)
                })
                .collect::<Vec<G1Projective>>()
        })
    }

    pub fn multi_pairing(
        lhs: Vec<G1Projective>,
        rhs: Vec<&G2Projective>,
        thread_pool: &ThreadPool,
    ) -> Gt {
        parallel_multi_pairing(
            lhs.iter().map(|r| r),
            rhs.into_iter(),
            thread_pool,
            MIN_MULTIPAIR_NUM_JOBS,
        )
    }
}
