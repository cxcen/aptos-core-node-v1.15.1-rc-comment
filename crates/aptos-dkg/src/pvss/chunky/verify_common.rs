// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 两个 weighted chunky PVSS 版本共享的 SoK context 和验证前置检查。
//!
//! SoK context 会写入 Fiat-Shamir transcript，使 proof 绑定到 dealer signing key、
//! session id、dealer id 和 domain-separation tag。该模块只验证 transcript 维度与局部
//! context 构造，调用方仍需保证 `sc`、`pp`、`spks`、`eks` 来自同一 DKG/PVSS 会话。

use super::{subtranscript::Subtranscript, EncryptPubKey};
use crate::pvss::{chunky, chunky::chunked_elgamal::num_chunks_per_scalar, Player};
use anyhow::bail;
use aptos_crypto::{bls12381, weighted_config::WeightedConfigArkworks, TSecretSharingConfig as _};
use ark_ec::pairing::Pairing;
use serde::Serialize;

/// 写入 SoK Fiat-Shamir transcript 的 context，包含 dealer key、session、dealer id 和 DST。
#[derive(Serialize, Clone, Debug)]
pub struct SokContext<'a, A: Serialize + Clone> {
    pub signing_pubkey: bls12381::PublicKey,
    pub session_id: &'a A,
    pub dealer_id: usize,
    pub dst: Vec<u8>,
}

impl<'a, A: Serialize + Clone> SokContext<'a, A> {
    /// 构造 SoK Fiat-Shamir transcript 使用的 context。
    ///
    /// 该 context 会被哈希进 transcript，使 proof 与 dealer signing key、session 和 DST 绑定。
    /// weighted chunky PVSS transcript v1/v2 的验证都使用它。
    ///
    /// # 参数
    /// * `signing_pubkey` - dealer 用于签名的 BLS12-381 public key。
    /// * `session_id` - session identifier，会被序列化并绑定进 transcript。
    /// * `dealer_id` - dealer 在 weighted config 中的 player index。
    /// * `dst` - proof system 的 domain-separation tag。
    pub fn new(
        signing_pubkey: bls12381::PublicKey,
        session_id: &'a A,
        dealer_id: usize,
        dst: Vec<u8>,
    ) -> Self {
        Self {
            signing_pubkey,
            session_id,
            dealer_id,
            dst,
        }
    }
}

/// 检查 `eks`、`spks`、`subtrs.Cs`、`subtrs.Vs` 和 `subtrs.Rs` 的维度是否匹配 weighted config，
/// 然后构造并返回 dealer 的 SoK context。weighted transcript v1/v2 的 `verify` 都应先调用它。
/// 该函数只做长度与索引边界检查，不验证 ciphertext、range proof 或签名等数学关系。
pub fn verify_weighted_preamble<'a, A: Serialize + Clone, E: Pairing>(
    sc: &WeightedConfigArkworks<E::ScalarField>,
    pp: &chunky::PublicParameters<E>,
    subtrs: &Subtranscript<E>,
    dealer: &Player,
    spks: &[bls12381::PublicKey],
    eks: &[EncryptPubKey<E>],
    sid: &'a A,
    dst: Vec<u8>,
) -> anyhow::Result<SokContext<'a, A>> {
    if eks.len() != sc.get_total_num_players() {
        bail!(
            "Expected {} encryption keys, but got {}",
            sc.get_total_num_players(),
            eks.len()
        );
    }
    if spks.len() != sc.get_total_num_players() {
        bail!(
            "Expected {} signing public keys, but got {}",
            sc.get_total_num_players(),
            spks.len()
        );
    }
    if subtrs.Cs.len() != sc.get_total_num_players() {
        bail!(
            "Expected {} arrays of chunked ciphertexts, but got {}",
            sc.get_total_num_players(),
            subtrs.Cs.len()
        );
    }
    if subtrs.Vs.len() != sc.get_total_num_players() {
        bail!(
            "Expected {} arrays of commitment elements, but got {}",
            sc.get_total_num_players(),
            subtrs.Vs.len()
        );
    }
    if subtrs.Rs.len() != sc.get_max_weight() {
        bail!(
            "Expected {} arrays of randomness elements, but got {}",
            sc.get_max_weight(),
            subtrs.Rs.len()
        );
    }

    let expected_chunks_per_share = num_chunks_per_scalar::<E::ScalarField>(pp.ell);

    for i in 0..sc.get_total_num_players() {
        let player = sc.get_player(i);
        let expected_weight = sc.get_player_weight(&player)?;
        let got_cs = subtrs.Cs[i].len();
        if got_cs != expected_weight {
            bail!(
                "Expected {} ciphertext shares for player {}, but got {}",
                expected_weight,
                i,
                got_cs
            );
        }
        for (j, row) in subtrs.Cs[i].iter().enumerate() {
            if row.len() != expected_chunks_per_share {
                bail!(
                    "Expected {} chunks in ciphertext share {} for player {}, but got {}",
                    expected_chunks_per_share,
                    j,
                    i,
                    row.len()
                );
            }
        }
        let got_vs = subtrs.Vs[i].len();
        if got_vs != expected_weight {
            bail!(
                "Expected {} commitment shares for player {}, but got {}",
                expected_weight,
                i,
                got_vs
            );
        }
    }

    for (j, row) in subtrs.Rs.iter().enumerate() {
        if row.len() != expected_chunks_per_share {
            bail!(
                "Expected {} chunks in randomness share for weight {}, but got {}",
                expected_chunks_per_share,
                j,
                row.len()
            );
        }
    }

    // 前面的检查应推出 `Cs_flat.len() = sc.get_total_weight()`。

    if dealer.id >= spks.len() {
        bail!(
            "Dealer id {} is out of bounds for {} signing public keys",
            dealer.id,
            spks.len()
        );
    }

    Ok(SokContext::new(
        spks[dealer.id].clone(),
        sid,
        dealer.id,
        dst,
    ))
}
