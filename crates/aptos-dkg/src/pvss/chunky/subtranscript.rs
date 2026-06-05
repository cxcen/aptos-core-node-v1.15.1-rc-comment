// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! weighted chunky PVSS 的 subtranscript 类型，也就是 transcript 中可聚合的核心部分。
//!
//! subtranscript 保存 dealt public key `V0`、每个 player 的 share commitment `Vs`、
//! chunked ElGamal ciphertext `Cs` 和 ephemeral component `Rs`。它实现 [TranscriptCore]
//! 与 [Aggregatable]，可通过 [SubtranscriptProjective] 做聚合。调用方必须保持
//! player index、权重展开、chunk 数和 public parameters 一致。

use crate::{
    pvss::chunky::{chunked_elgamal::decrypt_chunked_scalars, keys, PublicParameters},
    traits::{transcript::Aggregated, Aggregatable, TranscriptCore},
    Scalar,
};
use anyhow::ensure;
use aptos_crypto::{
    arkworks::{
        random::{unsafe_random_point, unsafe_random_points},
        serialization::{ark_de, ark_se},
    },
    player::Player,
    weighted_config::WeightedConfigArkworks,
    CryptoMaterialError, TSecretSharingConfig, ValidCryptoMaterial,
};
use ark_ec::{pairing::Pairing, CurveGroup};
use ark_ff::{Fp, FpConfig};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use std::iter::repeat_with;

// `ValidCryptoMaterial` 的 BCS 路径需要 Serialize/Deserialize。由于 Pairing 类型不实现 serde，
// transcript 派生序列化时还需要 CanonicalSerialize/CanonicalDeserialize。
//
// TODO: 这里可能应记录 subtranscript 已聚合次数，用于加速 BSGS，尤其是测试场景。
#[allow(non_snake_case)]
#[derive(
    CanonicalSerialize, CanonicalDeserialize, Serialize, Deserialize, Clone, Debug, PartialEq, Eq,
)]
pub struct Subtranscript<E: Pairing> {
    // dealt public key。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub V0: E::G2Affine,
    // 每个 player 的 dealt public key share。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub Vs: Vec<Vec<E::G2Affine>>,
    /// 第一个 chunked ElGamal component:
    /// `C[i][j] = s_{i,j} * G + r_j * ek_i`。
    /// 其中 `s_i = sum_j s_{i,j} * radix^j`；调用方必须保证 `ell` 和 chunk 数与
    /// range proof public parameters 一致。
    /// TODO: 这里的 `B` 记号容易与 group element 混淆，应改成 `β` 或 radix。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub Cs: Vec<Vec<Vec<E::G1Affine>>>,
    /// 第二个 chunked ElGamal component: `R[j] = r_j * H`。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub Rs: Vec<Vec<E::G1Affine>>,
}

impl<E: Pairing> ValidCryptoMaterial for Subtranscript<E> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self)
            .expect("Unexpected error during chunky field PVSS subtranscript serialization")
    }
}

impl<E: Pairing> TryFrom<&[u8]> for Subtranscript<E> {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<Subtranscript<E>>(bytes)
            .map_err(|_| CryptoMaterialError::DeserializationError)
    }
}

impl<const N: usize, P: FpConfig<N>, E: Pairing<ScalarField = Fp<P, N>>> TranscriptCore
    for Subtranscript<E>
{
    type DealtPubKey = keys::DealtPubKey<E>;
    type DealtPubKeyShare = Vec<keys::DealtPubKeyShare<E>>;
    type DealtSecretKey = keys::DealtSecretKey<E::ScalarField>;
    type DealtSecretKeyShare = Vec<keys::DealtSecretKeyShare<E::ScalarField>>;
    type DecryptPrivKey = keys::DecryptPrivKey<E>;
    type EncryptPubKey = keys::EncryptPubKey<E>;
    type PublicParameters = PublicParameters<E>;
    type SecretSharingConfig = WeightedConfigArkworks<E::ScalarField>;

    #[allow(non_snake_case)]
    fn get_public_key_share(
        &self,
        _sc: &Self::SecretSharingConfig,
        player: &Player,
    ) -> Self::DealtPubKeyShare {
        self.Vs[player.id]
            .iter()
            .map(|&V_i| keys::DealtPubKeyShare::<E>::new(keys::DealtPubKey::new(V_i)))
            .collect()
    }

    fn get_dealt_public_key(&self) -> Self::DealtPubKey {
        Self::DealtPubKey::new(self.V0)
    }

    #[allow(non_snake_case)]
    fn decrypt_own_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
        dk: &Self::DecryptPrivKey,
        pp: &Self::PublicParameters,
    ) -> (Self::DealtSecretKeyShare, Self::DealtPubKeyShare) {
        let Cs = &self.Cs[player.id];
        debug_assert_eq!(
            Cs.len(),
            sc.get_player_weight(player)
                .expect("player id is in bounds")
        );

        if !Cs.is_empty()
            && let Some(first_key) = self.Rs.first()
        {
            debug_assert_eq!(
                first_key.len(),
                Cs[0].len(),
                "Number of ephemeral keys does not match the number of ciphertext chunks"
            );
        }

        let pk_shares = self.get_public_key_share(sc, player);

        let sk_shares: Vec<_> = decrypt_chunked_scalars(
            &Cs,
            &self.Rs,
            &dk.dk,
            &pp.pp_elgamal,
            &pp.dlog_table,
            pp.get_dlog_range_bound(),
            pp.ell,
        );

        (
            Scalar::vec_from_inner(sk_shares),
            pk_shares, // TODO: trait 要求返回 pk_shares，用于验证和 VRF/VUF 路径。
        )
    }
}

// 与 `Subtranscript` 不同，该类型不需要序列化或反序列化；
// 它只是 validator 聚合时使用的中间 projective 表示。
#[allow(non_snake_case)]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SubtranscriptProjective<E: Pairing> {
    // projective 形式的 dealt public key。
    pub V0_proj: E::G2,
    // projective 形式的 dealt public key shares。
    pub Vs_proj: Vec<Vec<E::G2>>,
    /// projective 形式的第一个 chunked ElGamal component。
    pub Cs_proj: Vec<Vec<Vec<E::G1>>>,
    /// projective 形式的第二个 chunked ElGamal component。
    pub Rs_proj: Vec<Vec<E::G1>>,
}

impl<E: Pairing> Aggregated<Subtranscript<E>> for SubtranscriptProjective<E> {
    #[allow(non_snake_case)]
    fn aggregate_with(
        &mut self,
        sc: &WeightedConfigArkworks<E::ScalarField>,
        other: &Subtranscript<E>,
    ) -> anyhow::Result<()> {
        ensure!(
            self.Cs_proj.len() == sc.get_total_num_players(),
            "Cs_proj length {} != num_players {}",
            self.Cs_proj.len(),
            sc.get_total_num_players()
        );
        ensure!(
            self.Vs_proj.len() == sc.get_total_num_players(),
            "Vs_proj length {} != num_players {}",
            self.Vs_proj.len(),
            sc.get_total_num_players()
        );
        ensure!(
            self.Cs_proj.len() == other.Cs.len(),
            "Cs_proj length {} != other {}",
            self.Cs_proj.len(),
            other.Cs.len()
        );
        ensure!(
            self.Rs_proj.len() == other.Rs.len(),
            "Rs_proj length {} != other {}",
            self.Rs_proj.len(),
            other.Rs.len()
        );
        ensure!(
            self.Vs_proj.len() == other.Vs.len(),
            "Vs_proj length {} != other {}",
            self.Vs_proj.len(),
            other.Vs.len()
        );

        // 聚合 V0。
        self.V0_proj += other.V0;

        // 对 nested `Vs` 逐项聚合。
        for (vs_row, other_row) in self.Vs_proj.iter_mut().zip(&other.Vs) {
            ensure!(
                vs_row.len() == other_row.len(),
                "Vs row length {} != other {}",
                vs_row.len(),
                other_row.len()
            );
            for (v_ij, other_v_ij) in vs_row.iter_mut().zip(other_row) {
                *v_ij += *other_v_ij;
            }
        }

        // 对 nested `Cs` 逐项聚合。
        for (cs_player, other_player) in self.Cs_proj.iter_mut().zip(&other.Cs) {
            for (cs_chunks, other_chunks) in cs_player.iter_mut().zip(other_player) {
                for (c_ijk, other_c_ijk) in cs_chunks.iter_mut().zip(other_chunks) {
                    *c_ijk += *other_c_ijk;
                }
            }
        }

        // 对 `Rs` 逐项聚合。
        for (rs_row, other_row) in self.Rs_proj.iter_mut().zip(&other.Rs) {
            for (r_jk, other_r_jk) in rs_row.iter_mut().zip(other_row) {
                *r_jk += *other_r_jk;
            }
        }

        Ok(())
    }

    fn normalize(self) -> Subtranscript<E> {
        // 收集所有 G1 元素，包括 Cs 和 Rs。
        let mut g1_elems = Vec::new();
        for player_cs in &self.Cs_proj {
            for chunks in player_cs {
                g1_elems.extend(chunks.iter().copied());
            }
        }
        for weight_rs in &self.Rs_proj {
            g1_elems.extend(weight_rs.iter().copied());
        }

        // 收集所有 G2 元素，包括 V0 和 Vs。
        let mut g2_elems = vec![self.V0_proj];
        for row in &self.Vs_proj {
            g2_elems.extend(row.iter().copied());
        }

        // 执行 batch normalize。
        let g1_affine = E::G1::normalize_batch(&g1_elems);
        let g2_affine = E::G2::normalize_batch(&g2_elems);

        // 按原 nested 结构重建 affine 表示。
        let mut g1_iter = g1_affine.into_iter();
        let mut g2_iter = g2_affine.into_iter();

        let result = Subtranscript {
            V0: g2_iter.next().unwrap(),
            Vs: self
                .Vs_proj
                .iter()
                .map(|row| row.iter().map(|_| g2_iter.next().unwrap()).collect())
                .collect(),
            Cs: self
                .Cs_proj
                .iter()
                .map(|mat| {
                    mat.iter()
                        .map(|row| row.iter().map(|_| g1_iter.next().unwrap()).collect())
                        .collect()
                })
                .collect(),
            Rs: self
                .Rs_proj
                .iter()
                .map(|row| row.iter().map(|_| g1_iter.next().unwrap()).collect())
                .collect(),
        };
        debug_assert!(g1_iter.next().is_none());
        debug_assert!(g2_iter.next().is_none());
        result
    }
}

impl<E: Pairing> Aggregatable for Subtranscript<E> {
    type Aggregated = SubtranscriptProjective<E>;
    type SecretSharingConfig = WeightedConfigArkworks<E::ScalarField>;

    fn to_aggregated(&self) -> Self::Aggregated {
        SubtranscriptProjective {
            V0_proj: self.V0.into(),
            Vs_proj: self
                .Vs
                .iter()
                .map(|row| row.iter().map(|x| (*x).into()).collect())
                .collect(),
            Cs_proj: self
                .Cs
                .iter()
                .map(|i| {
                    i.iter()
                        .map(|j| j.iter().map(|x| (*x).into()).collect())
                        .collect()
                })
                .collect(),
            Rs_proj: self
                .Rs
                .iter()
                .map(|row| row.iter().map(|x| (*x).into()).collect())
                .collect(),
        }
    }
}

impl<E: Pairing> Subtranscript<E> {
    /// 为 weighted chunky transcript 的 `generate()` 构造随机 `(V0, Vs, Cs, Rs)`。
    /// `Vs` 通过 `sc.group_by_player(&Vs_flat)` 构造，以保持布局与真实路径一致。
    ///
    /// 该函数只用于测试/benchmark 的随机外形数据。没有放进 `Subtranscript` trait，是为了避免在
    /// 外层 transcript 中重复计算 `num_chunks_per_share`。
    #[allow(non_snake_case)]
    pub fn generate<R: RngCore + CryptoRng>(
        sc: &WeightedConfigArkworks<E::ScalarField>,
        num_chunks_per_share: usize,
        rng: &mut R,
    ) -> Self {
        let V0 = unsafe_random_point(rng);
        let Vs_flat = unsafe_random_points(sc.get_total_weight(), rng);
        let Vs = sc.group_by_player(&Vs_flat);

        let Cs: Vec<Vec<Vec<E::G1Affine>>> = (0..sc.get_total_num_players())
            .map(|i| {
                let player = sc.get_player(i);
                let w = sc
                    .get_player_weight(&player)
                    .expect("player id from sc.get_player is in bounds");
                repeat_with(|| unsafe_random_points(num_chunks_per_share, rng))
                    .take(w)
                    .collect()
            })
            .collect();

        let Rs: Vec<Vec<E::G1Affine>> =
            repeat_with(|| unsafe_random_points(num_chunks_per_share, rng))
                .take(sc.get_max_weight())
                .collect();

        Self { V0, Vs, Cs, Rs }
    }

    /// 构造 SCRAPE low-degree test 的输入向量：
    /// 先按 player/share 顺序放入所有 share commitment，再放入 dealt public key `V0`。
    #[allow(non_snake_case)]
    pub fn all_Vs_flat(&self) -> Vec<E::G2Affine> {
        let mut Vs: Vec<E::G2Affine> = self.Vs.iter().flatten().copied().collect();
        Vs.push(self.V0);
        Vs
    }
}
