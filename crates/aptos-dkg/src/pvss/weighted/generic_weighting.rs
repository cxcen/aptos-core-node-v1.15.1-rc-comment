// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// 从 unweighted PVSS 到 weighted PVSS 的通用转换。
///
/// WARNING: 该转换不一定对任意 PVSS scheme 都安全，因为它会按权重重复使用同一个 player 的
/// encryption key。某些 PVSS scheme 不允许这种 key reuse；调用方必须确认底层 scheme 的安全假设。
use crate::pvss::{
    traits::{
        transcript::{Aggregatable, AggregatableTranscript, Aggregated, MalleableTranscript},
        Transcript, TranscriptCore,
    },
    Player, ThresholdConfigBlstrs, WeightedConfigBlstrs,
};
use aptos_crypto::{
    traits::TSecretSharingConfig as _, weighted_config::WeightedConfig, CryptoMaterialError,
    ValidCryptoMaterial,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, CryptoHasher, BCSCryptoHash)]
/// `Transcript` 类型 `T` 的 weighted wrapper。
/// 给定一个 unweighted PVSS `Transcript` 实现，该 wrapper 通过 virtual player 展开获得
/// 遵循同一 `Transcript` trait 的 weighted PVSS。权重和 threshold 的语义来自
/// `WeightedConfigBlstrs`，不是从 transcript 自动推导。
pub struct GenericWeighting<T> {
    trx: T,
}

impl<T: Transcript> ValidCryptoMaterial for GenericWeighting<T> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        self.trx.to_bytes()
    }
}

impl<T: Transcript> TryFrom<&[u8]> for GenericWeighting<T> {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        T::try_from(bytes).map(|trx| Self { trx })
    }
}

impl<T: Transcript> GenericWeighting<T> {
    fn to_weighted_encryption_keys(
        sc: &WeightedConfigBlstrs,
        eks: &[T::EncryptPubKey],
    ) -> Vec<T::EncryptPubKey> {
        // 按权重重排 encryption key，使每个真实 player 获得与其权重成比例的 virtual share。
        let mut duplicated_eks = Vec::with_capacity(sc.get_total_weight());

        for (player_id, ek) in eks.iter().enumerate() {
            let player = sc.get_player(player_id);
            let num_shares = sc
                .get_player_weight(&player)
                .expect("player id from sc.get_player is in bounds");
            for _ in 0..num_shares {
                duplicated_eks.push(ek.clone());
            }
        }

        duplicated_eks
    }
}

impl<T: Transcript + TranscriptCore<SecretSharingConfig = ThresholdConfigBlstrs>> TranscriptCore
    for GenericWeighting<T>
{
    type DealtPubKey = T::DealtPubKey;
    type DealtPubKeyShare = Vec<T::DealtPubKeyShare>;
    type DealtSecretKey = T::DealtSecretKey;
    /// 在 weighted PVSS 中，某个真实 player 的 SK share 表示为多个 unweighted SK share。
    /// 向量长度等于该 player 的权重，元素顺序对应 `WeightedConfigBlstrs` 的 virtual player 映射。
    type DealtSecretKeyShare = Vec<T::DealtSecretKeyShare>;
    type DecryptPrivKey = T::DecryptPrivKey;
    type EncryptPubKey = T::EncryptPubKey;
    type PublicParameters = T::PublicParameters;
    type SecretSharingConfig = WeightedConfigBlstrs;

    fn get_public_key_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
    ) -> Self::DealtPubKeyShare {
        let weight = sc
            .get_player_weight(player)
            .expect("player id is in bounds");

        let mut dpk_share = Vec::with_capacity(weight);

        for i in 0..weight {
            let virtual_player = sc
                .get_virtual_player(player, i)
                .expect("i < weight holds by construction");
            dpk_share.push(T::get_public_key_share(
                &self.trx,
                sc.get_threshold_config(),
                &virtual_player,
            ));
        }

        dpk_share
    }

    fn get_dealt_public_key(&self) -> Self::DealtPubKey {
        T::get_dealt_public_key(&self.trx)
    }

    fn decrypt_own_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
        dk: &Self::DecryptPrivKey,
        pp: &Self::PublicParameters,
    ) -> (Self::DealtSecretKeyShare, Self::DealtPubKeyShare) {
        let weight = sc
            .get_player_weight(player)
            .expect("player id is in bounds");

        let mut weighted_dsk_share = Vec::with_capacity(weight);
        let mut weighted_dpk_share = Vec::with_capacity(weight);

        for i in 0..weight {
            let virtual_player = sc
                .get_virtual_player(player, i)
                .expect("i < weight holds by construction");
            let (dsk_share, dpk_share) = T::decrypt_own_share(
                &self.trx,
                sc.get_threshold_config(),
                &virtual_player,
                dk,
                pp,
            );
            weighted_dsk_share.push(dsk_share);
            weighted_dpk_share.push(dpk_share);
        }

        (weighted_dsk_share, weighted_dpk_share)
    }
}

impl<T: Transcript + TranscriptCore<SecretSharingConfig = ThresholdConfigBlstrs>> Transcript
    for GenericWeighting<T>
{
    type InputSecret = T::InputSecret;
    type SigningPubKey = T::SigningPubKey;
    type SigningSecretKey = T::SigningSecretKey;

    fn dst() -> Vec<u8> {
        let mut result = b"WEIGHTED_".to_vec();
        result.extend(T::dst());
        result
    }

    fn scheme_name() -> String {
        format!("generic_weighted_{}", T::scheme_name())
    }

    fn deal<A: Serialize + Clone, R: RngCore + CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        ssk: &Self::SigningSecretKey,
        spk: &Self::SigningPubKey,
        eks: &[Self::EncryptPubKey],
        s: &Self::InputSecret,
        aux: &A,
        dealer: &Player,
        rng: &mut R,
    ) -> Self {
        // WARNING: 某些 PVSS scheme 中重复 encryption key 不安全；调用方必须确认底层 scheme 允许。
        let duplicated_eks = GenericWeighting::<T>::to_weighted_encryption_keys(sc, eks);

        GenericWeighting {
            trx: T::deal(
                sc.get_threshold_config(),
                pp,
                ssk,
                spk,
                &duplicated_eks,
                s,
                aux,
                dealer,
                rng,
            ),
        }
    }

    fn get_dealers(&self) -> Vec<Player> {
        T::get_dealers(&self.trx)
    }

    fn generate<R>(sc: &Self::SecretSharingConfig, pp: &Self::PublicParameters, rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng,
    {
        GenericWeighting {
            trx: T::generate(sc.get_threshold_config(), pp, rng),
        }
    }
}

impl<T: AggregatableTranscript> AggregatableTranscript for GenericWeighting<T>
where
    T: Aggregatable<SecretSharingConfig = ThresholdConfigBlstrs>,
    T: Transcript<SecretSharingConfig = ThresholdConfigBlstrs>,
{
    fn verify<A: Serialize + Clone>(
        &self,
        sc: &<Self as TranscriptCore>::SecretSharingConfig,
        pp: &Self::PublicParameters,
        spk: &[Self::SigningPubKey],
        eks: &[Self::EncryptPubKey],
        aux: &[A],
    ) -> anyhow::Result<()> {
        let duplicated_eks = GenericWeighting::<T>::to_weighted_encryption_keys(sc, eks);

        T::verify(
            &self.trx,
            sc.get_threshold_config(),
            pp,
            spk,
            &duplicated_eks,
            aux,
        )
    }
}

impl<T> Aggregatable for GenericWeighting<T>
where
    T: AggregatableTranscript
        + Aggregatable<SecretSharingConfig = ThresholdConfigBlstrs>
        + Transcript
        + TranscriptCore<SecretSharingConfig = ThresholdConfigBlstrs>,
    T::Aggregated: Aggregated<T>,
{
    type Aggregated = GenericWeighting<T::Aggregated>;
    type SecretSharingConfig = WeightedConfig<ThresholdConfigBlstrs>;

    fn to_aggregated(&self) -> Self::Aggregated {
        GenericWeighting {
            trx: self.trx.to_aggregated(),
        }
    }
}

impl<T> Aggregated<GenericWeighting<T>> for GenericWeighting<T::Aggregated>
where
    T: AggregatableTranscript
        + Aggregatable<SecretSharingConfig = ThresholdConfigBlstrs>
        + Transcript
        + TranscriptCore<SecretSharingConfig = ThresholdConfigBlstrs>,
    T::Aggregated: Aggregated<T>,
{
    fn aggregate_with(
        &mut self,
        sc: &WeightedConfig<ThresholdConfigBlstrs>,
        other: &GenericWeighting<T>,
    ) -> anyhow::Result<()> {
        // `self.trx` 是 `T::Aggregated`，`other.trx` 是 `T`。
        // 将 `other.trx` 聚合进 `self.trx`。
        self.trx
            .aggregate_with(sc.get_threshold_config(), &other.trx)?;
        Ok(())
    }

    fn normalize(self) -> GenericWeighting<T> {
        // 将 `T::Aggregated` 转回 `T`。
        GenericWeighting {
            trx: self.trx.normalize(),
        }
    }
}

impl<T: MalleableTranscript + TranscriptCore<SecretSharingConfig = ThresholdConfigBlstrs>>
    MalleableTranscript for GenericWeighting<T>
{
    fn maul_signature<A: Serialize + Clone>(
        &mut self,
        ssk: &Self::SigningSecretKey,
        aux: &A,
        dealer: &Player,
    ) {
        <T as MalleableTranscript>::maul_signature(&mut self.trx, ssk, aux, dealer);
    }
}
