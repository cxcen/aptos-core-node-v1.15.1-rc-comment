// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pvss::{
    test_utils::NoAux,
    traits::{transcript::HasAggregatableSubtranscript, Transcript, TranscriptCore},
};
use anyhow::{anyhow, Result};
use aptos_crypto::{
    bls12381, player::Player, CryptoMaterialError, Signature, SigningKey, Uniform,
    ValidCryptoMaterial,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};

/// 从 non-malleable PVSS 到 signed non-malleable PVSS 的通用转换。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]

/// 应用该转换后的 transcript。
/// 它由原始 transcript 加上 BLS12-381 签名组成，签名覆盖 dealt public key 和 session id。
/// 调用方必须保证 `sid` 包含上层 DKG/PVSS session 的 replay protection 信息。
pub struct GenericSigning<T> {
    trs: T,
    sig: bls12381::Signature,
}

impl<T: Transcript> ValidCryptoMaterial for GenericSigning<T> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        // TODO: 返回 `Result<Vec<u8>>` 并映射到 `CryptoMaterialError::DeserializationError`
        // 可能更一致。
        bcs::to_bytes(&self).expect("Unexpected error during PVSS transcript serialization")
    }
}

impl<T: Transcript> TryFrom<&[u8]> for GenericSigning<T> {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<GenericSigning<T>>(bytes)
            .map_err(|_| CryptoMaterialError::DeserializationError)
    }
}

#[derive(Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct SessionContribution<C, S> {
    pub contrib: C, // 待签名的 transcript contribution，即 dealt public key。
    pub sid: S,     // session id，由上层协议定义。
}

impl<
        T: Transcript<SigningPubKey = bls12381::PublicKey, SigningSecretKey = bls12381::PrivateKey>,
    > TranscriptCore for GenericSigning<T>
{
    type DealtPubKey = T::DealtPubKey;
    type DealtPubKeyShare = T::DealtPubKeyShare;
    type DealtSecretKey = T::DealtSecretKey;
    type DealtSecretKeyShare = T::DealtSecretKeyShare;
    type DecryptPrivKey = T::DecryptPrivKey;
    type EncryptPubKey = T::EncryptPubKey;
    type PublicParameters = T::PublicParameters;
    type SecretSharingConfig = T::SecretSharingConfig;

    fn get_public_key_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
    ) -> Self::DealtPubKeyShare {
        T::get_public_key_share(&self.trs, sc, player)
    }

    fn get_dealt_public_key(&self) -> Self::DealtPubKey {
        T::get_dealt_public_key(&self.trs)
    }

    fn decrypt_own_share(
        &self,
        sc: &Self::SecretSharingConfig,
        player: &Player,
        dk: &Self::DecryptPrivKey,
        pp: &Self::PublicParameters,
    ) -> (Self::DealtSecretKeyShare, Self::DealtPubKeyShare) {
        T::decrypt_own_share(&self.trs, sc, player, dk, pp)
    }
}

/// 当前要求 `SigningPubKey` 和 `SigningSecretKey` 固定为 BLS12-381 类型，以便得到
/// `bls12381::Signature`；后续可以放宽该约束。
impl<
        T: Transcript<SigningPubKey = bls12381::PublicKey, SigningSecretKey = bls12381::PrivateKey>,
    > Transcript for GenericSigning<T>
{
    type InputSecret = T::InputSecret;
    type SigningPubKey = T::SigningPubKey;
    type SigningSecretKey = T::SigningSecretKey;

    fn dst() -> Vec<u8> {
        let mut result = b"SIGNED_".to_vec();
        result.extend(T::dst());
        result
    }

    fn scheme_name() -> String {
        format!("signed_{}", T::scheme_name())
    }

    fn deal<A: Serialize + Clone, R: rand_core::RngCore + rand_core::CryptoRng>(
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        ssk: &Self::SigningSecretKey,
        spk: &Self::SigningPubKey,
        eks: &[Self::EncryptPubKey],
        s: &Self::InputSecret,
        sid: &A,
        dealer: &Player,
        rng: &mut R,
    ) -> Self {
        let trs = T::deal(sc, pp, ssk, spk, eks, s, sid, dealer, rng);

        // 签名 dealt public key 和 session id，绑定 dealer 的 contribution。
        let sig = ssk
            .sign(&SessionContribution {
                contrib: trs.get_dealt_public_key(),
                sid,
            })
            .expect("signing of `chunky` PVSS transcript failed");

        GenericSigning { trs, sig }
    }

    fn get_dealers(&self) -> Vec<Player> {
        T::get_dealers(&self.trs)
    }

    fn generate<R>(sc: &Self::SecretSharingConfig, pp: &Self::PublicParameters, rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng,
    {
        let trs = T::generate(sc, pp, rng);

        let ssk = bls12381::PrivateKey::generate(rng);

        let sig = ssk
            .sign(&SessionContribution {
                contrib: trs.get_dealt_public_key(),
                sid: NoAux,
            })
            .expect("signing of PVSS transcript should have succeeded");

        GenericSigning { trs, sig }
    }
}

// 这里沿用 `Transcript` 的约束。
impl<
        T: HasAggregatableSubtranscript<
            SigningPubKey = bls12381::PublicKey,
            SigningSecretKey = bls12381::PrivateKey,
        >,
    > HasAggregatableSubtranscript for GenericSigning<T>
{
    type Subtranscript = T::Subtranscript;

    fn get_subtranscript(&self) -> Self::Subtranscript {
        T::get_subtranscript(&self.trs)
    }

    fn verify<A: Serialize + Clone, R: RngCore + CryptoRng>(
        &self,
        sc: &Self::SecretSharingConfig,
        pp: &Self::PublicParameters,
        spks: &[Self::SigningPubKey],
        eks: &[Self::EncryptPubKey],
        sid: &A,
        rng: &mut R,
    ) -> Result<()> {
        let dealers = self.get_dealers();
        let dealer = dealers
            .first()
            .ok_or_else(|| anyhow!("signed transcript has no dealers"))?;
        let idx = dealer.id;
        let spk = spks.get(idx).ok_or_else(|| {
            anyhow!(
                "dealer index {} out of range for spks (len {})",
                idx,
                spks.len()
            )
        })?;
        self.sig.verify(
            &SessionContribution {
                contrib: self.trs.get_dealt_public_key(),
                sid,
            },
            spk,
        )?;

        T::verify(&self.trs, sc, pp, spks, eks, sid, rng)
    }
}
