// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{pvss::chunky::chunked_elgamal_pp, traits, Scalar};
use aptos_crypto::{
    arkworks,
    arkworks::serialization::{ark_de, ark_se},
    CryptoMaterialError, Uniform, ValidCryptoMaterial,
};
use aptos_crypto_derive::{SilentDebug, SilentDisplay};
use ark_ec::{pairing::Pairing, CurveGroup};
use ark_ff::PrimeField;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};
use std::ops::Mul;

/// 用于为每个 PVSS player 加密 dealt secret share 的 *encryption public key*。
/// 它必须与该 player 的 `DecryptPrivKey` 和 transcript 中的 player index 对应。
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct EncryptPubKey<E: Pairing> {
    /// group element $H^{dk^{-1}} \in G_1$。
    #[serde(serialize_with = "ark_se", deserialize_with = "ark_de")]
    pub(crate) ek: E::G1Affine,
}

impl<E: Pairing> ValidCryptoMaterial for EncryptPubKey<E> {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.ek.serialize_compressed(&mut bytes).unwrap();
        bytes
    }
}

impl<E: Pairing> TryFrom<&[u8]> for EncryptPubKey<E> {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let ek = <E::G1Affine as CanonicalDeserialize>::deserialize_compressed(bytes)
            .map_err(|_| CryptoMaterialError::DeserializationError)?;

        Ok(EncryptPubKey { ek })
    }
}

impl From<&aptos_crypto::bls12381::PublicKey> for EncryptPubKey<ark_bls12_381::Bls12_381> {
    fn from(value: &aptos_crypto::bls12381::PublicKey) -> Self {
        Self {
            // `aptos_crypto::bls12381::PublicKey` 应始终序列化为有效的 bls12-381 曲线点。
            ek: <ark_bls12_381::Bls12_381 as ark_ec::pairing::Pairing>::G1Affine::deserialize_compressed(&value.to_bytes()[..]).unwrap()
        }
    }
}

/// 每个 PVSS player 用来解密自己 dealt secret share 的 *decryption secret key*。
/// secret key 不应被跨 player 或跨 session 复用，除非上层协议明确证明该复用安全。
#[derive(SilentDisplay, SilentDebug)]
pub struct DecryptPrivKey<E: Pairing> {
    /// scalar $dk \in F$。
    pub(crate) dk: E::ScalarField,
}

impl<E: Pairing> Uniform for DecryptPrivKey<E> {
    fn generate<R>(rng: &mut R) -> Self
    where
        R: rand_core::RngCore + rand::Rng + rand_core::CryptoRng + rand::CryptoRng,
    {
        DecryptPrivKey::<E> {
            dk: arkworks::random::sample_field_element(rng),
        }
    }
}

impl<E: Pairing> traits::Convert<EncryptPubKey<E>, chunked_elgamal_pp::PublicParameters<E::G1>>
    for DecryptPrivKey<E>
{
    /// 根据 decryption key $dk$ 计算关联 encryption key $H^{dk}$。
    /// `pp_elgamal` 必须来自同一 chunky `PublicParameters`。
    fn to(&self, pp_elgamal: &chunked_elgamal_pp::PublicParameters<E::G1>) -> EncryptPubKey<E> {
        EncryptPubKey::<E> {
            ek: pp_elgamal.pubkey_base().mul(self.dk).into_affine(),
        }
    }
}

impl From<&aptos_crypto::bls12381::PrivateKey> for DecryptPrivKey<ark_bls12_381::Bls12_381> {
    fn from(value: &aptos_crypto::bls12381::PrivateKey) -> Self {
        Self {
            dk: <ark_bls12_381::Bls12_381 as ark_ec::pairing::Pairing>::ScalarField::from_be_bytes_mod_order(&value.to_bytes())
        }
    }
}

#[allow(non_snake_case)]
#[derive(Serialize, Clone, Debug, PartialEq, Eq)]
pub struct DealtPubKey<E: Pairing> {
    /// group element $G \in G_2$。
    #[serde(serialize_with = "ark_se")]
    G: E::G2Affine,
}

#[allow(non_snake_case)]
impl<E: Pairing> DealtPubKey<E> {
    pub fn new(G: E::G2Affine) -> Self {
        Self { G }
    }

    pub fn as_g2(&self) -> E::G2Affine {
        self.G
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DealtPubKeyShare<E: Pairing>(pub(crate) DealtPubKey<E>); // TODO: 从 `das` 复制而来，后续需要复核。

impl<E: Pairing> DealtPubKeyShare<E> {
    pub fn new(dealt_pk: DealtPubKey<E>) -> Self {
        DealtPubKeyShare(dealt_pk)
    }

    pub fn as_g2(&self) -> E::G2Affine {
        self.0.as_g2()
    }
}

// TODO: 未来可能改成真实 struct，以便携带更明确的 share 语义。
#[allow(type_alias_bounds)]
pub type DealtSecretKey<F: PrimeField> = Scalar<F>;
#[allow(type_alias_bounds)]
pub type DealtSecretKeyShare<F: PrimeField> = Scalar<F>;

#[cfg(test)]
mod tests {
    use super::{DecryptPrivKey, EncryptPubKey};
    use crate::pvss::{chunky::chunked_elgamal_pp::PublicParameters, traits::Convert};
    use aptos_crypto::{
        bls12381::{PrivateKey, PublicKey},
        Uniform,
    };
    use ark_bls12_381::Bls12_381;
    use rand::thread_rng;

    #[test]
    fn test_conversion_from_blst_types() {
        let mut rng = thread_rng();
        let sk: PrivateKey = PrivateKey::generate(&mut rng);
        let pk: PublicKey = PublicKey::from(&sk);

        let decryption_key: DecryptPrivKey<Bls12_381> = DecryptPrivKey::from(&sk);
        let encryption_key_from_decryption_key: EncryptPubKey<Bls12_381> =
            decryption_key.to(&PublicParameters::new(3));

        let encryption_key_from_blst_pk = EncryptPubKey::from(&pk);

        assert_eq!(
            encryption_key_from_decryption_key,
            encryption_key_from_blst_pk
        );
    }
}
