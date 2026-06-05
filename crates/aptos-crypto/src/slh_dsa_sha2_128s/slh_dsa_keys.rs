// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件为 SLH-DSA-SHA2-128s private keys 和 public keys 实现相关 trait。

#[cfg(any(test, feature = "fuzzing"))]
use crate::test_utils::{self, KeyPair};
use crate::{
    hash::CryptoHash,
    slh_dsa_sha2_128s::{Signature, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH},
    traits::{PrivateKey as PrivateKeyTrait, PublicKey as PublicKeyTrait, *},
};
use aptos_crypto_derive::{key_name, DeserializeKey, SerializeKey, SilentDebug, SilentDisplay};
use core::convert::TryFrom;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
use serde::Serialize;
use slh_dsa::{Sha2_128s, SigningKey as SlhDsaSigningKey, VerifyingKey as SlhDsaVerifyingKey};
use std::fmt;

/// SLH-DSA-SHA2-128s private key（signing key）。
#[derive(DeserializeKey, SerializeKey, SilentDebug, SilentDisplay, PartialEq, Eq)]
#[key_name("SlhDsa_Sha2_128s_PrivateKey")]
pub struct PrivateKey(pub(crate) SlhDsaSigningKey<Sha2_128s>);

#[cfg(feature = "assert-private-keys-not-cloneable")]
static_assertions::assert_not_impl_any!(PrivateKey: Clone);

#[cfg(any(test, feature = "cloneable-private-keys"))]
impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        // 比反序列化更高效；反序列化会较慢地重新计算 PK root。
        let sk_bytes: &[u8] = &(self.0.to_bytes());
        let signing_key = SlhDsaSigningKey::<Sha2_128s>::try_from(sk_bytes).unwrap();
        PrivateKey(signing_key)
    }
}

/// SLH-DSA-SHA2-128s public key（verifying key）。
#[derive(DeserializeKey, Clone, SerializeKey, PartialEq, Eq)]
#[key_name("SlhDsa_Sha2_128s_PublicKey")]
pub struct PublicKey(pub(crate) SlhDsaVerifyingKey<Sha2_128s>);

#[cfg(any(test, feature = "fuzzing"))]
impl<'a> arbitrary::Arbitrary<'a> for PublicKey {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes: [u8; PUBLIC_KEY_LENGTH] = u.arbitrary()?;
        PublicKey::from_bytes_unchecked(&bytes).map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

impl PrivateKey {
    /// PrivateKey 的长度。
    pub const LENGTH: usize = PRIVATE_KEY_LENGTH;

    /// 序列化 PrivateKey。
    /// 仅返回前 PRIVATE_KEY_LENGTH 字节（48 字节），其中包含 SK seed、PRF seed 和 PK seed。
    /// PK root 属于 public key material，因此被排除。
    pub fn to_bytes(&self) -> Vec<u8> {
        let full_bytes = self.0.to_bytes();
        // 只提取前 PRIVATE_KEY_LENGTH 字节（三个 16 字节 seed）。
        // 完整序列化包含 PK root，这里将其排除。
        full_bytes[..PRIVATE_KEY_LENGTH].to_vec()
    }

    /// 反序列化 PrivateKey：除长度检查外没有其他验证检查。
    /// 输入字节应为 PRIVATE_KEY_LENGTH（48 字节）：三个 16 字节 seed。
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<PrivateKey, CryptoMaterialError> {
        if bytes.len() != PRIVATE_KEY_LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        // SLH-DSA private key generation 需要 sk_seed、sk_prf 和 pk_seed（各 16 字节）。
        // 将 48 字节输入拆分为三个 16 字节 seed。
        let sk_seed: [u8; 16] = bytes[0..16]
            .try_into()
            .map_err(|_| CryptoMaterialError::WrongLengthError)?;
        let sk_prf: [u8; 16] = bytes[16..32]
            .try_into()
            .map_err(|_| CryptoMaterialError::WrongLengthError)?;
        let pk_seed: [u8; 16] = bytes[32..48]
            .try_into()
            .map_err(|_| CryptoMaterialError::WrongLengthError)?;

        let signing_key =
            SlhDsaSigningKey::<Sha2_128s>::slh_keygen_internal(&sk_seed, &sk_prf, &pk_seed);

        Ok(PrivateKey(signing_key))
    }

    /// 私有函数，用于减少 SigningKey 实现中不同 sign 方法之间的重复代码。
    /// 该函数应保持私有，避免调用方绕过类型化签名入口。
    fn sign_arbitrary_message(&self, message: &[u8]) -> Signature {
        use slh_dsa::signature::Signer;
        // NOTE: 为对冲 fault attacks，可使用
        // RandomizedSigner::<slh_dsa::Signature<Sha2_128s>>::sign_with_rng()。
        let signature = Signer::<slh_dsa::Signature<Sha2_128s>>::sign(&self.0, message);
        Signature(signature)
    }
}

impl PublicKey {
    /// 序列化 PublicKey。
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// 反序列化 PublicKey，检查预期 key size，并确认它是有效 public key。
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<PublicKey, CryptoMaterialError> {
        if bytes.len() != PUBLIC_KEY_LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        // VerifyingKey 使用 TryFrom<&[u8]> 进行反序列化。
        match SlhDsaVerifyingKey::<Sha2_128s>::try_from(bytes) {
            Ok(verifying_key) => Ok(PublicKey(verifying_key)),
            Err(_) => Err(CryptoMaterialError::DeserializationError),
        }
    }
}

///////////////////////
// PrivateKey Traits //
///////////////////////

impl PrivateKeyTrait for PrivateKey {
    type PublicKeyMaterial = PublicKey;
}

impl SigningKey for PrivateKey {
    type SignatureMaterial = Signature;
    type VerifyingKeyMaterial = PublicKey;

    fn sign<T: CryptoHash + Serialize>(
        &self,
        message: &T,
    ) -> Result<Signature, CryptoMaterialError> {
        Ok(PrivateKey::sign_arbitrary_message(
            self,
            signing_message(message)?.as_ref(),
        ))
    }

    #[cfg(any(test, feature = "fuzzing"))]
    fn sign_arbitrary_message(&self, message: &[u8]) -> Signature {
        PrivateKey::sign_arbitrary_message(self, message)
    }
}

impl Uniform for PrivateKey {
    /// 从 cryptographically-secure RNG 生成随机 private key。
    fn generate<R>(rng: &mut R) -> Self
    where
        R: ::rand::RngCore + ::rand::CryptoRng + ::rand_core::CryptoRng + ::rand_core::RngCore,
    {
        // 直接使用 RNG 生成随机 SigningKey。
        // slh-dsa crate 期望一个实现 signature crate 中 CryptoRng 的类型。
        // 这里创建 adapter 来实现所需 trait。
        use slh_dsa::signature::rand_core::{TryCryptoRng as SlhTryCryptoRng, TryRng as SlhTryRng};

        struct RngAdapter<
            'a,
            R: ::rand::RngCore + ::rand::CryptoRng + ::rand_core::CryptoRng + ::rand_core::RngCore,
        >(&'a mut R);

        impl<'a, R: ::rand::RngCore + ::rand::CryptoRng> SlhTryRng for RngAdapter<'a, R> {
            type Error = core::convert::Infallible;

            fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
                Ok(self.0.next_u32())
            }

            fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
                Ok(self.0.next_u64())
            }

            fn try_fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), Self::Error> {
                self.0.fill_bytes(dest);
                Ok(())
            }
        }

        impl<'a, R: ::rand::RngCore + ::rand::CryptoRng> SlhTryCryptoRng for RngAdapter<'a, R> {}

        let mut adapter = RngAdapter(rng);
        let signing_key = SlhDsaSigningKey::<Sha2_128s>::new(&mut adapter);
        PrivateKey(signing_key)
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = CryptoMaterialError;

    /// 反序列化 PrivateKey。此方法会检查 private key 有效性，即 key 长度正确。
    fn try_from(bytes: &[u8]) -> std::result::Result<PrivateKey, CryptoMaterialError> {
        PrivateKey::from_bytes_unchecked(bytes)
    }
}

impl Length for PrivateKey {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl ValidCryptoMaterial for PrivateKey {
    const AIP_80_PREFIX: &'static str = "slh-dsa-sha2-128s-priv-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

//////////////////////
// PublicKey Traits //
//////////////////////

// 实现 From<&PrivateKey<...>>，可更自然地派生 public key。
impl From<&PrivateKey> for PublicKey {
    fn from(private_key: &PrivateKey) -> Self {
        // SigningKey 结构包含可访问的 public key（即 `VerifyingKey`）。
        let verifying_key = private_key.0.as_ref().clone();
        PublicKey(verifying_key)
    }
}

// 由此推导 PublicKey。
impl PublicKeyTrait for PublicKey {
    type PrivateKeyMaterial = PrivateKey;
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_pubkey = self.to_bytes();
        state.write(&encoded_pubkey);
    }
}

impl VerifyingKey for PublicKey {
    type SignatureMaterial = Signature;
    type SigningKeyMaterial = PrivateKey;
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slh_dsa_sha2_128s::PublicKey({})", self)
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = CryptoMaterialError;

    /// 反序列化 PublicKey。
    fn try_from(bytes: &[u8]) -> std::result::Result<PublicKey, CryptoMaterialError> {
        PublicKey::from_bytes_unchecked(bytes)
    }
}

impl Length for PublicKey {
    fn length(&self) -> usize {
        PUBLIC_KEY_LENGTH
    }
}

impl ValidCryptoMaterial for PublicKey {
    const AIP_80_PREFIX: &'static str = "slh-dsa-sha2-128s-pub-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

/////////////
// Fuzzing //
/////////////

/// 从 seed 产生均匀随机的 SLH-DSA-SHA2-128s keypair。
#[cfg(any(test, feature = "fuzzing"))]
pub fn keypair_strategy(
) -> impl proptest::strategy::Strategy<Value = KeyPair<PrivateKey, PublicKey>> {
    test_utils::uniform_keypair_strategy::<PrivateKey, PublicKey>()
}

/// 产生均匀随机的 SLH-DSA-SHA2-128s public key。
#[cfg(any(test, feature = "fuzzing"))]
impl proptest::arbitrary::Arbitrary for PublicKey {
    type Parameters = ();
    type Strategy = proptest::strategy::BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        crate::test_utils::uniform_keypair_strategy::<PrivateKey, PublicKey>()
            .prop_map(|v| v.public_key)
            .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::traits::{Signature as SignatureTrait, Uniform};

    #[test]
    fn test_private_key_serialization_wrong_length() {
        // 测试错误长度反序列化会失败。
        let too_short = [0u8; PRIVATE_KEY_LENGTH - 1];
        assert!(
            PrivateKey::try_from(&too_short[..]).is_err(),
            "Should reject keys that are too short"
        );

        let too_long = [0u8; PRIVATE_KEY_LENGTH + 1];
        assert!(
            PrivateKey::try_from(&too_long[..]).is_err(),
            "Should reject keys that are too long"
        );
    }

    #[test]
    fn test_private_key_serialization_different_keys() {
        // 测试不同字节会产生不同 key。
        let sk_bytes_1 = [0x01u8; PRIVATE_KEY_LENGTH];
        let sk_bytes_2 = [0x02u8; PRIVATE_KEY_LENGTH];

        let key1 =
            PrivateKey::try_from(&sk_bytes_1[..]).expect("Should create key from sk_bytes_1");
        let key2 =
            PrivateKey::try_from(&sk_bytes_2[..]).expect("Should create key from sk_bytes_2");

        // 获取 public keys。
        let pubkey1: PublicKey = (&key1).into();
        let pubkey2: PublicKey = (&key2).into();

        // 不同字节应产生不同 public keys。
        assert_ne!(
            pubkey1.to_bytes(),
            pubkey2.to_bytes(),
            "Different seed bytes should produce different public keys"
        );
    }

    #[test]
    fn test_private_key_generate_and_use() {
        // 测试生成的 key 可用于签名和验证。
        let mut rng = rand::thread_rng();
        let key = PrivateKey::generate(&mut rng);

        let pubkey: PublicKey = (&key).into();
        let test_message = b"test message";

        // 签名消息。
        let signature = key.sign_arbitrary_message(test_message);

        // 验证 signature。
        assert!(
            signature
                .verify_arbitrary_msg(test_message, &pubkey)
                .is_ok(),
            "Generated key should produce valid signatures"
        );

        // 验证错误消息会失败。
        assert!(
            signature
                .verify_arbitrary_msg(b"wrong message", &pubkey)
                .is_err(),
            "Signature should not verify for wrong message"
        );
    }

    #[test]
    fn test_private_key_uniform_generation_different() {
        // 测试通过 Uniform trait 随机生成的两个 private keys 不同。
        let mut rng = rand::thread_rng();
        let key1 = PrivateKey::generate(&mut rng);
        let key2 = PrivateKey::generate(&mut rng);

        // 确认两个 key 不同。
        assert_ne!(
            key1, key2,
            "Two randomly generated private keys should be different"
        );

        // 同时验证它们的序列化字节不同。
        assert_ne!(
            key1.to_bytes(),
            key2.to_bytes(),
            "Serialized bytes of two randomly generated keys should be different"
        );

        // 验证它们的 public keys 也不同。
        let pubkey1: PublicKey = (&key1).into();
        let pubkey2: PublicKey = (&key2).into();
        assert_ne!(
            pubkey1, pubkey2,
            "Public keys derived from two different private keys should be different"
        );
    }

    #[test]
    fn test_private_key_serialization_round_trip() {
        // 创建随机 key。
        // 测试生成的 key 可用于签名和验证。
        let mut rng = rand::thread_rng();
        let original_sk = PrivateKey::generate(&mut rng);

        // 序列化 key。
        let sk_bytes = original_sk.to_bytes();

        // 验证 sk_bytes 长度为 PRIVATE_KEY_LENGTH。
        assert_eq!(
            sk_bytes.len(),
            PRIVATE_KEY_LENGTH,
            "Serialized key should be exactly PRIVATE_KEY_LENGTH bytes"
        );

        // 反序列化 key。
        let deserialized_sk = PrivateKey::try_from(&sk_bytes[..])
            .expect("Should be able to deserialize key from sk_bytes bytes");

        // 验证 key 相同，且产生相同 public key。
        assert_eq!(
            original_sk.to_bytes(),
            deserialized_sk.to_bytes(),
            "Keys should be the same"
        );

        let original_pubkey: PublicKey = (&original_sk).into();
        let deserialized_pubkey: PublicKey = (&deserialized_sk).into();
        assert_eq!(
            original_pubkey.to_bytes(),
            deserialized_pubkey.to_bytes(),
            "Deserialized key should produce the same public key"
        );
    }

    #[test]
    fn test_public_key_serialization_round_trip() {
        // 选择随机 SK。
        let mut rng = rand::thread_rng();
        let sk = PrivateKey::generate(&mut rng);

        // 获取对应 PK。
        let original_pk: PublicKey = (&sk).into();

        // 序列化 PK。
        let pk_bytes = original_pk.to_bytes();

        // 验证 pk_bytes 长度为 PUBLIC_KEY_LENGTH。
        assert_eq!(
            pk_bytes.len(),
            PUBLIC_KEY_LENGTH,
            "Serialized public key should be exactly PUBLIC_KEY_LENGTH bytes"
        );

        // 反序列化回来。
        let deserialized_pk = PublicKey::try_from(&pk_bytes[..])
            .expect("Should be able to deserialize public key from bytes");

        assert_eq!(
            original_pk, deserialized_pk,
            "Deserialized public key should be equal to the original"
        );
    }

    #[test]
    fn test_signature_serialization_round_trip() {
        // 选择随机 keypair。
        let mut rng = rand::thread_rng();
        let sk = PrivateKey::generate(&mut rng);
        let pk: PublicKey = (&sk).into();

        let message = [0x42u8; 32];

        // 签名消息并验证 signature。
        let original_sig = sk.sign_arbitrary_message(&message);
        assert!(
            original_sig.verify_arbitrary_msg(&message, &pk).is_ok(),
            "Original signature should verify correctly"
        );

        // 序列化 signature。
        let sig_bytes = original_sig.to_bytes();

        // 验证 sig_bytes 长度为 SIGNATURE_LENGTH。
        assert_eq!(
            sig_bytes.len(),
            Signature::LENGTH,
            "Serialized signature should be exactly SIGNATURE_LENGTH bytes"
        );

        // 反序列化回来。
        let deserialized_sig = Signature::try_from(&sig_bytes[..])
            .expect("Should be able to deserialize signature from bytes");

        // assert_eq 两个 signatures。
        assert_eq!(
            original_sig, deserialized_sig,
            "Deserialized signature should be equal to the original"
        );

        // 同时验证反序列化后的 signature 仍能通过验证。
        assert!(
            deserialized_sig.verify_arbitrary_msg(&message, &pk).is_ok(),
            "Deserialized signature should still verify correctly"
        );
    }

    #[test]
    fn test_private_key_clone() {
        // 生成随机 private key。
        let mut rng = rand::thread_rng();
        let original_key = PrivateKey::generate(&mut rng);

        // 克隆 private key。
        let cloned_key = original_key.clone();

        // 断言克隆 key 与原始 key 相等。
        assert_eq!(
            original_key, cloned_key,
            "Cloned private key should be equal to the original"
        );
    }

    #[test]
    fn test_signing_is_deterministic() {
        // 生成随机 private key。
        let mut rng = rand::thread_rng();
        let key = PrivateKey::generate(&mut rng);

        // 创建测试消息。
        let message = b"test message for deterministic signing";

        // 使用同一 key 对同一消息签名两次。
        let signature1 = key.sign_arbitrary_message(message);
        let signature2 = key.sign_arbitrary_message(message);

        // 断言两个 signatures 完全相同，验证 deterministic signing 路径。
        assert_eq!(
            signature1, signature2,
            "Signing the same message twice should produce identical signatures"
        );

        // 同时通过字节比较验证 signatures 相等。
        assert_eq!(
            signature1.to_bytes(),
            signature2.to_bytes(),
            "Signature bytes should be identical for the same message"
        );
    }
}
