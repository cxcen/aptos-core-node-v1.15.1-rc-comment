// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件为 Secp256r1 ECDSA private keys 和 public keys 实现相关 trait。

#[cfg(any(test, feature = "fuzzing"))]
use crate::test_utils::{self, KeyPair};
use crate::{
    hash::CryptoHash,
    secp256r1_ecdsa::{Signature, ORDER, PRIVATE_KEY_LENGTH, PUBLIC_KEY_LENGTH},
    traits::{PrivateKey as PrivateKeyTrait, PublicKey as PublicKeyTrait, *},
};
use aptos_crypto_derive::{key_name, DeserializeKey, SerializeKey, SilentDebug, SilentDisplay};
use core::convert::TryFrom;
use num_bigint::BigUint;
use num_integer::Integer;
use p256::{self, ecdsa::signature::Signer};
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
use serde::Serialize;
use std::fmt;

/// secp256r1_ecdsa private key。
#[derive(DeserializeKey, SerializeKey, SilentDebug, SilentDisplay)]
#[key_name("Secp256r1EcdsaPrivateKey")]
pub struct PrivateKey(pub(crate) p256::ecdsa::SigningKey);

#[cfg(feature = "assert-private-keys-not-cloneable")]
static_assertions::assert_not_impl_any!(PrivateKey: Clone);

#[cfg(any(test, feature = "cloneable-private-keys"))]
impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        let serialized: &[u8] = &(self.to_bytes());
        PrivateKey::try_from(serialized).unwrap()
    }
}

/// secp256r1_ecdsa public key。
#[derive(DeserializeKey, Clone, SerializeKey)]
#[key_name("Secp256r1EcdsaPublicKey")]
pub struct PublicKey(pub(crate) p256::ecdsa::VerifyingKey);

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

    /// 序列化 PrivateKey。使用 SEC1 serialization format。
    pub fn to_bytes(&self) -> [u8; PRIVATE_KEY_LENGTH] {
        self.0.to_bytes().into()
    }

    /// 反序列化 PrivateKey。除预期 key size 外，不执行额外验证检查。
    /// 使用 SEC1 serialization format，字节应为 big-endian 形式。
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<PrivateKey, CryptoMaterialError> {
        match p256::ecdsa::SigningKey::from_slice(bytes) {
            Ok(p256_secret_key) => Ok(PrivateKey(p256_secret_key)),
            Err(_) => Err(CryptoMaterialError::DeserializationError),
        }
    }

    /// 私有函数，用于减少 SigningKey 实现中不同 sign 方法之间的重复代码。
    /// 该函数应保持私有，避免调用方绕过类型化签名入口。
    /// 此函数使用 `RustCrypto` secp256r1_ecdsa 签名库；截至 0.13.2 版本，
    /// 该库使用 SHA2-256 作为 hashing algorithm。
    fn sign_arbitrary_message(&self, message: &[u8]) -> Signature {
        let secret_key = &self.0;
        let sig = Signature(secret_key.sign(message.as_ref()));
        Signature::make_canonical(&sig)
    }
}

impl PublicKey {
    /// 序列化 PublicKey。使用 SEC1 serialization format。
    pub fn to_bytes(&self) -> [u8; PUBLIC_KEY_LENGTH] {
        // RustCrypto P256 的 `to_sec1_bytes` 调用不应返回错误长度的数组并导致 panic。
        (*self.0.to_sec1_bytes()).try_into().unwrap()
    }

    /// 反序列化 P256PublicKey，检查预期 key size，并确认它是有效 curve point。
    /// 使用 SEC1 serialization format。
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<PublicKey, CryptoMaterialError> {
        match p256::ecdsa::VerifyingKey::from_sec1_bytes(bytes) {
            Ok(p256_public_key) => Ok(PublicKey(p256_public_key)),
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
    // 返回一个随机 field element 作为 private key，其分布与均匀随机不可区分。
    // 这里使用一个 workaround 来绕过 `aptos-crypto` RngCore trait 与 `RustCrypto`
    // RngCore trait 的不兼容。
    fn generate<R>(rng: &mut R) -> Self
    where
        R: ::rand::RngCore + ::rand::CryptoRng + ::rand_core::CryptoRng + ::rand_core::RngCore,
    {
        let mut bytes = [0u8; PRIVATE_KEY_LENGTH * 2];
        rng.fill_bytes(&mut bytes);
        let bignum = BigUint::from_bytes_be(&bytes[..]);
        let order = BigUint::from_bytes_be(&ORDER);
        let remainder = bignum.mod_floor(&order);
        PrivateKey::from_bytes_unchecked(&remainder.to_bytes_be()).unwrap()
    }
}

impl PartialEq<Self> for PrivateKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for PrivateKey {}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = CryptoMaterialError;

    /// 反序列化 PrivateKey。此方法会检查 private key 有效性，即 key 长度正确。
    fn try_from(bytes: &[u8]) -> std::result::Result<PrivateKey, CryptoMaterialError> {
        // 注意，唯一要求是 key 大小为 32 字节；这一点已在 p256::ecdsa::SigningKey
        // 反序列化过程中检查。
        PrivateKey::from_bytes_unchecked(bytes)
    }
}

impl Length for PrivateKey {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl ValidCryptoMaterial for PrivateKey {
    const AIP_80_PREFIX: &'static str = "secp256r1-priv-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl Genesis for PrivateKey {
    fn genesis() -> Self {
        let mut buf = [0u8; PRIVATE_KEY_LENGTH];
        buf[PRIVATE_KEY_LENGTH - 1] = 1;
        Self::try_from(buf.as_ref()).unwrap()
    }
}

//////////////////////
// PublicKey Traits //
//////////////////////

// 实现 From<&PrivateKey<...>>，可更自然地派生 public key。
impl From<&PrivateKey> for PublicKey {
    fn from(private_key: &PrivateKey) -> Self {
        let secret = &private_key.0;
        let public: p256::ecdsa::VerifyingKey = secret.into();
        PublicKey(public)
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

// 上面的 hash 实现需要这些实现。
impl PartialEq for PublicKey {
    fn eq(&self, other: &PublicKey) -> bool {
        self.to_bytes() == other.to_bytes()
    }
}

impl Eq for PublicKey {}

// 通过指向 signature material 推导 VerifyingKey，
// 从而获得执行 `pubkey.validate(msg, signature)` 的能力。
impl VerifyingKey for PublicKey {
    type SignatureMaterial = Signature;
    type SigningKeyMaterial = PrivateKey;
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0.to_sec1_bytes()))
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secp256r1_ecdsa::PublicKey({})", self)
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
    const AIP_80_PREFIX: &'static str = "secp256r1-pub-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

/////////////
// Fuzzing //
/////////////

/// 从 seed 产生均匀随机的 secp256r1_ecdsa keypair。
#[cfg(any(test, feature = "fuzzing"))]
pub fn keypair_strategy() -> impl Strategy<Value = KeyPair<PrivateKey, PublicKey>> {
    test_utils::uniform_keypair_strategy::<PrivateKey, PublicKey>()
}

/// 产生均匀随机的 secp256r1_ecdsa public key。
#[cfg(any(test, feature = "fuzzing"))]
impl proptest::arbitrary::Arbitrary for PublicKey {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        crate::test_utils::uniform_keypair_strategy::<PrivateKey, PublicKey>()
            .prop_map(|v| v.public_key)
            .boxed()
    }
}
