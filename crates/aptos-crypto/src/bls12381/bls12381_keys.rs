// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该模块提供 Boneh-Lynn-Shacham (BLS) aggregate signatures 使用的 private key 和
//! public key API（包括 individual signatures 和 multisignatures），底层基于
//! Barreto-Lynn-Scott BLS12-381 elliptic curves (<https://github.com/supranational/blst>)。
//!
//! `PublicKey` 结构既表示单个 signer 的 public key，也表示多个 signer 的 aggregate public key。
//! 在把该结构作为参数传入前，调用方应当*始终*通过 `ProofOfPossession::verify` 验证它的
//! proof-of-possession (PoP)。
//!
//! `PublicKey::aggregate` API 假设调用方已经验证所有给定 public key 的 proofs-of-possession，
//! 因而这些 public key 都是有效的 prime-order subgroup 元素。
//!
//! 通常，除 `ProofOfPossession::verify` 外，不应在未先验证 public key 的 PoP 时把它传给任何
//! 库函数。注意，通过 `PublicKey::aggregate` 得到的 aggregate public key 没有可验证的 PoP；
//! 它的安全假设是输入给该函数的所有 public key 都已经验证过 PoP。

use crate::{
    bls12381, bls12381::DST_BLS_SIG_IN_G2_WITH_POP, hash::CryptoHash, signing_message, traits,
    CryptoMaterialError, Genesis, Length, Uniform, ValidCryptoMaterial,
    ValidCryptoMaterialStringExt, VerifyingKey,
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{DeserializeKey, SerializeKey, SilentDebug, SilentDisplay};
use serde::Serialize;
use std::{convert::TryFrom, fmt};

#[derive(Clone, Eq, SerializeKey, DeserializeKey)]
/// BLS12381 public key。
pub struct PublicKey {
    pub(crate) pubkey: blst::min_pk::PublicKey,
    // NOTE: 为了尽量缩小该结构体大小，这里不保存 PoP。
    // 原因之一是这些 PK 会存储在 Merkle accumulator 的根中。
}

#[derive(SerializeKey, DeserializeKey, SilentDebug, SilentDisplay)]
/// BLS12381 private key。
pub struct PrivateKey {
    pub(crate) privkey: blst::min_pk::SecretKey,
}

//////////////////////////////////////////////////////
// Implementation of public-and-private key structs //
//////////////////////////////////////////////////////

impl PublicKey {
    /// 序列化后的 PublicKey 结构长度。
    // NOTE: 这里必须硬编码，因为库没有定义对应常量。
    pub const LENGTH: usize = 48;

    /// 序列化 PublicKey。
    pub fn to_bytes(&self) -> [u8; Self::LENGTH] {
        self.pubkey.to_bytes()
    }

    /// 对 public key 执行 subgroup-check（即验证 public key 是 prime-order subgroup 的元素，
    /// 且不是 identity element）。
    ///
    /// WARNING: `ProofOfPossession::verify` 验证该 public key 的 proof-of-possession (PoP) 时
    /// 会隐式执行 subgroup-check，因此大多数用例不应单独调用本函数。这里保留它是为了应对
    /// 需要手动检查的场景。
    pub fn subgroup_check(&self) -> Result<()> {
        self.pubkey.validate().map_err(|e| anyhow!("{:?}", e))
    }

    /// 将多个 signer 的 public key 聚合成 aggregate public key，之后可用于验证这些 signer
    /// 聚合得到的 multisig。
    ///
    /// WARNING: 本函数假设所有 public key 都已经验证过 proofs-of-possession，因此也已经完成
    /// group-check。
    pub fn aggregate(pubkeys: Vec<&Self>) -> Result<PublicKey> {
        let blst_pubkeys: Vec<_> = pubkeys.iter().map(|pk| &pk.pubkey).collect();

        // CRYPTONOTE(Alin): 这里假设 PK 已经验证过 PoP，因此也已经完成 subgroup-check。
        let aggpk = blst::min_pk::AggregatePublicKey::aggregate(&blst_pubkeys[..], false)
            .map_err(|e| anyhow!("{:?}", e))?;

        Ok(PublicKey {
            pubkey: aggpk.to_public_key(),
        })
    }
}

impl PrivateKey {
    /// 序列化后的 PrivateKey 结构长度。
    // NOTE: 这里必须硬编码，因为库没有定义对应常量。
    pub const LENGTH: usize = 32;

    /// 序列化 PrivateKey。
    pub fn to_bytes(&self) -> [u8; Self::LENGTH] {
        self.privkey.to_bytes()
    }
}

///////////////////////
// PrivateKey Traits //
///////////////////////

impl traits::PrivateKey for PrivateKey {
    type PublicKeyMaterial = PublicKey;
}

impl traits::SigningKey for PrivateKey {
    type SignatureMaterial = bls12381::Signature;
    type VerifyingKeyMaterial = PublicKey;

    fn sign<T: CryptoHash + Serialize>(
        &self,
        message: &T,
    ) -> Result<bls12381::Signature, CryptoMaterialError> {
        Ok(bls12381::Signature {
            sig: self
                .privkey
                .sign(&signing_message(message)?, DST_BLS_SIG_IN_G2_WITH_POP, &[]),
        })
    }

    #[cfg(any(test, feature = "fuzzing"))]
    fn sign_arbitrary_message(&self, message: &[u8]) -> bls12381::Signature {
        bls12381::Signature {
            sig: self.privkey.sign(message, DST_BLS_SIG_IN_G2_WITH_POP, &[]),
        }
    }
}

impl traits::ValidCryptoMaterial for PrivateKey {
    const AIP_80_PREFIX: &'static str = "bls12381-priv-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl Length for PrivateKey {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl TryFrom<&[u8]> for PrivateKey {
    type Error = CryptoMaterialError;

    /// 从字节序列反序列化 PrivateKey。
    fn try_from(bytes: &[u8]) -> std::result::Result<Self, CryptoMaterialError> {
        Ok(Self {
            privkey: blst::min_pk::SecretKey::from_bytes(bytes)
                .map_err(|_| CryptoMaterialError::DeserializationError)?,
        })
    }
}

impl Uniform for PrivateKey {
    fn generate<R>(rng: &mut R) -> Self
    where
        R: ::rand::RngCore + ::rand::CryptoRng,
    {
        // CRYPTONOTE(Alin): 这个 "initial key material (IKM)" 是下面 key_gen 内部使用的随机性，
        // 用于通过 HKDF 伪随机派生 secret key
        // （见 <https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature#section-2.3>）。
        let mut ikm = [0u8; 32];
        rng.fill_bytes(&mut ikm);
        let privkey =
            blst::min_pk::SecretKey::key_gen(&ikm, &[]).expect("ikm length should be higher");
        Self { privkey }
    }
}

impl Genesis for PrivateKey {
    fn genesis() -> Self {
        let mut buf = [0u8; Self::LENGTH];
        buf[Self::LENGTH - 1] = 1;
        Self::try_from(buf.as_ref()).unwrap()
    }
}

#[cfg(feature = "assert-private-keys-not-cloneable")]
static_assertions::assert_not_impl_any!(PrivateKey: Clone);

#[cfg(any(test, feature = "cloneable-private-keys"))]
impl Clone for PrivateKey {
    fn clone(&self) -> Self {
        let serialized: &[u8] = &(self.to_bytes());
        PrivateKey::try_from(serialized).unwrap()
    }
}

//////////////////////
// PublicKey Traits //
//////////////////////

impl From<&PrivateKey> for PublicKey {
    fn from(private_key: &PrivateKey) -> Self {
        Self {
            pubkey: private_key.privkey.sk_to_pk(),
        }
    }
}

impl traits::PublicKey for PublicKey {
    type PrivateKeyMaterial = PrivateKey;
}

impl VerifyingKey for PublicKey {
    type SignatureMaterial = bls12381::Signature;
    type SigningKeyMaterial = PrivateKey;
}

impl ValidCryptoMaterial for PublicKey {
    const AIP_80_PREFIX: &'static str = "bls12381-pub-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl Length for PublicKey {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl TryFrom<&[u8]> for PublicKey {
    type Error = CryptoMaterialError;

    /// 从字节序列反序列化 PublicKey。
    ///
    /// WARNING: 不会对 public key 执行 subgroup-check！调用方负责通过
    /// `ProofOfPossession::verify` 验证该 public key 的 proof-of-possession (PoP)，
    /// 该验证会隐式执行 subgroup-check。
    ///
    /// NOTE: 本函数只会检查 PK 是曲线上的点：
    ///  - `blst::min_pk::PublicKey::from_bytes(bytes)` 调用 `blst::min_pk::PublicKey::deserialize(bytes)`，
    ///    后者调用 <https://github.com/supranational/blst/blob/711e1eec747772e8cae15d4a1885dd30a32048a4/bindings/rust/src/lib.rs#L734>
    ///    中的 `$pk_deser`，再映射到 <https://github.com/supranational/blst/blob/711e1eec747772e8cae15d4a1885dd30a32048a4/bindings/rust/src/lib.rs#L1652>
    ///    中的 `blst_p1_deserialize`
    ///  - `blst_p1_deserialize` 最终调用 `POINTonE1_Deserialize_BE`，它检查该点是否在曲线上：
    ///    <https://github.com/supranational/blst/blob/711e1eec747772e8cae15d4a1885dd30a32048a4/src/e1.c#L296>
    fn try_from(bytes: &[u8]) -> std::result::Result<Self, CryptoMaterialError> {
        Ok(Self {
            pubkey: blst::min_pk::PublicKey::from_bytes(bytes)
                .map_err(|_| CryptoMaterialError::DeserializationError)?,
        })
    }
}

impl std::hash::Hash for PublicKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_pubkey = self.to_bytes();
        state.write(&encoded_pubkey);
    }
}

// 上面的 std::hash::Hash trait 实现需要 PartialEq trait 实现。
impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes()[..] == other.to_bytes()[..]
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Display for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

#[cfg(any(test, feature = "fuzzing"))]
use crate::test_utils::KeyPair;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;

/// Produces a uniformly random BLS keypair from a seed
#[cfg(any(test, feature = "fuzzing"))]
pub fn keypair_strategy() -> impl Strategy<Value = KeyPair<PrivateKey, PublicKey>> {
    crate::test_utils::uniform_keypair_strategy::<PrivateKey, PublicKey>()
}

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
