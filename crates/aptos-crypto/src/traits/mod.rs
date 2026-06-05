// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供一组处理 cryptographic primitives 的通用 trait。
//!
//! 这些 trait 的用法示例可参考 [`crate::ed25519`] 的实现。

use crate::{
    hash::{CryptoHash, CryptoHasher},
    player::Player,
};
use anyhow::Result;
use core::convert::{From, TryFrom};
use more_asserts::assert_lt;
use rand::{rngs::StdRng, CryptoRng, RngCore, SeedableRng};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    fmt::{Debug, Display},
    hash::Hash,
};
use thiserror::Error;

/// key 与 signature 验证问题的错误类型，参见 [`ValidCryptoMaterial`]。
///
/// 对 key 或 signature material 做接收验证时，失败通常有两类值得区分的原因：
/// 反序列化错误（常见于材料被破坏，或 ECC 中不满足曲线方程）以及验证错误
/// （材料可识别但不允许使用，例如不安全）。
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{:?}", self)]
pub enum CryptoMaterialError {
    /// 待签名结构无法正确序列化。
    SerializationError,
    /// key 或 signature material 无法正确反序列化。
    DeserializationError,
    /// key 或 signature material 可以反序列化，但仍不是有效材料。
    ValidationError,
    /// key、threshold 或 signature material 的大小不符合预期。
    WrongLengthError,
    /// signature 或 key 的某部分不是 canonical 表示，可能导致 malleability 问题。
    CanonicalRepresentationError,
    /// 曲线点（即 public key）位于 small group。
    SmallSubgroupError,
    /// 曲线点（即 public key）不满足曲线方程。
    PointNotOnCurveError,
    /// accountable multi-sig scheme 中的 BitVec 错误。
    BitVecError(String),
}

/// 数据的序列化长度，用于支持 macro 派生的序列化与反序列化。
pub trait Length {
    /// 数据的序列化长度。
    fn length(&self) -> usize;
}

/// 带有字节级验证概念的 key，或更广义的 crypto material。
///
/// 这是一类知道如何序列化、反序列化并验证字节编码材料的类型。验证必须通过
/// [`TryFrom`] 实现，并将失败分类为上面的 [`CryptoMaterialError`]。
///
/// 这里提供的验证实现依赖转换为字节后的 round-trip，以及对应的 [`TryFrom`]。
/// 该 API 只表达材料自身的结构和编码约束，不替代调用方基于协议上下文的校验。
pub trait ValidCryptoMaterial:
    // for<'a> 精确表达“可从任意 lifetime 反序列化”的假设。
    for<'a> TryFrom<&'a [u8], Error=CryptoMaterialError> + Serialize + DeserializeOwned
{
    /// AIP-80 前缀，例如 ed25519-priv。
    const AIP_80_PREFIX: &'static str;

    /// 将有效 crypto material 转换为字节。
    fn to_bytes(&self) -> Vec<u8>; // Using `Result<Vec<u8>>` and `.map_err(|_| CryptoMaterialError::SerializationError)` would be more consistent here?
}

/// [`ValidCryptoMaterial`] 与 String 之间转换的扩展。
///
/// 依赖 [`hex`] 做字符串编码/解码。没有必需字段，提供默认实现。
pub trait ValidCryptoMaterialStringExt: ValidCryptoMaterial {
    /// 尝试从字符串转换时，先将字符串解码为字节，再检查是否能转换。
    fn from_encoded_string(encoded_str: &str) -> std::result::Result<Self, CryptoMaterialError> {
        let mut str = encoded_str;
        // 先移除 AIP-80 前缀。
        str = str.strip_prefix(Self::AIP_80_PREFIX).unwrap_or(str);

        // 如果开头有 0x，则移除它。
        str = str.strip_prefix("0x").unwrap_or(str);

        let bytes_out = ::hex::decode(str);
        // 延后到 `try_from`，确保只产生有效 crypto material。
        bytes_out
            // 将解码失败重新解释为反序列化失败：key 以某种方式被破坏。
            .or(Err(CryptoMaterialError::DeserializationError))
            .and_then(|ref bytes| Self::try_from(bytes))
    }

    /// 序列化后编码为 hex-string 的函数。
    fn to_encoded_string(&self) -> Result<String> {
        Ok(format!("0x{}", ::hex::encode(self.to_bytes())))
    }

    /// 为 crypto material 创建 AIP-80 格式字符串。
    fn to_aip_80_string(&self) -> Result<String> {
        let bytes = self.to_encoded_string()?;
        Ok(format!("{}{}", Self::AIP_80_PREFIX, bytes))
    }
}

// 此扩展没有额外要求，因此为所有拥有 ValidCryptoMaterial 的类型派生实现。
impl<T: ValidCryptoMaterial> ValidCryptoMaterialStringExt for T {}

/// 应保持私密的 key material 类型族，并关联 [`PublicKey`] 类型族中的类型。
pub trait PrivateKey: Sized {
    /// 要求 public/private 类型成对绑定，即它们的关联类型互相指向对方。
    type PublicKeyMaterial: PublicKey<PrivateKeyMaterial = Self>;

    /// 返回关联的 public key。
    fn public_key(&self) -> Self::PublicKeyMaterial {
        self.into()
    }
}

/// 知道如何签名的有效 key 类型族。
///
/// 此 trait 依赖一个 `pub(crate)` marker trait，用于将实现明确限制在当前 crate 内。
///
/// 这是面向 [`ValidCryptoMaterial`] 的 trait，表示材料能签名消息并返回关联的
/// `Signature` 类型。
pub trait SigningKey:
    PrivateKey<PublicKeyMaterial = <Self as SigningKey>::VerifyingKeyMaterial>
    + ValidCryptoMaterial
    + private::Sealed
{
    /// 此 signing key 关联的 verifying key 类型。
    type VerifyingKeyMaterial: VerifyingKey<SigningKeyMaterial = Self>;
    /// 此 signing key 关联的 signature 类型。
    type SignatureMaterial: Signature<SigningKeyMaterial = Self>;

    /// 对一个具备独立 domain-separation hasher 且可序列化的对象签名。
    /// 调用方不需要、也不应该先预 hash 成 `HashValue`。
    ///
    /// 注意：这里假设序列化不会失败。该假设的讨论见 crates::bcs::ser。
    fn sign<T: CryptoHash + Serialize>(
        &self,
        message: &T,
    ) -> Result<Self::SignatureMaterial, CryptoMaterialError>;

    /// 对未类型化 hash 的输入消息签名，仅用于测试。
    #[cfg(any(test, feature = "fuzzing"))]
    fn sign_arbitrary_message(&self, message: &[u8]) -> Self::SignatureMaterial;

    /// 返回关联的 verifying key。
    fn verifying_key(&self) -> Self::VerifyingKeyMaterial {
        self.public_key()
    }
}

/// 返回给定消息的签名消息。
/// 由 `SigningKey#sign` 函数使用。
pub fn signing_message<T: CryptoHash + Serialize>(
    message: &T,
) -> Result<Vec<u8>, CryptoMaterialError> {
    let mut bytes = <T::Hasher as CryptoHasher>::seed().to_vec();
    bcs::serialize_into(&mut bytes, &message)
        .map_err(|_| CryptoMaterialError::SerializationError)?;
    Ok(bytes)
}

/// 可公开共享的 key material 类型，并且可通过非对称方式从 [`PrivateKey`] 引用获得。
/// 这个可转换性要求确保存在从 private key 构造 public key 的 deterministic、canonical 路径。
pub trait PublicKey: Sized + Clone + Eq + Hash + ValidCryptoMaterial +
    // 这个不太美观的 turbofish 类型参数，是精确要求存在以下实现所需的约束：
    //
    // ```
    // impl From<&MyPrivateKeyMaterial> for MyPublicKeyMaterial
    // ```
    //
    // 对任何我们分别注册 `PublicKey` 和 `PrivateKey` 实现的
    // `MyPrivateKeyMaterial`、`MyPublicKeyMaterial`，都要求存在上述声明。
    for<'a> From<&'a <Self as PublicKey>::PrivateKeyMaterial> {
    /// 要求 public/private 类型成对绑定，即它们的关联类型互相指向对方。
    type PrivateKeyMaterial: PrivateKey<PublicKeyMaterial = Self>;
}

/// 用于签名验证的 public key 类型族。
///
/// 此 trait 依赖一个 `pub(crate)` marker trait，用于将实现明确限制在当前 crate 内。
///
/// 它关联到 Signature 类型族中的某个类型，验证实现由该 signature 类型承载。
pub trait VerifyingKey:
    PublicKey<PrivateKeyMaterial = <Self as VerifyingKey>::SigningKeyMaterial>
    + ValidCryptoMaterial
    + private::Sealed
{
    /// 此 verifying key 关联的 signing key 类型。
    type SigningKeyMaterial: SigningKey<VerifyingKeyMaterial = Self>;
    /// 此 verifying key 关联的 signature 类型。
    type SignatureMaterial: Signature<VerifyingKeyMaterial = Self>;

    /// 提供直接分发到 signature 的实现。
    fn verify_struct_signature<T: CryptoHash + Serialize>(
        &self,
        message: &T,
        signature: &Self::SignatureMaterial,
    ) -> Result<()> {
        signature.verify(message, self)
    }

    /// 提供分发到 signature 的实现。
    fn batch_verify<T: CryptoHash + Serialize>(
        message: &T,
        keys_and_signatures: Vec<(Self, Self::SignatureMaterial)>,
    ) -> Result<()> {
        Self::SignatureMaterial::batch_verify(message, keys_and_signatures)
    }
}

/// signature material 类型族，知道验证自身需要哪种 public key，并能在给定该 public key
/// 后执行验证。
///
/// 此 trait 只要求关联到 [`PublicKey`] 类型族中的某个类型，并且当前类型是其
/// `SignatureMaterial`。
///
/// 此 trait 依赖一个 `pub(crate)` marker trait，用于将实现明确限制在当前 crate 内。
///
/// 可以编写泛型签名函数来检查以 `&[u8]` 传入的 signature material，并且只有当该材料
/// 能反序列化为预期具体 scheme 的 signature 时才返回 Ok。这可以作为 [`Signature`]
/// 的扩展 trait 实现。
pub trait Signature:
    for<'a> TryFrom<&'a [u8], Error = CryptoMaterialError>
    + Sized
    + Debug
    + Clone
    + Eq
    + Hash
    + private::Sealed
{
    /// 此 signature 关联的 verifying key 类型。
    type VerifyingKeyMaterial: VerifyingKey<SignatureMaterial = Self>;
    /// 此 signature 关联的 signing key 类型。
    type SigningKeyMaterial: SigningKey<SignatureMaterial = Self>;

    /// 对可无歧义序列化、且具备 domain separation 前缀的结构执行验证。
    fn verify<T: CryptoHash + Serialize>(
        &self,
        message: &T,
        public_key: &Self::VerifyingKeyMaterial,
    ) -> Result<()>;

    /// 原生验证函数。
    fn verify_arbitrary_msg(
        &self,
        message: &[u8],
        public_key: &Self::VerifyingKeyMaterial,
    ) -> Result<()>;

    /// 将 signature 转换为字节表示。
    fn to_bytes(&self) -> Vec<u8>;

    /// 实现方可以覆盖 batch verification。默认实现会逐个遍历 signature。
    /// 许多 scheme 存在更高效实现，应该在对应 scheme 中实现。
    fn batch_verify<T: CryptoHash + Serialize>(
        message: &T,
        keys_and_signatures: Vec<(Self::VerifyingKeyMaterial, Self)>,
    ) -> Result<()> {
        for (key, signature) in keys_and_signatures {
            signature.verify(message, &key)?
        }
        Ok(())
    }
}

/// 能从 cryptographically-secure [`CryptoRng`] 生成 key material 的 scheme 类型族。
pub trait Uniform {
    /// 从 cryptographically-secure RNG 生成 key material。
    fn generate<R>(rng: &mut R) -> Self
    where
        R: RngCore + CryptoRng;

    /// 使用共享的 TEST_SEED 生成随机 key。
    fn generate_for_testing() -> Self
    where
        Self: Sized,
    {
        let mut rng: StdRng = SeedableRng::from_seed(crate::test_utils::TEST_SEED);
        Self::generate(&mut rng)
    }
}

/// 按约定具备 genesis private key 概念的类型族。
pub trait Genesis: PrivateKey {
    /// 生成 genesis private key。
    fn genesis() -> Self;
}

/// 定义 secret sharing scheme 接口的 trait。
pub trait TSecretSharingConfig: Display {
    /// 创建新的 player ID，范围为 0 到 `n-1`，其中 `n = get_total_num_players(&self)`。
    fn get_player(&self, i: usize) -> Player {
        let n = self.get_total_num_players();
        assert_lt!(i, n);

        Player { id: i }
    }

    /// 返回所有 player ID 的 vec。
    fn get_players(&self) -> Vec<Player> {
        (0..self.get_total_num_players())
            .map(|i| Player { id: i })
            .collect()
    }

    /// 测试中使用。
    fn get_random_player<R>(&self, rng: &mut R) -> Player
    where
        R: rand_core::RngCore + rand_core::CryptoRng;

    /// 返回能够重建 secret 的随机 player 子集。测试中使用。
    fn get_random_eligible_subset_of_players<R>(&self, rng: &mut R) -> Vec<Player>
    where
        R: rand_core::RngCore;

    /// 返回 scheme 中的 player 总数。
    fn get_total_num_players(&self) -> usize;

    /// 返回 scheme 中的 share 总数。
    fn get_total_num_shares(&self) -> usize;
}

/// 暴露 threshold `t` 的 secret sharing scheme trait。
pub trait ThresholdConfig: TSecretSharingConfig + Sized {
    /// 使用 `t`（threshold）和 `n`（player 数量）构造新的 threshold 配置。
    /// 仅用于 `get_threshold_configs_for_testing()`，放在这里可能并不理想。
    fn new(t: usize, n: usize) -> anyhow::Result<Self>;

    /// 返回重建 secret 所需的 threshold `t`。
    fn get_threshold(&self) -> usize;
}

/// 隐藏 Sealed trait 及其实现的 pub(crate) 模块，确保实现被限制在 crypto crate 内。
// 参见 https://rust-lang.github.io/api-guidelines/future-proofing.html#sealed-traits-protect-against-downstream-implementations-c-sealed
pub(crate) mod private {
    pub trait Sealed {}

    impl Sealed for crate::bls12381::PrivateKey {}
    impl Sealed for crate::bls12381::PublicKey {}
    impl Sealed for crate::bls12381::Signature {}
    impl Sealed for crate::bls12381::ProofOfPossession {}

    impl Sealed for crate::ed25519::Ed25519PrivateKey {}
    impl Sealed for crate::ed25519::Ed25519PublicKey {}
    impl Sealed for crate::ed25519::Ed25519Signature {}

    impl Sealed for crate::multi_ed25519::MultiEd25519PrivateKey {}
    impl Sealed for crate::multi_ed25519::MultiEd25519PublicKey {}
    impl Sealed for crate::multi_ed25519::MultiEd25519Signature {}

    impl Sealed for crate::secp256r1_ecdsa::PrivateKey {}
    impl Sealed for crate::secp256r1_ecdsa::PublicKey {}
    impl Sealed for crate::secp256r1_ecdsa::Signature {}

    impl Sealed for crate::secp256k1_ecdsa::PrivateKey {}
    impl Sealed for crate::secp256k1_ecdsa::PublicKey {}
    impl Sealed for crate::secp256k1_ecdsa::Signature {}

    impl Sealed for crate::slh_dsa_sha2_128s::PrivateKey {}
    impl Sealed for crate::slh_dsa_sha2_128s::PublicKey {}
    impl Sealed for crate::slh_dsa_sha2_128s::Signature {}
}
