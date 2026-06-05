// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件为 Ed25519 signatures 实现相关 trait。

use crate::{
    ed25519::{Ed25519PrivateKey, Ed25519PublicKey, ED25519_SIGNATURE_LENGTH, L},
    hash::CryptoHash,
    traits::*,
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{DeserializeKey, SerializeKey};
use core::convert::TryFrom;
use serde::Serialize;
use std::{cmp::Ordering, fmt};

/// Ed25519 signature。
#[derive(DeserializeKey, Clone, SerializeKey)]
pub struct Ed25519Signature(pub(crate) ed25519_dalek::Signature);

#[cfg(any(test, feature = "fuzzing"))]
impl<'a> arbitrary::Arbitrary<'a> for Ed25519Signature {
    fn arbitrary(u: &mut arbitrary::Unstructured<'a>) -> arbitrary::Result<Self> {
        let bytes: [u8; ED25519_SIGNATURE_LENGTH] = u.arbitrary()?;
        Ed25519Signature::from_bytes_unchecked(&bytes)
            .map_err(|_| arbitrary::Error::IncorrectFormat)
    }
}

impl Ed25519Signature {
    /// Ed25519Signature 的长度。
    pub const LENGTH: usize = ED25519_SIGNATURE_LENGTH;

    /// 序列化 Ed25519Signature。
    pub fn to_bytes(&self) -> [u8; ED25519_SIGNATURE_LENGTH] {
        self.0.to_bytes()
    }

    /// 反序列化 Ed25519Signature。除预期 signature size 外，不执行 malleability 验证检查。
    pub(crate) fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<Ed25519Signature, CryptoMaterialError> {
        match ed25519_dalek::Signature::try_from(bytes) {
            Ok(dalek_signature) => Ok(Ed25519Signature(dalek_signature)),
            Err(_) => Err(CryptoMaterialError::DeserializationError),
        }
    }

    /// 返回全零 signature（仅用于测试）。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_signature() -> Self {
        Self::from_bytes_unchecked(&[0u8; Self::LENGTH]).unwrap()
    }

    /// 检查大小是否正确，并检查第三方造成的 signature malleability 问题。
    /// 该方法用于确保：给定某个 key 下某条消息的有效 signature，攻击者不能为同一消息和 key
    /// 产生另一个同样有效的 signature。
    ///
    /// 根据 [RFC8032](https://tools.ietf.org/html/rfc8032)，signature 由元素 {R, S} 组成。
    /// 为防止 signature malleability，必须强制 S 为 canonical form（小于 L，其中 L 是
    /// edwards25519 curve group 的阶）。如果没有该检查，攻击者可以向 S 加上 L 的倍数，
    /// 仍然通过 signature verification，从而得到不同但有效的 signature。
    ///
    /// 该方法不检查 signature 的 R 分量，因为签名和验证过程中会 hash R 来计算
    /// h = H(ENC(R) || ENC(A) || M)，这意味着第三方无法在不被检测到的情况下修改 R。
    ///
    /// 注意：恶意签名者确实可以通过选择不同 nonce 产生不同 signature。因此该方法防御的是
    /// 非签名者实施的 malleability attack。
    pub fn check_s_malleability(bytes: &[u8]) -> std::result::Result<(), CryptoMaterialError> {
        if bytes.len() != ED25519_SIGNATURE_LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        if !Ed25519Signature::check_s_lt_l(&bytes[32..]) {
            return Err(CryptoMaterialError::CanonicalRepresentationError);
        }
        Ok(())
    }

    /// 检查 S < L，以捕获无效 signature。
    fn check_s_lt_l(s: &[u8]) -> bool {
        for i in (0..32).rev() {
            match s[i].cmp(&L[i]) {
                Ordering::Less => return true,
                Ordering::Greater => return false,
                _ => {},
            }
        }
        // 到达这里时 S == L，意味着 S 不是 canonical。
        false
    }
}

//////////////////////
// Signature Traits //
//////////////////////

impl Signature for Ed25519Signature {
    type SigningKeyMaterial = Ed25519PrivateKey;
    type VerifyingKeyMaterial = Ed25519PublicKey;

    /// 验证给定 signature 对给定 message 有效，并在
    /// [RFC8032](https://tools.ietf.org/html/rfc8032) 规范之外额外检查 scalar
    /// malleability 与 point malleability（见
    /// [文档](https://docs.rs/ed25519-dalek/latest/ed25519_dalek/struct.PublicKey.html#on-the-multiple-sources-of-malleability-in-ed25519-signatures)）。
    ///
    /// 此 _strict_ verification 执行 RFC8032 第 5.1.7 节的步骤 1、2、3，并通过
    /// [Ed25519Signature::check_s_malleability][Ed25519Signature::check_s_malleability]
    /// 额外执行 scalar malleability check。
    ///
    /// 此函数会确保 signature 和 `public_key` 都不在 small subgroup 中。
    fn verify<T: CryptoHash + Serialize>(
        &self,
        message: &T,
        public_key: &Ed25519PublicKey,
    ) -> Result<()> {
        Self::verify_arbitrary_msg(self, &signing_message(message)?, public_key)
    }

    /// 使用 `public_key` 检查 `self` 对任意 &[u8] `message` 是否有效。
    /// 在本 crate 外部，该函数只应用于 Move 中的 native signature verification。
    ///
    /// 此函数会同时检查 signature 与 `public_key` 是否存在 small subgroup attack 风险。
    fn verify_arbitrary_msg(&self, message: &[u8], public_key: &Ed25519PublicKey) -> Result<()> {
        // NOTE: ed25519::PublicKey::verify_strict 已经检查 signature 的 s-component
        // 未被篡改，但它会先走 optimistic path，失败后进入较慢路径。这里先执行自己的
        // 更快检查，可确保 dalek 的 optimistic path 始终成功，避免触发慢路径。
        Ed25519Signature::check_s_malleability(&self.to_bytes())?;

        // NOTE: ed25519::PublicKey::verify_strict 会检查 signature 的 R-component
        // 和 public key 均不在 small subgroup 中。
        public_key
            .0
            .verify_strict(message, &self.0)
            .map_err(|e| anyhow!("{}", e))
            .and(Ok(()))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl Length for Ed25519Signature {
    fn length(&self) -> usize {
        ED25519_SIGNATURE_LENGTH
    }
}

impl ValidCryptoMaterial for Ed25519Signature {
    const AIP_80_PREFIX: &'static str = "ed25519-sig-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl std::hash::Hash for Ed25519Signature {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_signature = self.to_bytes();
        state.write(&encoded_signature);
    }
}

impl TryFrom<&[u8]> for Ed25519Signature {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Ed25519Signature, CryptoMaterialError> {
        // 保留此处检查，以便更早发现被篡改的 signature，且性能影响很小。
        // 该检查也会在 Ed25519Signature::verify_arbitrary_msg 和 ed25519-dalek 的
        // verify_strict API 中再次执行。
        Ed25519Signature::check_s_malleability(bytes)?;
        Ed25519Signature::from_bytes_unchecked(bytes)
    }
}

// 上面的 hash 实现需要这些实现。
impl PartialEq for Ed25519Signature {
    fn eq(&self, other: &Ed25519Signature) -> bool {
        self.to_bytes()[..] == other.to_bytes()[..]
    }
}

impl Eq for Ed25519Signature {}

impl fmt::Display for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.0.to_bytes()[..]))
    }
}

impl fmt::Debug for Ed25519Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Ed25519Signature({})", self)
    }
}
