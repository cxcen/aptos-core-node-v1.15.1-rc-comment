// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件为 Secp256r1 上的 ECDSA signatures 实现相关 trait。

use super::SIGNATURE_LENGTH;
use crate::{
    hash::CryptoHash,
    secp256r1_ecdsa::{PrivateKey, PublicKey, ORDER_HALF},
    traits::{Signature as SignatureTrait, *},
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{key_name, DeserializeKey, SerializeKey};
use core::convert::TryFrom;
use p256::NonZeroScalar;
use serde::Serialize;
use signature::Verifier;
use std::{cmp::Ordering, fmt};

/// secp256r1 ECDSA signature。
/// NOTE: 该结构的最大大小由其 `TryFrom<u8>` trait 实现强制执行。
#[derive(DeserializeKey, Clone, SerializeKey)]
#[key_name("Secp256r1EcdsaSignature")]
pub struct Signature(pub(crate) p256::ecdsa::Signature);

impl Signature {
    /// Signature 的长度。
    pub const LENGTH: usize = SIGNATURE_LENGTH;

    /// 序列化 Signature。使用 SEC1 serialization format。
    pub fn to_bytes(&self) -> [u8; SIGNATURE_LENGTH] {
        // RustCrypto P256 的 `to_bytes` 调用不应返回错误长度的 byte array。
        self.0.to_bytes().into()
    }

    /// 反序列化 P256Signature，不检查 malleability。
    /// 使用 SEC1 serialization format。
    pub fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<Signature, CryptoMaterialError> {
        match p256::ecdsa::Signature::try_from(bytes) {
            Ok(p256_signature) => Ok(Signature(p256_signature)),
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
    /// 我们使用 [BIP146](https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki)
    /// 描述的技术防止 ECDSA signatures 的 malleability。signature 由元素 {R, S} 组成，
    /// 通过确保 S 小于 Secp256r1 curve 阶的一半，可强制 S 为 canonical form。
    /// 如果不这样做，S > n/2 的值可替换为 S' = n - S，从而形成另一个不同但有效的
    /// signature，其中 n 是 curve order。我们使用的 RustCrypto P256 库不执行该检查。
    pub fn check_s_malleability(bytes: &[u8]) -> std::result::Result<(), CryptoMaterialError> {
        if bytes.len() != SIGNATURE_LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        if !Signature::check_s_lt_order_half(&bytes[32..]) {
            return Err(CryptoMaterialError::CanonicalRepresentationError);
        }
        Ok(())
    }

    /// 检查 S < ORDER_HALF，以捕获无效 signatures。
    fn check_s_lt_order_half(s: &[u8]) -> bool {
        for i in 0..32 {
            match s[i].cmp(&ORDER_HALF[i]) {
                Ordering::Less => return true,
                Ordering::Greater => return false,
                _ => {},
            }
        }
        // 到达这里时 S == ORDER_HALF，意味着 S 不是 canonical。
        false
    }

    /// 如果 signature {R,S} 不满足 S < n/2（n 为 curve order），则返回 {R,n-S}
    /// 作为该 signature 的 canonical encoding，以防止 malleability attacks。
    /// 更多细节见 `check_s_malleability`。
    pub fn make_canonical(&self) -> Signature {
        if Signature::check_s_malleability(&self.to_bytes()[..]).is_ok() {
            return self.clone();
        };
        let s = self.0.s();
        let r = self.0.r();
        let new_s = -*s;
        let new_s_nonzero = NonZeroScalar::new(new_s).unwrap();
        let new_sig = p256::ecdsa::Signature::from_scalars(r, new_s_nonzero).unwrap();
        Signature(new_sig)
    }

    /// 如果 signature bytes 序列化正确，此函数会返回可通过 malleability checks 的
    /// canonical signature。
    #[cfg(feature = "testing")]
    pub fn make_canonical_from_bytes_unchecked(
        bytes: &[u8],
    ) -> Result<Signature, CryptoMaterialError> {
        let signature = Signature::from_bytes_unchecked(bytes)?;
        Ok(Signature::make_canonical(&signature))
    }
}

//////////////////////
// Signature Traits //
//////////////////////

impl SignatureTrait for Signature {
    type SigningKeyMaterial = PrivateKey;
    type VerifyingKeyMaterial = PublicKey;

    /// 验证给定 signature 对给定 message 有效，并在
    /// [NIST SP 800-186](https://csrc.nist.gov/publications/detail/sp/800-186/final)
    /// 规范之外，按照 [BIP146](https://github.com/bitcoin/bips/blob/master/bip-0146.mediawiki)
    /// 方式防止 scalar malleability。
    fn verify<T: CryptoHash + Serialize>(&self, message: &T, public_key: &PublicKey) -> Result<()> {
        Self::verify_arbitrary_msg(self, &signing_message(message)?, public_key)
    }

    /// 使用 `public_key` 检查 `self` 对任意 &[u8] `message` 是否有效。
    /// 在本 crate 外部，该函数只应用于 Move 中的 native signature verification。
    ///
    /// 检查并拒绝 non-canonical signatures (r,s)，其中 s > (n/2)，n 为 group order。
    fn verify_arbitrary_msg(&self, message: &[u8], public_key: &PublicKey) -> Result<()> {
        Signature::check_s_malleability(&self.to_bytes())?;

        public_key
            .0
            .verify(message, &self.0)
            .map_err(|e| anyhow!("{}", e))
            .and(Ok(()))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }
}

impl Length for Signature {
    fn length(&self) -> usize {
        SIGNATURE_LENGTH
    }
}

impl ValidCryptoMaterial for Signature {
    const AIP_80_PREFIX: &'static str = "secp256r1-sig-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl std::hash::Hash for Signature {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_signature = self.to_bytes();
        state.write(&encoded_signature);
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> std::result::Result<Signature, CryptoMaterialError> {
        Signature::check_s_malleability(bytes)?;
        Signature::from_bytes_unchecked(bytes)
    }
}

// 上面的 hash 实现需要这些实现。
impl PartialEq for Signature {
    fn eq(&self, other: &Signature) -> bool {
        self.to_bytes()[..] == other.to_bytes()[..]
    }
}

impl Eq for Signature {}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.0.to_bytes()[..]))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "secp256r1_ecdsa::Signature({})", self)
    }
}
