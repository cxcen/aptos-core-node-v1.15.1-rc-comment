// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件为 SLH-DSA SHA2-128s signatures 实现相关 trait。

use super::SIGNATURE_LENGTH;
use crate::{
    hash::CryptoHash,
    slh_dsa_sha2_128s::{PrivateKey, PublicKey},
    traits::{Signature as SignatureTrait, *},
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{key_name, DeserializeKey, SerializeKey};
use core::convert::TryFrom;
use serde::Serialize;
use slh_dsa::{Sha2_128s, Signature as SlhDsaSignature};
use std::fmt;

/// SLH-DSA SHA2-128s signature。
/// NOTE: 该结构的最大大小由其 `TryFrom<u8>` trait 实现强制执行。
#[derive(DeserializeKey, Clone, SerializeKey, PartialEq, Eq)]
#[key_name("SlhDsa_Sha2_128s_Signature")]
pub struct Signature(pub(crate) SlhDsaSignature<Sha2_128s>);

impl Signature {
    /// Signature 的长度。
    pub const LENGTH: usize = SIGNATURE_LENGTH;

    /// 序列化 Signature。
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes().to_vec()
    }

    /// 反序列化 Signature，不执行除长度和底层格式解析外的额外上下文验证。
    pub fn from_bytes_unchecked(
        bytes: &[u8],
    ) -> std::result::Result<Signature, CryptoMaterialError> {
        if bytes.len() != SIGNATURE_LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        // Signature 使用 TryFrom<&[u8]> 进行反序列化。
        match SlhDsaSignature::<Sha2_128s>::try_from(bytes) {
            Ok(signature) => Ok(Signature(signature)),
            Err(_) => Err(CryptoMaterialError::DeserializationError),
        }
    }

    /// 返回 dummy signature（仅用于测试）。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_signature() -> Self {
        // 创建由 1 填充的 dummy signature，仅用于测试。
        let bytes = vec![1u8; SIGNATURE_LENGTH];
        Self::from_bytes_unchecked(&bytes).unwrap()
    }
}

//////////////////////
// Signature Traits //
//////////////////////

impl SignatureTrait for Signature {
    type SigningKeyMaterial = PrivateKey;
    type VerifyingKeyMaterial = PublicKey;

    /// 验证给定 signature 对给定 message 有效。
    fn verify<T: CryptoHash + Serialize>(&self, message: &T, public_key: &PublicKey) -> Result<()> {
        Self::verify_arbitrary_msg(self, &signing_message(message)?, public_key)
    }

    /// 使用 `public_key` 检查 `self` 对任意 &[u8] `message` 是否有效。
    /// 在本 crate 外部，该函数只应用于 Move 中的 native signature verification。
    fn verify_arbitrary_msg(&self, message: &[u8], public_key: &PublicKey) -> Result<()> {
        use slh_dsa::signature::Verifier;
        Verifier::<SlhDsaSignature<Sha2_128s>>::verify(&public_key.0, message, &self.0)
            .map_err(|e| anyhow!("SLH-DSA signature verification failed: {}", e))
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
    }
}

impl Length for Signature {
    fn length(&self) -> usize {
        SIGNATURE_LENGTH
    }
}

impl ValidCryptoMaterial for Signature {
    const AIP_80_PREFIX: &'static str = "slh-dsa-sha2-128s-sig-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes()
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
        Signature::from_bytes_unchecked(bytes)
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(&self.to_bytes()[..]))
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "slh_dsa_sha2_128s::Signature({})", self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_dummy_signature_deserializes() {
        // 通过反序列化 dummy bytes 创建 dummy signature。
        // 此测试仅确保该路径不会 panic。
        let _ = Signature::dummy_signature();
    }
}
