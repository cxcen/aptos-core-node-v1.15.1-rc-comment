// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该模块提供 Boneh-Lynn-Shacham (BLS) aggregate signatures 的聚合与验证 API
//!（包括 individual signatures 和 multisignatures），底层基于 Barreto-Lynn-Scott
//! BLS12-381 elliptic curves (<https://github.com/supranational/blst)>。
//!
//! `Signature` 结构可表示以下任一种对象：
//!
//!  1. 单个 signer 的 signature share
//!  2. 多个 signer 对同一消息的 multisignature
//!  3. 多个 signer 对不同消息的 aggregate signature
//!
//! `Signature::verify`、`Signature::verify_arbitrary_msg`、`Signature::verify_aggregate` 和
//! `Signature::verify_aggregate_arbitrary_msg` 这些 signature verification API 不假设
//! signature 已经是有效群元素，并会隐式对它执行 "subgroup-check"。这降低了调用方负担，
//! 更重要的是让库的使用更安全。

use crate::{
    bls12381::{
        bls12381_keys::{PrivateKey, PublicKey},
        DST_BLS_SIG_IN_G2_WITH_POP,
    },
    hash::CryptoHash,
    signing_message, traits, CryptoMaterialError, Length, ValidCryptoMaterial,
    ValidCryptoMaterialStringExt,
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{DeserializeKey, SerializeKey};
use blst::BLST_ERROR;
use serde::Serialize;
use std::{convert::TryFrom, fmt};

#[derive(Clone, Eq, SerializeKey, DeserializeKey)]
/// BLS signature share、BLS multisignature 或 BLS aggregate signature。
pub struct Signature {
    pub(crate) sig: blst::min_pk::Signature,
}

////////////////////////////////////////
// Implementation of Signature struct //
////////////////////////////////////////

impl Signature {
    /// 序列化后的 Signature 结构长度。
    // NOTE: 这里必须硬编码，因为库没有定义对应常量。
    pub const LENGTH: usize = 96;

    /// 序列化 Signature。
    pub fn to_bytes(&self) -> [u8; Self::LENGTH] {
        self.sig.to_bytes()
    }

    /// 对 signature 执行 subgroup-check（即验证 signature 是有效群元素）。
    ///
    /// WARNING: 通过 `Signature::verify_arbitrary_msg` 验证 signature 时会隐式执行
    /// subgroup-check。因此大多数用例不应单独调用本函数。这里保留它是为了应对需要手动
    /// 检查的场景。
    pub fn subgroup_check(&self) -> Result<()> {
        self.sig.validate(true).map_err(|e| anyhow!("{:?}", e))
    }

    /// 乐观地将 signature shares 聚合成 (1) multisignature 或 (2) aggregate signature。
    /// 单个 signature share 可能来自对手。尽管如此，出于性能原因，这里不会对 signature share
    /// 执行 subgroup-check，因为返回的 multi-or-aggregate signature 在验证时会包含该检查。
    /// 因此，对抗性的 signature share 不会导致伪造。
    pub fn aggregate(sigs: Vec<Self>) -> Result<Signature> {
        let sigs: Vec<_> = sigs.iter().map(|s| &s.sig).collect();
        let agg_sig = blst::min_pk::AggregateSignature::aggregate(&sigs[..], false)
            .map_err(|e| anyhow!("{:?}", e))?;
        Ok(Signature {
            sig: agg_sig.to_signature(),
        })
    }

    /// 使用 `pks` 中的 public key 验证 `msgs` 中消息上的 aggregate signature。
    /// 具体而言，它验证每个 `msgs[i]` 是否由 `pks[i]` 签名。由于使用
    /// proofs-of-possession (PoPs) 防止 rogue-key attacks，`msgs` 中的消息*不必*全部不同。
    ///
    /// WARNING: 本函数假设调用方已经通过 `ProofOfPossession::verify` 验证 public key 的
    /// proof-of-possession (PoP)，并在该过程中隐式完成 subgroup-check。
    pub fn verify_aggregate_arbitrary_msg(&self, msgs: &[&[u8]], pks: &[&PublicKey]) -> Result<()> {
        let pks = pks
            .iter()
            .map(|&pk| &pk.pubkey)
            .collect::<Vec<&blst::min_pk::PublicKey>>();

        let result = self
            .sig
            .aggregate_verify(true, msgs, DST_BLS_SIG_IN_G2_WITH_POP, &pks, false);

        if result == BLST_ERROR::BLST_SUCCESS {
            Ok(())
        } else {
            Err(anyhow!("{:?}", result))
        }
    }

    /// 将 `T` 类型的消息序列化为字节，并调用 `Signature::verify_aggregate_arbitrary_msg`。
    pub fn verify_aggregate<T: CryptoHash + Serialize>(
        &self,
        msgs: &[&T],
        pks: &[&PublicKey],
    ) -> Result<()> {
        let mut messages: Vec<Vec<u8>> = vec![];
        for message in msgs {
            messages.push(signing_message(*message)?);
        }

        let msgs_refs = messages
            .iter()
            .map(|m| m.as_slice())
            .collect::<Vec<&[u8]>>();

        self.verify_aggregate_arbitrary_msg(&msgs_refs, pks)
    }

    /// 返回用于测试的 dummy signature。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_signature() -> Self {
        use crate::{Genesis, SigningKey};

        let private_key = PrivateKey::genesis();

        let msg = b"hello foo";
        private_key.sign_arbitrary_message(msg)
    }
}

///////////////////////////
// SignatureShare Traits //
///////////////////////////
impl traits::Signature for Signature {
    type SigningKeyMaterial = PrivateKey;
    type VerifyingKeyMaterial = PublicKey;

    /// 将 `T` 类型的消息序列化为字节，并调用 `Signature::verify_arbitrary_msg`。
    fn verify<T: CryptoHash + Serialize>(&self, message: &T, public_key: &PublicKey) -> Result<()> {
        self.verify_arbitrary_msg(&signing_message(message)?, public_key)
    }

    /// 验证 BLS signature share 或 multisignature。不假设 signature 已经完成 subgroup-check。
    /// （验证不同消息上的 aggregate signature 时，可以使用另一个 `verify_aggregate_arbitray_msg`
    /// 函数。）
    ///
    /// WARNING: 本函数确实假设调用方已经对 public key 完成 subgroup-check，方式可以是
    /// (1) 在 `ProofOfPossession::verify` 中验证 public key 的 proof-of-possession (PoP) 时隐式完成，
    /// 或 (2) 通过 `Validatable::<PublicKey>::validate()` 完成。
    fn verify_arbitrary_msg(&self, message: &[u8], public_key: &PublicKey) -> Result<()> {
        let result = self.sig.verify(
            true,
            message,
            DST_BLS_SIG_IN_G2_WITH_POP,
            &[],
            &public_key.pubkey,
            false,
        );
        if result == BLST_ERROR::BLST_SUCCESS {
            Ok(())
        } else {
            Err(anyhow!("{:?}", result))
        }
    }

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}

impl ValidCryptoMaterial for Signature {
    const AIP_80_PREFIX: &'static str = "bls12381-sig-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}
impl Length for Signature {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Display for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl TryFrom<&[u8]> for Signature {
    type Error = CryptoMaterialError;

    /// 从字节序列反序列化 Signature。
    ///
    /// WARNING: 不会对 signature 执行 subgroup-check！该检查会在验证 signature 时隐式完成。
    fn try_from(bytes: &[u8]) -> std::result::Result<Signature, CryptoMaterialError> {
        Ok(Self {
            sig: blst::min_pk::Signature::from_bytes(bytes)
                .map_err(|_| CryptoMaterialError::DeserializationError)?,
        })
    }
}

impl std::hash::Hash for Signature {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_signature = self.to_bytes();
        state.write(&encoded_signature);
    }
}

// 上面的 std::hash::Hash trait 实现需要 PartialEq trait 实现。
impl PartialEq for Signature {
    fn eq(&self, other: &Self) -> bool {
        self.to_bytes()[..] == other.to_bytes()[..]
    }
}
