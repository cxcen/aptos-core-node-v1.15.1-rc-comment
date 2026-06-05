// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该模块提供 _proofs-of-possesion (PoPs)_ 相关 API，用于在 multisignature 和
//! aggregate signature 中防止 _rogue-key attacks_。
//!
//! Rogue-key attacks 最早由 Micali、Ohta 和 Reyzin [^MOR01] 提出；PoPs 最早由
//! Ristenpart 和 Yilek [^RY07] 提出。
//!
//! [^MOR01]: Accountable-Subgroup Multisignatures: Extended Abstract; by Micali, Silvio and Ohta, Kazuo and Reyzin, Leonid; in Proceedings of the 8th ACM Conference on Computer and Communications Security; 2001;
//! [^RY07]: The Power of Proofs-of-Possession: Securing Multiparty Signatures against Rogue-Key Attacks; by Ristenpart, Thomas and Yilek, Scott; in Advances in Cryptology - EUROCRYPT 2007; 2007

use crate::{
    bls12381::bls12381_keys::{PrivateKey, PublicKey},
    CryptoMaterialError, Length, ValidCryptoMaterial, ValidCryptoMaterialStringExt,
};
use anyhow::{anyhow, Result};
use aptos_crypto_derive::{DeserializeKey, SerializeKey};
use blst::BLST_ERROR;
use std::{convert::TryFrom, fmt};

/// 在计算 proof-of-possesion (PoP) 前对 public key 做哈希时使用的 domain separation tag (DST)；
/// PoP 本身也是一个 signature。
pub const DST_BLS_POP_IN_G2: &[u8] = b"BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

#[derive(Clone, Eq, SerializeKey, DeserializeKey)]
/// BLS12381 private key 的 proof-of-possesion (PoP)。
/// 它就是对相应 public key 的 BLS signature。
pub struct ProofOfPossession {
    pub(crate) pop: blst::min_pk::Signature,
}

impl ProofOfPossession {
    /// 序列化后的 ProofOfPossession 结构长度。
    // NOTE: 这里必须硬编码，因为库没有定义对应常量。
    pub const LENGTH: usize = 96;

    /// 序列化 ProofOfPossession。
    pub fn to_bytes(&self) -> [u8; Self::LENGTH] {
        self.pop.to_bytes()
    }

    /// 对 PoP 做 subgroup-check（即验证 PoP 是有效群元素）。
    ///
    /// WARNING: 下面的 `verify` 会隐式执行 subgroup-check，因此大多数用例不需要单独调用本函数，
    /// 否则会带来额外性能开销。这里保留它是为了应对需要手动检查的场景。
    pub fn subgroup_check(&self) -> Result<()> {
        self.pop.validate(true).map_err(|e| anyhow!("{:?}", e))
    }

    /// 验证与指定 BLS public key 对应的 private key 的 proof-of-possesion (PoP)。
    /// 该过程会隐式对 PoP 和指定 public key 执行 subgroup-check，因此调用方不需要手动检查。
    pub fn verify(&self, pk: &PublicKey) -> Result<()> {
        // CRYPTONOTE(Alin): 调用 signature verification 函数时将 pk_validate 设为 true，
        // 因为这里正在验证 PoP 的 PK 可能是从网络反序列化来的，不能默认信任。
        let result = self.pop.verify(
            true,
            &pk.to_bytes(),
            DST_BLS_POP_IN_G2,
            &[],
            &pk.pubkey,
            true,
        );
        if result == BLST_ERROR::BLST_SUCCESS {
            Ok(())
        } else {
            Err(anyhow!(
                "Proof-of-possession (PoP) did NOT verify: {:?}",
                result
            ))
        }
    }

    /// 创建指定 BLS private key 的 proof-of-possesion (PoP)。该函数会低效地从 private key
    /// 重新计算 public key。若要避免这点，调用方可以改用接受 public key 作为第二个输入的
    /// `create_with_pubkey`。
    pub fn create(sk: &PrivateKey) -> ProofOfPossession {
        // CRYPTONOTE(Alin): 标准没有详细说明为了哈希应如何序列化 PK；这里采用直接方式。
        let pk = PublicKey {
            pubkey: sk.privkey.sk_to_pk(),
        };

        ProofOfPossession::create_with_pubkey(sk, &pk)
    }

    /// 创建指定 BLS private key 的 proof-of-possesion (PoP)。它接收对应 public key 作为输入，
    /// 以避免从 private key 低效地重新计算 public key。
    ///
    /// WARNING: 不会对 PK 执行 subgroup-check，因为该函数通常用于刚生成的 key-pair，
    /// 或已正确反序列化的 keypair。
    pub fn create_with_pubkey(sk: &PrivateKey, pk: &PublicKey) -> ProofOfPossession {
        // CRYPTONOTE(Alin): 标准没有详细说明为了哈希应如何序列化 PK；这里采用直接方式。
        let pk_bytes = pk.to_bytes();

        // CRYPTONOTE(Alin): 按照 https://datatracker.ietf.org/doc/html/draft-irtf-cfrg-bls-signature#section-4.2.3
        // 使用 DST_BLS_POP_IN_G2 进行哈希。
        ProofOfPossession {
            pop: sk.privkey.sign(&pk_bytes, DST_BLS_POP_IN_G2, &[]),
        }
    }
}

//////////////////////////////
// ProofOfPossession Traits //
//////////////////////////////

impl ValidCryptoMaterial for ProofOfPossession {
    const AIP_80_PREFIX: &'static str = "bls12381-pop-";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_bytes().to_vec()
    }
}
impl Length for ProofOfPossession {
    fn length(&self) -> usize {
        Self::LENGTH
    }
}

impl PartialEq for ProofOfPossession {
    fn eq(&self, other: &Self) -> bool {
        self.pop.to_bytes() == other.to_bytes()
    }
}

impl TryFrom<&[u8]> for ProofOfPossession {
    type Error = CryptoMaterialError;

    /// 从字节序列反序列化 BLS PoP。
    ///
    /// WARNING: 不会对 PoP 执行 subgroup-check！该检查会在 `ProofOfPossession::verify`
    /// 验证 PoP 时隐式完成。
    fn try_from(bytes: &[u8]) -> std::result::Result<ProofOfPossession, CryptoMaterialError> {
        Ok(Self {
            pop: blst::min_pk::Signature::from_bytes(bytes)
                .map_err(|_| CryptoMaterialError::DeserializationError)?,
        })
    }
}

impl std::hash::Hash for ProofOfPossession {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        let encoded_signature = self.to_bytes();
        state.write(&encoded_signature);
    }
}

impl fmt::Debug for ProofOfPossession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}

impl fmt::Display for ProofOfPossession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.to_bytes()))
    }
}
