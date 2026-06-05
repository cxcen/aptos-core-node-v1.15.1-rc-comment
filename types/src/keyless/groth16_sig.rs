// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! keyless Groth16 证明和零知识签名包装。
//!
//! Groth16 证明只证明 public inputs hash 对应的 statement；调用方还必须确保该
//! hash 是按当前 keyless circuit、JWT claim、JWK 和链上配置构造的。training
//! wheels 签名是电路缺陷缓解措施，不替代 Groth16 验证。

use crate::{
    keyless::{
        bn254_circom::{
            G1Bytes, G2Bytes, G1_PROJECTIVE_COMPRESSED_NUM_BYTES,
            G2_PROJECTIVE_COMPRESSED_NUM_BYTES,
        },
        zkp_sig::ZKP,
    },
    transaction::authenticator::EphemeralSignature,
};
use anyhow::bail;
use aptos_crypto::CryptoMaterialError;
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use ark_bn254::{Bn254, Fr};
use ark_ff::{BigInteger, PrimeField};
use ark_groth16::{Groth16, PreparedVerifyingKey, Proof};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// 压缩形式保存的 Groth16 proof。
///
/// 注意：这里不立即反序列化为 affine points，因为其他校验步骤可能先失败；
/// 延迟反序列化可避免不必要的椭圆曲线点检查开销。
#[derive(
    Copy, Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize, CryptoHasher, BCSCryptoHash,
)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct Groth16Proof {
    a: G1Bytes,
    b: G2Bytes,
    c: G1Bytes,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Hash, Serialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub struct ZeroKnowledgeSig {
    pub proof: ZKP,
    /// circuit 对 nonce 中承诺的过期时间应强制执行的 horizon。
    ///
    /// 必须小于等于 `Configuration::max_expiration_horizon_secs`。
    pub exp_horizon_secs: u64,
    /// 可选的额外公开字段，例如 `"<name>":"<val>"`，需要在 JWT 中公开匹配。
    pub extra_field: Option<String>,
    /// circuit 应匹配的 override `aud` 值，而不是 IDC 中的 `aud`。
    ///
    /// 该字段允许用户恢复绑定到已下线应用的 keyless 账户。
    pub override_aud_val: Option<String>,
    /// training wheels 私钥对 proof 和 statement 的签名，用于缓解 circuit 缺陷风险。
    pub training_wheels_signature: Option<EphemeralSignature>,
}

/// Groth16 ZKP 及其证明 statement 的包装。
///
/// prover service 用它把 proof 与 statement 一起签名。该结构只在签名验证中使用，
/// 不通过网络发送。
#[derive(Clone, Debug, CryptoHasher, BCSCryptoHash, Hash, PartialEq, Eq)]
pub struct Groth16ProofAndStatement {
    pub proof: Groth16Proof,
    // TODO(keyless): 为 Fr 实现 Serialize/Deserialize 后可直接使用 Fr。
    pub public_inputs_hash: [u8; 32],
}

impl Groth16ProofAndStatement {
    pub fn new(proof: Groth16Proof, public_inputs_hash: Fr) -> Self {
        let public_inputs_hash: [u8; 32] = public_inputs_hash
            .into_bigint()
            .to_bytes_le()
            .try_into()
            .expect("expected 32-byte public inputs hash");

        Groth16ProofAndStatement {
            proof,
            public_inputs_hash,
        }
    }
}

impl<'de> Deserialize<'de> for Groth16ProofAndStatement {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            // 为保留 Serde 数据模型并帮助分析工具，将值包装在同名容器中。
            //
            // human-readable 模式使用 `serde(with = "hex")`，使 public_inputs_hash
            // 从 hex 字符串反序列化。
            #[derive(::serde::Deserialize)]
            #[serde(rename = "Groth16ProofAndStatement")]
            struct Value {
                pub proof: Groth16Proof,
                #[serde(with = "hex")]
                pub public_inputs_hash: [u8; 32],
            }

            let value = Value::deserialize(deserializer)?;
            Ok(Groth16ProofAndStatement {
                proof: value.proof,
                public_inputs_hash: value.public_inputs_hash,
            })
        } else {
            // 与上面相同，但非 human-readable 模式不使用 `serde(with = "hex")`，
            // 让 serde 使用默认二进制行为。
            #[derive(::serde::Deserialize)]
            #[serde(rename = "Groth16ProofAndStatement")]
            struct Value {
                pub proof: Groth16Proof,
                pub public_inputs_hash: [u8; 32],
            }

            let value = Value::deserialize(deserializer)?;
            Ok(Groth16ProofAndStatement {
                proof: value.proof,
                public_inputs_hash: value.public_inputs_hash,
            })
        }
    }
}

impl Serialize for Groth16ProofAndStatement {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            #[derive(::serde::Serialize)]
            #[serde(rename = "Groth16ProofAndStatement")]
            struct Value {
                pub proof: Groth16Proof,
                #[serde(with = "hex")]
                pub public_inputs_hash: [u8; 32],
            }

            let value = Value {
                proof: self.proof,
                public_inputs_hash: self.public_inputs_hash,
            };

            value.serialize(serializer)
        } else {
            #[derive(::serde::Serialize)]
            #[serde(rename = "Groth16ProofAndStatement")]
            struct Value {
                pub proof: Groth16Proof,
                pub public_inputs_hash: [u8; 32],
            }

            let value = Value {
                proof: self.proof,
                public_inputs_hash: self.public_inputs_hash,
            };

            value.serialize(serializer)
        }
    }
}

impl ZeroKnowledgeSig {
    pub fn verify_groth16_proof(
        &self,
        public_inputs_hash: Fr,
        pvk: &PreparedVerifyingKey<Bn254>,
    ) -> anyhow::Result<()> {
        match self.proof {
            ZKP::Groth16(proof) => proof.verify_proof(public_inputs_hash, pvk),
        }
    }
}

impl TryFrom<&[u8]> for ZeroKnowledgeSig {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<ZeroKnowledgeSig>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

impl TryFrom<&[u8]> for Groth16Proof {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<Groth16Proof>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

impl Groth16Proof {
    pub fn new(a: G1Bytes, b: G2Bytes, c: G1Bytes) -> Self {
        Groth16Proof { a, b, c }
    }

    pub fn get_a(&self) -> &G1Bytes {
        &self.a
    }

    pub fn get_b(&self) -> &G2Bytes {
        &self.b
    }

    pub fn get_c(&self) -> &G1Bytes {
        &self.c
    }

    /// 注意：仅用于测试，并被 `testsuite/generate-format` 使用。
    pub fn dummy_proof() -> Self {
        Groth16Proof {
            a: G1Bytes::new_from_vec(vec![0u8; G1_PROJECTIVE_COMPRESSED_NUM_BYTES]).unwrap(),
            b: G2Bytes::new_from_vec(vec![1u8; G2_PROJECTIVE_COMPRESSED_NUM_BYTES]).unwrap(),
            c: G1Bytes::new_from_vec(vec![2u8; G1_PROJECTIVE_COMPRESSED_NUM_BYTES]).unwrap(),
        }
    }

    pub fn verify_proof(
        &self,
        public_inputs_hash: Fr,
        pvk: &PreparedVerifyingKey<Bn254>,
    ) -> anyhow::Result<()> {
        // let start = std::time::Instant::now();
        let proof: Proof<Bn254> = Proof {
            a: self.a.deserialize_into_affine()?,
            b: self.b.deserialize_into_affine()?,
            c: self.c.deserialize_into_affine()?,
        };
        // println!("Deserialization time: {:?}", start.elapsed());

        // let start = std::time::Instant::now();
        let verified = Groth16::<Bn254>::verify_proof(pvk, &proof, &[public_inputs_hash])?;
        // println!("Proof verification time: {:?}", start.elapsed());
        if !verified {
            bail!("groth16 proof verification failed")
        }
        Ok(())
    }
}
