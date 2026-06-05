// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use super::{
    digest::{Digest, EvalProofs},
    key_derivation::BIBEDecryptionKey,
};
use crate::{
    errors::{BatchEncryptionError, CTVerifyError, MissingEvalProofError},
    shared::{ciphertext::bibe_succinct::BIBESuccinctCiphertext, digest::EvalProof, ids::Id},
    traits::{AssociatedData, Plaintext},
};
use anyhow::Result;
use ark_std::rand::{CryptoRng, RngCore};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey, SECRET_KEY_LENGTH};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::hash::Hash;

pub(crate) mod bibe;
pub(crate) mod bibe_succinct;

use bibe::*;

/// 外层 ciphertext 包装。
///
/// `vk` 和 `associated_data_bytes` 会参与 `Id` 哈希和 Ed25519 签名，确保后续验证时使用的
/// associated data 与加密时完全一致。这里不判断 associated data 的业务含义，只保证它与
/// ciphertext 的字节绑定关系没有被篡改。
#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
#[serde(bound(deserialize = "PCT: DeserializeOwned"))]
pub struct Ciphertext<PCT: InnerCiphertext> {
    vk: VerifyingKey,
    bibe_ct: PCT,
    #[serde(with = "serde_bytes")]
    associated_data_bytes: Vec<u8>,
    signature: Signature,
}

pub type StandardCiphertext = Ciphertext<BIBECiphertext>;
pub type SuccinctCiphertext = Ciphertext<BIBESuccinctCiphertext>;

/// 已经完成 digest/eval proof 前处理的 ciphertext。
#[derive(Clone, Serialize, Deserialize, Debug, Eq, PartialEq)]
pub struct PreparedCiphertext {
    vk: VerifyingKey,
    bibe_ct: PreparedBIBECiphertext,
    signature: Signature,
}

impl PreparedCiphertext {
    pub fn id(&self) -> Id {
        self.bibe_ct.id
    }
}

impl<PCT: InnerCiphertext> Hash for Ciphertext<PCT> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.vk.hash(state);
        self.associated_data_bytes.hash(state);
        self.bibe_ct.hash(state);
        self.signature.to_bytes().hash(state);
    }
}

pub trait CTEncrypt<PCT: InnerCiphertext> {
    fn encrypt<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        msg: &impl Plaintext,
        associated_data: &impl AssociatedData,
    ) -> Result<Ciphertext<PCT>>;
}

/// reconstructed decryption key 对 prepared ciphertext 的解密接口。
pub trait CTDecrypt<P: Plaintext> {
    fn decrypt(&self, ct: &PreparedCiphertext) -> Result<P>;
}

impl<EK: BIBECTEncrypt> CTEncrypt<EK::CT> for EK {
    fn encrypt<R: RngCore + CryptoRng>(
        &self,
        rng: &mut R,
        plaintext: &impl Plaintext,
        associated_data: &impl AssociatedData,
    ) -> Result<Ciphertext<EK::CT>> {
        // 直接用调用方提供的 CSPRNG 生成 Ed25519 signing key，避免在这里引入额外 rand 版本。
        let mut signing_key_bytes: [u8; SECRET_KEY_LENGTH] = [0; SECRET_KEY_LENGTH];
        rng.fill_bytes(&mut signing_key_bytes);

        let signing_key: SigningKey = SigningKey::from_bytes(&signing_key_bytes);
        let vk = signing_key.verifying_key();
        let hashed_id = Id::from_verifying_key_and_ad(&vk, associated_data);
        let bibe_ct = self.bibe_encrypt(rng, plaintext, hashed_id)?;

        // 将 associated data 固化为 BCS 字节，避免 `Ciphertext` 对具体 AD 类型再泛型化。
        let associated_data_bytes = bcs::to_bytes(&associated_data)?;

        let to_sign = (&bibe_ct, &associated_data_bytes);
        let signature = signing_key.sign(&bcs::to_bytes(&to_sign)?);

        Ok(Ciphertext {
            vk,
            bibe_ct,
            associated_data_bytes,
            signature,
        })
    }
}

impl<PCT: InnerCiphertext> Ciphertext<PCT> {
    /// 校验 ciphertext 与 associated data 的绑定关系。
    ///
    /// 校验步骤包括：重新计算 `Id`、比较存储的 BCS associated data 字节，以及验证外层
    /// Ed25519 signature。调用方必须在批准解密前执行该校验，否则可变形 ciphertext 可能
    /// 被错误纳入 digest。
    pub fn verify(&self, associated_data: &impl AssociatedData) -> Result<()> {
        let hashed_id = Id::from_verifying_key_and_ad(&self.vk, associated_data);

        (self.associated_data_bytes == bcs::to_bytes(associated_data)?)
            .then_some(())
            .ok_or(BatchEncryptionError::CTVerifyError(
                CTVerifyError::AssociatedDataDoesNotMatch,
            ))?;

        (self.bibe_ct.id() == hashed_id).then_some(()).ok_or(
            BatchEncryptionError::CTVerifyError(CTVerifyError::IdDoesNotMatchHashedVKAndAD),
        )?;

        let to_verify = (&self.bibe_ct, &self.associated_data_bytes);

        self.vk
            .verify(&bcs::to_bytes(&to_verify)?, &self.signature)
            .map_err(|e| {
                BatchEncryptionError::CTVerifyError(CTVerifyError::SigVerificationFailed(e))
            })?;

        Ok(())
    }

    pub fn id(&self) -> Id {
        self.bibe_ct.id()
    }

    pub fn prepare(
        &self,
        digest: &Digest,
        eval_proofs: &EvalProofs,
    ) -> std::result::Result<PreparedCiphertext, MissingEvalProofError> {
        Ok(PreparedCiphertext {
            vk: self.vk,
            bibe_ct: self.bibe_ct.prepare(digest, eval_proofs)?,
            signature: self.signature,
        })
    }

    pub fn prepare_individual(
        &self,
        digest: &Digest,
        eval_proof: &EvalProof,
    ) -> PreparedCiphertext {
        PreparedCiphertext {
            vk: self.vk,
            bibe_ct: self.bibe_ct.prepare_individual(digest, eval_proof),
            signature: self.signature,
        }
    }
}

impl<P: Plaintext> CTDecrypt<P> for BIBEDecryptionKey {
    fn decrypt(&self, ct: &PreparedCiphertext) -> Result<P> {
        self.bibe_decrypt(&ct.bibe_ct)
    }
}

impl<PCT: InnerCiphertext> Ciphertext<PCT> {
    /// 仅用于测试构造随机 ciphertext。
    pub fn random() -> Self {
        use ark_std::rand::thread_rng;

        let mut rng = thread_rng();
        let enc_key = PCT::EncryptionKey::for_testing();

        enc_key
            .encrypt(&mut rng, &String::from("random"), &String::from("data"))
            .unwrap()
    }
}

#[cfg(test)]
pub mod tests {

    use crate::{
        errors::{BatchEncryptionError, CTVerifyError},
        group::Fr,
        schemes::fptx::FPTX,
        shared::{
            ciphertext::{CTDecrypt, CTEncrypt, StandardCiphertext, SuccinctCiphertext},
            digest::DigestKey,
            encryption_key::AugmentedEncryptionKey,
            ids::{Id, IdSet},
            key_derivation::{self, BIBEDecryptionKey},
        },
        traits::BatchThresholdEncryption as _,
    };
    use aptos_crypto::arkworks::shamir::ShamirThresholdConfig;
    use aptos_dkg::pvss::traits::Reconstructable as _;
    use ark_ff::UniformRand as _;
    use ark_std::rand::{thread_rng, Rng};

    #[test]
    fn test_ct_encrypt_decrypt() {
        let mut rng = thread_rng();
        let tc = ShamirThresholdConfig::new(1, 1);
        let (ek, dk, _, msk_shares) = FPTX::setup_for_testing(rng.r#gen(), 8, 1, &tc).unwrap();

        let plaintext = String::from("hi");
        let associated_data = String::from("");
        let ct: StandardCiphertext = ek.encrypt(&mut rng, &plaintext, &associated_data).unwrap();

        let mut ids = IdSet::with_capacity(dk.max_batch_size());
        ids.add(&ct.id());

        ids.compute_poly_coeffs();
        let (digest, pfs) = dk.digest(&mut ids, 0).unwrap();
        let pfs = pfs.compute_all(&dk);

        let dk = BIBEDecryptionKey::reconstruct(&tc, &[msk_shares[0]
            .derive_decryption_key_share(&digest)
            .unwrap()])
        .unwrap();

        let decrypted_plaintext: String = dk.decrypt(&ct.prepare(&digest, &pfs).unwrap()).unwrap();

        assert_eq!(decrypted_plaintext, plaintext);
    }

    #[test]
    fn test_succinct_ct_encrypt_decrypt() {
        let mut rng = thread_rng();
        let tc = ShamirThresholdConfig::new(1, 1);

        let dk = DigestKey::new(&mut rng, 8, 1).unwrap();
        let msk = Fr::rand(&mut rng);
        let (mpk, _, msk_shares) = key_derivation::gen_msk_shares(msk, &mut rng, &tc);

        let ek = AugmentedEncryptionKey::new(mpk, dk.tau_g2, (dk.tau_g2 * msk).into());

        let plaintext = String::from("hi");
        let associated_data = String::from("");
        let ct: SuccinctCiphertext = ek.encrypt(&mut rng, &plaintext, &associated_data).unwrap();

        let mut ids = IdSet::with_capacity(dk.max_batch_size());
        ids.add(&ct.id());

        ids.compute_poly_coeffs();
        let (digest, pfs) = dk.digest(&mut ids, 0).unwrap();
        let pfs = pfs.compute_all(&dk);

        let dk = BIBEDecryptionKey::reconstruct(&tc, &[msk_shares[0]
            .derive_decryption_key_share(&digest)
            .unwrap()])
        .unwrap();

        let decrypted_plaintext: String = dk.decrypt(&ct.prepare(&digest, &pfs).unwrap()).unwrap();

        assert_eq!(decrypted_plaintext, plaintext);
    }

    #[test]
    fn test_ct_verify() {
        let mut rng = thread_rng();
        let tc = ShamirThresholdConfig::new(1, 1);
        let (ek, _, _, _) = FPTX::setup_for_testing(rng.r#gen(), 8, 1, &tc).unwrap();

        let plaintext = String::from("hi");
        let associated_data = String::from("associated data");
        let fake_associated_data = String::from("fake_associated data");
        let mut ct: StandardCiphertext =
            ek.encrypt(&mut rng, &plaintext, &associated_data).unwrap();

        // 使用正确 associated data 时，ciphertext 绑定校验应当成功。
        ct.verify(&associated_data).unwrap();

        // CT 内部携带 associated data 的 BCS 字节；如果验证时传入不同 associated data，
        // 应返回对应的不匹配错误。
        let e: BatchEncryptionError = ct
            .verify(&fake_associated_data)
            .unwrap_err()
            .downcast()
            .unwrap();
        assert!(matches!(
            e,
            BatchEncryptionError::CTVerifyError(CTVerifyError::AssociatedDataDoesNotMatch)
        ));

        // 即使把 CT 中的 associated data 字节和 id 一起改成伪造值，外层签名仍应失败，
        // 从而阻止篡改后的 ciphertext 进入 digest。
        ct.associated_data_bytes = bcs::to_bytes(&fake_associated_data).unwrap();
        ct.bibe_ct.id = Id::from_verifying_key_and_ad(&ct.vk, &fake_associated_data);
        let e: BatchEncryptionError = ct
            .verify(&fake_associated_data)
            .unwrap_err()
            .downcast()
            .unwrap();
        assert!(matches!(
            e,
            BatchEncryptionError::CTVerifyError(CTVerifyError::SigVerificationFailed(_))
        ));
    }
}
