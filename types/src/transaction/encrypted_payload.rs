// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    secret_sharing::{Ciphertext, EvalProof},
    transaction::{
        authenticator::AuthenticationKey, TransactionExecutable, TransactionExecutableRef,
        TransactionExtraConfig,
    },
};
use anyhow::{bail, Result};
use aptos_batch_encryption::traits::{AssociatedData, Plaintext};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use move_core_types::{
    account_address::AccountAddress, identifier::Identifier, language_storage::ModuleId,
};
use serde::{Deserialize, Serialize};

/// 解密后明文携带的 nonce 字节。
pub type DecryptionNonce = [u8; 16];

#[derive(
    Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash,
)]
/// 解密成功后的交易明文。
///
/// 该结构只保存解出的可执行载荷和解密 nonce；密文完整性仍由外层加密载荷校验流程保证。
pub struct DecryptedPlaintext {
    executable: TransactionExecutable,
    decryption_nonce: DecryptionNonce,
}

impl DecryptedPlaintext {
    pub fn new(executable: TransactionExecutable, decryption_nonce: DecryptionNonce) -> Self {
        Self {
            executable,
            decryption_nonce,
        }
    }

    pub fn executable(&self) -> &TransactionExecutable {
        &self.executable
    }

    pub fn decryption_nonce(&self) -> &DecryptionNonce {
        &self.decryption_nonce
    }
}

impl Plaintext for DecryptedPlaintext {}

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
/// 加密载荷认证附加数据。
///
/// 发送方和 signer authentication key 会参与密文认证，避免同一密文被挪用到不同签名上下文。
pub enum PayloadAssociatedData {
    V1 {
        sender: AccountAddress,
        signer_auth_keys: Vec<(AccountAddress, AuthenticationKey)>,
    },
}

impl PayloadAssociatedData {
    pub fn new(
        sender: AccountAddress,
        signer_auth_keys: Vec<(AccountAddress, AuthenticationKey)>,
    ) -> Self {
        Self::V1 {
            sender,
            signer_auth_keys,
        }
    }
}

impl AssociatedData for PayloadAssociatedData {}

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum DecryptionFailureReason {
    /// 密码学解密失败，例如密文无效或密钥不匹配。
    CryptoFailure,
    /// 交易超过每个区块允许的加密交易批量上限，应在后续区块重试。
    BatchLimitReached,
    /// 解密配置不可用。
    ConfigUnavailable,
    /// 解密密钥不可用。
    DecryptionKeyUnavailable,
    /// 声明的入口函数与解密后载荷中的入口函数不一致。
    ClaimedEntryFunctionMismatch,
    /// 存储的载荷哈希与解密后的载荷不匹配。
    PayloadHashMismatch,
    /// 载荷加密时使用的 epoch 与当前可用解密密钥的 epoch 不一致。
    EpochMismatch,
    /// 区块包含结束 epoch 的验证者交易（DKGResult / ChunkyDKGResult）。
    /// `NewEpochEvent` 之后 VM 会跳过的交易若被解密，会泄露发送方意图；因此这里以可重试失败
    /// 标记交易，用户需要在下一个 epoch 使用轮换后的密钥重新提交。
    EpochEndRetry,
    /// 区块 round 超过 trusted setup 容量（`num_rounds`）。
    /// 该交易在当前 epoch 无法解密，直到下一个 epoch 前都不可重试。
    TrustedSetupExhausted,
    /// 区块已经达到 `max_txns_from_block_to_execute`，因此跳过该加密交易；
    /// 应在后续区块重试。
    ExecuteBlockLimitReached,
}

/// 声明的入口函数。
///
/// 该结构镜像 types/src/transaction/script.rs 中的 EntryFunction，用于在解密前记录客户端声明的
/// 模块/函数边界；最终仍以解密后载荷和哈希承诺校验为准。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClaimedEntryFunction {
    pub module: ModuleId,
    pub function: Option<Identifier>,
}

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
/// 尚未解密的加密交易内部载荷。
pub struct EncryptedInner {
    pub ciphertext: Ciphertext,
    pub extra_config: TransactionExtraConfig,
    pub payload_hash: HashValue,
    /// 客户端提供的标签，表示提交者认为该密文使用哪个 epoch 的加密密钥生成。
    /// 这只是一个快速拒绝提示：当它和当前可用解密密钥的 epoch 不一致时可以提前失败；
    /// 它不是密码学承诺。密文完整性由 `Ciphertext::verify` 单独校验。
    pub encryption_epoch: u64,
    pub claimed_entry_fun: Option<ClaimedEntryFunction>,
}

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
/// 加密交易载荷的状态机。
///
/// 载荷只能从 `Encrypted` 转为 `Decrypted` 或 `FailedDecryption`；失败原因决定调用方是否应让用户
/// 在后续区块或后续 epoch 重试。
pub enum EncryptedPayload {
    Encrypted(EncryptedInner),
    FailedDecryption {
        original: EncryptedInner,
        eval_proof: Option<EvalProof>,
        reason: DecryptionFailureReason,
    },
    Decrypted {
        original: EncryptedInner,
        eval_proof: EvalProof,
        decrypted: DecryptedPlaintext,
    },
}

impl EncryptedPayload {
    fn original(&self) -> &EncryptedInner {
        match self {
            Self::Encrypted(original)
            | Self::FailedDecryption { original, .. }
            | Self::Decrypted { original, .. } => original,
        }
    }

    pub fn ciphertext(&self) -> &Ciphertext {
        &self.original().ciphertext
    }

    pub fn executable(&self) -> Result<TransactionExecutable> {
        Ok(match self {
            EncryptedPayload::Encrypted(_) | EncryptedPayload::FailedDecryption { .. } => {
                TransactionExecutable::Encrypted
            },
            EncryptedPayload::Decrypted { decrypted, .. } => decrypted.executable().clone(),
        })
    }

    pub fn executable_ref(&self) -> Result<TransactionExecutableRef<'_>> {
        Ok(match self {
            EncryptedPayload::Encrypted(_) | EncryptedPayload::FailedDecryption { .. } => {
                TransactionExecutableRef::Encrypted
            },
            EncryptedPayload::Decrypted { decrypted, .. } => decrypted.executable().as_ref(),
        })
    }

    pub fn decryption_failure_reason(&self) -> Option<&DecryptionFailureReason> {
        match self {
            EncryptedPayload::FailedDecryption { reason, .. } => Some(reason),
            _ => None,
        }
    }

    pub fn extra_config(&self) -> &TransactionExtraConfig {
        &self.original().extra_config
    }

    pub fn encryption_epoch(&self) -> u64 {
        self.original().encryption_epoch
    }

    pub fn is_encrypted(&self) -> bool {
        matches!(self, Self::Encrypted(_))
    }

    /// 使用已存承诺校验解密后的明文；成功时把 `self` 转为 `Decrypted`。
    ///
    /// 若载荷哈希或声明入口函数不匹配，`self` 保持 `Encrypted`，并返回失败原因，由调用方决定
    /// 是否将载荷标记为解密失败。这里不负责执行密文本身的密码学验证。
    pub fn try_into_decrypted(
        &mut self,
        eval_proof: EvalProof,
        plaintext: DecryptedPlaintext,
    ) -> Result<(), DecryptionFailureReason> {
        let Self::Encrypted(original) = self else {
            panic!("try_into_decrypted called on non-Encrypted state");
        };

        if original.payload_hash != CryptoHash::hash(&plaintext) {
            return Err(DecryptionFailureReason::PayloadHashMismatch);
        }

        if let Some(claim) = &original.claimed_entry_fun {
            let TransactionExecutable::EntryFunction(entry_fun) = plaintext.executable() else {
                return Err(DecryptionFailureReason::ClaimedEntryFunctionMismatch);
            };
            if *entry_fun.module() != claim.module {
                return Err(DecryptionFailureReason::ClaimedEntryFunctionMismatch);
            }
            if let Some(claimed_function_id) = &claim.function
                && entry_fun.function() != claimed_function_id.as_ident_str()
            {
                return Err(DecryptionFailureReason::ClaimedEntryFunctionMismatch);
            }
        }

        *self = Self::Decrypted {
            original: original.clone(),
            eval_proof,
            decrypted: plaintext,
        };
        Ok(())
    }

    pub fn into_failed_decryption_with_reason(
        &mut self,
        eval_proof: Option<EvalProof>,
        reason: DecryptionFailureReason,
    ) -> anyhow::Result<()> {
        if let Self::Encrypted(original) = self {
            *self = Self::FailedDecryption {
                original: original.clone(),
                eval_proof,
                reason,
            };
            Ok(())
        } else {
            bail!("Payload is already in FailedDecryption or Decrypted state");
        }
        // TODO(ibalajiarun): 避免 clone。
    }

    pub fn verify(
        &self,
        sender: AccountAddress,
        signer_auth_keys: Vec<(AccountAddress, AuthenticationKey)>,
    ) -> anyhow::Result<()> {
        let associated_data = PayloadAssociatedData::new(sender, signer_auth_keys);
        self.ciphertext().verify(&associated_data)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transaction::TransactionExtraConfig;

    fn encrypted_with_hash(
        payload_hash: HashValue,
        claimed_entry_fun: Option<ClaimedEntryFunction>,
    ) -> EncryptedPayload {
        EncryptedPayload::Encrypted(EncryptedInner {
            ciphertext: Ciphertext::random(),
            extra_config: TransactionExtraConfig::V1 {
                multisig_address: None,
                replay_protection_nonce: None,
            },
            payload_hash,
            encryption_epoch: 7,
            claimed_entry_fun,
        })
    }

    #[test]
    fn try_into_decrypted_accepts_matching_hash() {
        let plaintext = DecryptedPlaintext::new(TransactionExecutable::Empty, [7; 16]);
        let mut encrypted = encrypted_with_hash(CryptoHash::hash(&plaintext), None);

        encrypted
            .try_into_decrypted(EvalProof::random(), plaintext)
            .unwrap();
        assert!(matches!(encrypted, EncryptedPayload::Decrypted { .. }));
    }

    #[test]
    fn try_into_decrypted_rejects_mismatched_hash() {
        let plaintext = DecryptedPlaintext::new(TransactionExecutable::Empty, [7; 16]);
        let mut encrypted = encrypted_with_hash(HashValue::random(), None);

        assert_eq!(
            encrypted.try_into_decrypted(EvalProof::random(), plaintext),
            Err(DecryptionFailureReason::PayloadHashMismatch)
        );
        assert!(matches!(encrypted, EncryptedPayload::Encrypted(_)));
    }

    #[test]
    fn try_into_decrypted_rejects_mismatched_entry_fun() {
        use crate::transaction::EntryFunction;
        use move_core_types::ident_str;

        let entry_fun = EntryFunction::new(
            ModuleId::new(AccountAddress::ONE, ident_str!("coin").to_owned()),
            ident_str!("transfer").to_owned(),
            vec![],
            vec![],
        );
        let plaintext =
            DecryptedPlaintext::new(TransactionExecutable::EntryFunction(entry_fun), [7; 16]);
        let claim = ClaimedEntryFunction {
            module: ModuleId::new(AccountAddress::ONE, ident_str!("other_module").to_owned()),
            function: None,
        };
        let mut encrypted = encrypted_with_hash(CryptoHash::hash(&plaintext), Some(claim));

        assert_eq!(
            encrypted.try_into_decrypted(EvalProof::random(), plaintext),
            Err(DecryptionFailureReason::ClaimedEntryFunctionMismatch)
        );
        assert!(matches!(encrypted, EncryptedPayload::Encrypted(_)));
    }

    #[test]
    fn state_transitions_preserve_encryption_epoch() {
        let mut encrypted = EncryptedPayload::Encrypted(EncryptedInner {
            ciphertext: Ciphertext::random(),
            extra_config: TransactionExtraConfig::V1 {
                multisig_address: None,
                replay_protection_nonce: None,
            },
            payload_hash: HashValue::random(),
            encryption_epoch: 11,
            claimed_entry_fun: None,
        });

        assert_eq!(encrypted.encryption_epoch(), 11);

        encrypted
            .into_failed_decryption_with_reason(None, DecryptionFailureReason::EpochMismatch)
            .unwrap();
        assert_eq!(encrypted.encryption_epoch(), 11);
    }
}
