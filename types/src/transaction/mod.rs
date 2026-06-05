// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::arc_with_non_send_sync)]

use crate::{
    account_address::AccountAddress,
    block_metadata::BlockMetadata,
    chain_id::ChainId,
    contract_event::{ContractEvent, FEE_STATEMENT_EVENT_TYPE},
    keyless::{KeylessPublicKey, KeylessSignature},
    ledger_info::LedgerInfo,
    proof::{TransactionInfoListWithProof, TransactionInfoWithProof},
    transaction::{
        authenticator::{
            AASigningData, AccountAuthenticator, AnyPublicKey, AnySignature,
            SingleKeyAuthenticator, TransactionAuthenticator,
        },
        encrypted_payload::{DecryptionFailureReason, EncryptedPayload},
    },
    vm_status::{DiscardedVMStatus, KeptVMStatus, StatusCode, StatusType, VMStatus},
    write_set::{HotStateOp, WriteSet},
};
use anyhow::{ensure, format_err, Context, Error, Result};
use aptos_crypto::{
    ed25519::*,
    hash::CryptoHash,
    multi_ed25519::{MultiEd25519PublicKey, MultiEd25519Signature},
    secp256k1_ecdsa, slh_dsa_sha2_128s,
    traits::{signing_message, SigningKey},
    CryptoMaterialError, HashValue,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use rand::Rng;
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::BTreeMap,
    convert::TryFrom,
    fmt::{self, Debug, Display, Formatter},
};

pub mod analyzed_transaction;
pub mod authenticator;
pub mod block_epilogue;
mod block_output;
mod change_set;
pub mod encrypted_payload;
mod module;
mod multisig;
mod script;
pub mod signature_verified_transaction;
pub mod use_case;
pub mod user_transaction_context;
pub mod webauthn;

pub use self::block_epilogue::{
    BlockEndInfo, BlockEndInfoExt, BlockEpiloguePayload, FeeDistribution, TBlockEndInfoExt,
};
use crate::{
    block_metadata_ext::BlockMetadataExt,
    contract_event::TransactionEvent,
    executable::ModulePath,
    fee_statement::FeeStatement,
    function_info::FunctionInfo,
    keyless::FederatedKeylessPublicKey,
    on_chain_config::{FeatureFlag, Features},
    proof::accumulator::InMemoryEventAccumulator,
    state_store::{state_key::StateKey, state_value::StateValue},
    validator_txn::ValidatorTransaction,
    write_set::TransactionWrite,
};
pub use block_output::BlockOutput;
pub use change_set::ChangeSet;
pub use module::{Module, ModuleBundle};
pub use move_core_types::transaction_argument::TransactionArgument;
use move_core_types::{
    value::{MoveStruct, MoveValue},
    vm_status::AbortLocation,
};
pub use multisig::{ExecutionError, Multisig, MultisigTransactionPayload};
use once_cell::sync::OnceCell;
pub use script::{
    ArgumentABI, EntryABI, EntryFunction, EntryFunctionABI, Script, TransactionScriptABI,
    TypeArgumentABI,
};
use serde::de::DeserializeOwned;
use std::{
    collections::BTreeSet,
    hash::Hash,
    ops::Deref,
    sync::{atomic::AtomicU64, Arc},
};

pub type Version = u64; // 账本高度，也被 StateDB 的 MVCC 版本使用。
pub type AtomicVersion = AtomicU64;

/// 测试和构造交易时使用的签名材料抽象。
///
/// 真实交易最终会落到 `TransactionAuthenticator`；这里保留不同认证方式的私钥或签名函数，
/// 用于生成 `RawTransaction` 的签名消息。
#[derive(Clone)]
pub enum Auth<'a> {
    Ed25519(&'a Ed25519PrivateKey),
    Abstraction(FunctionInfo, Arc<dyn Fn(&[u8]) -> Vec<u8>>),
    DerivableAbstraction {
        function_info: FunctionInfo,
        account_identity: Vec<u8>,
        sign_function: Arc<dyn Fn(&[u8]) -> Vec<u8>>,
    },
}

/// 防重放字段。
///
/// 普通有序交易使用 `SequenceNumber`；orderless 交易使用 `Nonce`。该值会进入签名消息和
/// Move prologue 校验，调用方不能把两种模式互换。
#[derive(Debug, Copy, Clone, Eq, PartialEq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ReplayProtector {
    Nonce(u64),
    SequenceNumber(u64),
}

impl Display for ReplayProtector {
    fn fmt(&self, f: &mut Formatter) -> fmt::Result {
        match self {
            ReplayProtector::Nonce(nonce) => write!(f, "Nonce({})", nonce),
            ReplayProtector::SequenceNumber(sequence_number) => {
                write!(f, "SequenceNumber({})", sequence_number)
            },
        }
    }
}

impl ReplayProtector {
    /// 若防重放模式为 orderless nonce，则返回 nonce。
    pub fn get_nonce(&self) -> Option<u64> {
        match self {
            ReplayProtector::Nonce(nonce) => Some(*nonce),
            ReplayProtector::SequenceNumber(_) => None,
        }
    }

    /// 若防重放模式为账户 sequence number，则返回 sequence number。
    pub fn get_sequence_number(&self) -> Option<u64> {
        match self {
            ReplayProtector::Nonce(_) => None,
            ReplayProtector::SequenceNumber(sequence_number) => Some(*sequence_number),
        }
    }

    /// 转换为 prologue 使用的 Move 运行时枚举值。
    pub fn to_move_value(&self) -> MoveValue {
        match self {
            ReplayProtector::Nonce(nonce) => {
                MoveValue::Struct(MoveStruct::RuntimeVariant(0, vec![MoveValue::U64(*nonce)]))
            },
            ReplayProtector::SequenceNumber(sequence_number) => MoveValue::Struct(
                MoveStruct::RuntimeVariant(1, vec![MoveValue::U64(*sequence_number)]),
            ),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_crypto::hash::CryptoHash;

    #[test]
    fn test_replay_protector_order() {
        let nonce = ReplayProtector::Nonce(1);
        let sequence_number = ReplayProtector::SequenceNumber(1);
        assert!(nonce < sequence_number);

        let nonce = ReplayProtector::Nonce(2);
        let sequence_number = ReplayProtector::SequenceNumber(1);
        assert!(nonce < sequence_number);

        let sequence_number1 = ReplayProtector::SequenceNumber(3);
        let sequence_number2 = ReplayProtector::SequenceNumber(4);
        assert!(sequence_number1 < sequence_number2);
    }

    #[test]
    fn test_committed_hash_matches_crypto_hash() {
        // 测试模式下 `Transaction` 派生 `BCSCryptoHash`，因此可以比较 `committed_hash()`
        // 与 `CryptoHash::hash()` 是否一致。如果 `compute_transaction_hash()` 的手写实现
        // 与 trait 实现发生偏离，该测试会失败。

        // 测试 `StateCheckpoint` 变体。
        let state_checkpoint = Transaction::StateCheckpoint(HashValue::random());
        assert_eq!(
            state_checkpoint.committed_hash(),
            state_checkpoint.hash(),
            "StateCheckpoint committed_hash should match CryptoHash::hash()"
        );

        // 测试 `BlockMetadata` 变体。
        let block_metadata = Transaction::BlockMetadata(BlockMetadata::new(
            HashValue::random(),
            1,                        // epoch
            1,                        // round
            AccountAddress::random(), // proposer
            vec![0],                  // previous_block_votes_bitvec
            vec![],                   // failed_proposer_indices
            12345,                    // timestamp_usecs
        ));
        assert_eq!(
            block_metadata.committed_hash(),
            block_metadata.hash(),
            "BlockMetadata committed_hash should match CryptoHash::hash()"
        );

        // 测试 `UserTransaction` 变体，同时覆盖 `SignedTransaction` 的缓存。
        let sender = AccountAddress::random();
        let raw_txn = RawTransaction::new_script(
            sender,
            0,
            Script::new(vec![0u8], vec![], vec![]),
            100,
            1,
            u64::MAX,
            ChainId::test(),
        );
        let signed_txn = SignedTransaction::new_single_sender(
            raw_txn,
            AccountAuthenticator::NoAccountAuthenticator,
        );
        let user_txn = Transaction::UserTransaction(signed_txn);
        assert_eq!(
            user_txn.committed_hash(),
            user_txn.hash(),
            "UserTransaction committed_hash should match CryptoHash::hash()"
        );
    }

    #[test]
    fn test_user_transaction_committed_hash_is_cached() {
        // 验证 `SignedTransaction` 会缓存 committed hash。
        let sender = AccountAddress::random();
        let raw_txn = RawTransaction::new_script(
            sender,
            0,
            Script::new(vec![0u8], vec![], vec![]),
            100,
            1,
            u64::MAX,
            ChainId::test(),
        );
        let signed_txn = SignedTransaction::new_single_sender(
            raw_txn,
            AccountAuthenticator::NoAccountAuthenticator,
        );

        // 第一次调用会计算并缓存哈希。
        let hash1 = signed_txn.committed_hash();
        // 第二次调用应返回缓存值。
        let hash2 = signed_txn.committed_hash();

        assert_eq!(hash1, hash2, "Cached hash should be consistent");

        // 验证缓存哈希与测试模式下 `BCSCryptoHash` 派生出的 `CryptoHash::hash()` 一致。
        let user_txn = Transaction::UserTransaction(signed_txn.clone());
        assert_eq!(
            hash1,
            user_txn.hash(),
            "Cached hash should match CryptoHash::hash()"
        );
    }
}

/// 客户端签名的交易主体。
///
/// `RawTransaction` 不包含签名，只承诺 sender、payload、gas、过期时间、chain id 和防重放字段。
/// 一旦被签名，这些字段都成为签名消息的一部分，验证器和 VM prologue 会基于它们执行验签、
/// chain id、gas 和 replay protection 检查。
#[derive(
    Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash,
)]
pub struct RawTransaction {
    /// 发起交易的账户地址。
    sender: AccountAddress,

    /// 该交易的账户序列号。
    ///
    /// 对 sequence-number 交易，执行时必须与 sender 账户中存储的序列号一致。
    sequence_number: u64,

    /// 交易载荷，例如要执行的脚本、entry function 或新版 payload 包装。
    payload: TransactionPayload,

    /// 该交易最多可消耗的 gas 总量。
    max_gas_amount: u64,

    /// 每个 gas unit 支付的价格。
    gas_unit_price: u64,

    /// 交易过期时间，单位为 Unix epoch 秒。
    ///
    /// 若当前链上时间大于等于该值，交易会被丢弃。可设置为很远的未来时间来表达近似不过期。
    expiration_timestamp_secs: u64,

    /// 该交易目标 Aptos 网络的 chain id。
    chain_id: ChainId,
}

impl RawTransaction {
    /// 使用任意 payload 构造新的 `RawTransaction`。
    ///
    /// payload 可以是脚本、entry function、multisig、writeset 或新版 payload 包装；调用方随后
    /// 必须使用相匹配的 authenticator 对该 raw transaction 签名。
    pub fn new(
        sender: AccountAddress,
        sequence_number: u64,
        payload: TransactionPayload,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: ChainId,
    ) -> Self {
        RawTransaction {
            sender,
            sequence_number,
            payload,
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        }
    }

    // TODO[Orderless]: 废弃该旧构造函数。
    /// 使用脚本构造新的 `RawTransaction`。
    ///
    /// 脚本交易只包含要执行的代码，不允许通过该载荷发布模块。
    pub fn new_script(
        sender: AccountAddress,
        sequence_number: u64,
        script: Script,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: ChainId,
    ) -> Self {
        RawTransaction {
            sender,
            sequence_number,
            payload: TransactionPayload::Script(script),
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        }
    }

    // TODO[Orderless]: 废弃该旧构造函数。
    /// 使用 entry function 构造新的 `RawTransaction`。
    pub fn new_entry_function(
        sender: AccountAddress,
        sequence_number: u64,
        entry_function: EntryFunction,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: ChainId,
    ) -> Self {
        RawTransaction {
            sender,
            sequence_number,
            payload: TransactionPayload::EntryFunction(entry_function),
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        }
    }

    // TODO[Orderless]: 废弃该旧构造函数。
    /// 使用 multisig payload 构造新的 `RawTransaction`。
    pub fn new_multisig(
        sender: AccountAddress,
        sequence_number: u64,
        multisig: Multisig,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: ChainId,
    ) -> Self {
        RawTransaction {
            sender,
            sequence_number,
            payload: TransactionPayload::Multisig(multisig),
            max_gas_amount,
            gas_unit_price,
            expiration_timestamp_secs,
            chain_id,
        }
    }

    // TODO[Orderless]: 新交易格式完全采用后，将 `new_txn` 作为默认构造函数，
    // 并移除其它 `new_..` 变体。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_txn(
        sender: AccountAddress,
        replay_protector: ReplayProtector,
        executable: TransactionExecutable,
        multisig_address: Option<AccountAddress>,
        max_gas_amount: u64,
        gas_unit_price: u64,
        expiration_timestamp_secs: u64,
        chain_id: ChainId,
    ) -> Self {
        match replay_protector {
            ReplayProtector::SequenceNumber(sequence_number) => RawTransaction {
                sender,
                sequence_number,
                payload: TransactionPayload::Payload(TransactionPayloadInner::V1 {
                    executable,
                    extra_config: TransactionExtraConfig::V1 {
                        multisig_address,
                        replay_protection_nonce: None,
                    },
                }),
                max_gas_amount,
                gas_unit_price,
                expiration_timestamp_secs,
                chain_id,
            },
            ReplayProtector::Nonce(nonce) => RawTransaction {
                sender,
                sequence_number: u64::MAX,
                payload: TransactionPayload::Payload(TransactionPayloadInner::V1 {
                    executable,
                    extra_config: TransactionExtraConfig::V1 {
                        multisig_address,
                        replay_protection_nonce: Some(nonce),
                    },
                }),
                max_gas_amount,
                gas_unit_price,
                expiration_timestamp_secs,
                chain_id,
            },
        }
    }

    /// 对给定 `RawTransaction` 签名，并消耗它生成 `SignatureCheckedTransaction`。
    ///
    /// 刚由该函数签出的交易预期签名有效，因此返回已验签包装。
    pub fn sign(
        self,
        private_key: &Ed25519PrivateKey,
        public_key: Ed25519PublicKey,
    ) -> Result<SignatureCheckedTransaction> {
        let signature = private_key.sign(&self)?;
        Ok(SignatureCheckedTransaction(SignedTransaction::new(
            self, public_key, signature,
        )))
    }

    /// 对 multi-agent `RawTransaction` 签名。
    ///
    /// multi-agent 交易除 sender 外还包含 secondary signers。sender 私钥和各 secondary signer
    /// 私钥都会对同一 `RawTransactionWithData` 消息签名；传入的 secondary 私钥顺序和数量必须与
    /// `secondary_signers` 完全一致。
    pub fn sign_multi_agent(
        self,
        sender_private_key: &Ed25519PrivateKey,
        secondary_signers: Vec<AccountAddress>,
        secondary_private_keys: Vec<&Ed25519PrivateKey>,
    ) -> Result<SignatureCheckedTransaction> {
        let message =
            RawTransactionWithData::new_multi_agent(self.clone(), secondary_signers.clone());
        let sender_signature = sender_private_key.sign(&message)?;
        let sender_authenticator = AccountAuthenticator::ed25519(
            Ed25519PublicKey::from(sender_private_key),
            sender_signature,
        );

        if secondary_private_keys.len() != secondary_signers.len() {
            return Err(format_err!(
                "number of secondary private keys and number of secondary signers don't match"
            ));
        }
        let mut secondary_authenticators = vec![];
        for priv_key in secondary_private_keys {
            let signature = priv_key.sign(&message)?;
            secondary_authenticators.push(AccountAuthenticator::ed25519(
                Ed25519PublicKey::from(priv_key),
                signature,
            ));
        }

        Ok(SignatureCheckedTransaction(
            SignedTransaction::new_multi_agent(
                self,
                sender_authenticator,
                secondary_signers,
                secondary_authenticators,
            ),
        ))
    }

    /// 对 fee-payer `RawTransaction` 签名。
    ///
    /// fee-payer 交易除 sender 和 secondary signers 外还包含 gas payer。sender、secondary
    /// signers 和 fee payer 都会对包含 fee payer 地址的消息签名；secondary 私钥顺序和数量必须与
    /// `secondary_signers` 完全一致。
    pub fn sign_fee_payer(
        self,
        sender_private_key: &Ed25519PrivateKey,
        secondary_signers: Vec<AccountAddress>,
        secondary_private_keys: Vec<&Ed25519PrivateKey>,
        fee_payer_address: AccountAddress,
        fee_payer_private_key: &Ed25519PrivateKey,
    ) -> Result<SignatureCheckedTransaction> {
        let message = RawTransactionWithData::new_fee_payer(
            self.clone(),
            secondary_signers.clone(),
            fee_payer_address,
        );
        let sender_signature = sender_private_key.sign(&message)?;
        let sender_authenticator = AccountAuthenticator::ed25519(
            Ed25519PublicKey::from(sender_private_key),
            sender_signature,
        );

        if secondary_private_keys.len() != secondary_signers.len() {
            return Err(format_err!(
                "number of secondary private keys and number of secondary signers don't match"
            ));
        }
        let mut secondary_authenticators = vec![];
        for priv_key in secondary_private_keys {
            let signature = priv_key.sign(&message)?;
            secondary_authenticators.push(AccountAuthenticator::ed25519(
                Ed25519PublicKey::from(priv_key),
                signature,
            ));
        }

        let fee_payer_signature = fee_payer_private_key.sign(&message)?;
        let fee_payer_authenticator = AccountAuthenticator::ed25519(
            Ed25519PublicKey::from(fee_payer_private_key),
            fee_payer_signature,
        );

        Ok(SignatureCheckedTransaction(
            SignedTransaction::new_fee_payer(
                self,
                sender_authenticator,
                secondary_signers,
                secondary_authenticators,
                fee_payer_address,
                fee_payer_authenticator,
            ),
        ))
    }

    pub fn sign_aa_transaction(
        self,
        sender_auth: Auth,
        secondary_signers: Vec<AccountAddress>,
        secondary_auths: Vec<Auth>,
        fee_payer: Option<(AccountAddress, Auth)>,
    ) -> Result<SignatureCheckedTransaction> {
        let user_signed_message = if fee_payer.is_some() {
            RawTransactionWithData::new_fee_payer(
                self.clone(),
                secondary_signers.clone(),
                AccountAddress::ZERO,
            )
        } else {
            RawTransactionWithData::new_multi_agent(self.clone(), secondary_signers.clone())
        };
        let sender_authenticator = gen_auth(sender_auth, &user_signed_message)?;

        if secondary_auths.len() != secondary_signers.len() {
            return Err(format_err!(
                "number of secondary private keys and number of secondary signers don't match"
            ));
        }
        let mut secondary_authenticators = vec![];
        for auth in secondary_auths {
            let secondary_authenticator = gen_auth(auth, &user_signed_message)?;
            secondary_authenticators.push(secondary_authenticator);
        }

        if let Some((fee_payer_address, fee_payer_auth)) = fee_payer {
            let user_signed_message = RawTransactionWithData::new_fee_payer(
                self.clone(),
                secondary_signers.clone(),
                fee_payer_address,
            );
            let fee_payer_authenticator = gen_auth(fee_payer_auth, &user_signed_message)?;
            Ok(SignatureCheckedTransaction(
                SignedTransaction::new_fee_payer(
                    self,
                    sender_authenticator,
                    secondary_signers,
                    secondary_authenticators,
                    fee_payer_address,
                    fee_payer_authenticator,
                ),
            ))
        } else {
            Ok(SignatureCheckedTransaction(
                SignedTransaction::new_multi_agent(
                    self,
                    sender_authenticator,
                    secondary_signers,
                    secondary_authenticators,
                ),
            ))
        }
    }

    /// 使用 secp256k1 ECDSA 对给定 `RawTransaction` 签名，并返回已验签包装。
    ///
    /// 刚由该函数签出的交易预期签名有效。
    pub fn sign_secp256k1_ecdsa(
        self,
        private_key: &secp256k1_ecdsa::PrivateKey,
        public_key: secp256k1_ecdsa::PublicKey,
    ) -> Result<SignatureCheckedTransaction> {
        let signature = private_key.sign(&self)?;
        Ok(SignatureCheckedTransaction(
            SignedTransaction::new_secp256k1_ecdsa(self, public_key, signature),
        ))
    }

    /// 使用 SLH-DSA-SHA2-128s 对给定 `RawTransaction` 签名，并返回已验签包装。
    ///
    /// 刚由该函数签出的交易预期签名有效。
    pub fn sign_slh_dsa_sha2_128s(
        self,
        private_key: &slh_dsa_sha2_128s::PrivateKey,
        public_key: slh_dsa_sha2_128s::PublicKey,
    ) -> Result<SignatureCheckedTransaction> {
        let signature = private_key.sign(&self)?;
        Ok(SignatureCheckedTransaction(
            SignedTransaction::new_slh_dsa_sha2_128s(self, public_key, signature),
        ))
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn multi_sign_for_testing(
        self,
        private_key: &Ed25519PrivateKey,
        public_key: Ed25519PublicKey,
    ) -> Result<SignatureCheckedTransaction> {
        let signature = private_key.sign(&self)?;
        Ok(SignatureCheckedTransaction(
            SignedTransaction::new_multisig(self, public_key.into(), signature.into()),
        ))
    }

    pub fn into_payload(self) -> TransactionPayload {
        self.payload
    }

    pub fn payload_ref(&self) -> &TransactionPayload {
        &self.payload
    }

    pub fn executable_ref(&self) -> Result<TransactionExecutableRef<'_>> {
        self.payload.executable_ref()
    }

    pub fn extra_config(&self) -> TransactionExtraConfig {
        self.payload.extra_config()
    }

    pub fn replay_protector(&self) -> ReplayProtector {
        if let Some(nonce) = self.payload.replay_protection_nonce() {
            ReplayProtector::Nonce(nonce)
        } else {
            ReplayProtector::SequenceNumber(self.sequence_number)
        }
    }

    pub fn set_gas_unit_price(&mut self, gas_unit_price: u64) {
        self.gas_unit_price = gas_unit_price;
    }

    /// 返回该交易的 sender。
    pub fn sender(&self) -> AccountAddress {
        self.sender
    }

    /// 返回用于生成交易签名的 signing message。
    pub fn signing_message(&self) -> Result<Vec<u8>, CryptoMaterialError> {
        signing_message(self)
    }

    /// 将带 `EncryptedPayload` 的 `RawTransaction` 转回验签所需的加密变体。
    ///
    /// 加密交易的签名边界是 `TransactionExecutable::Encrypted` 表达的可执行占位，而不是解密后的
    /// payload；已经解密或解密失败的交易在验签时必须重建为原始加密形态。
    pub fn as_encrypted_variant(&self) -> Cow<'_, Self> {
        match &self.payload {
            TransactionPayload::EncryptedPayload(EncryptedPayload::Decrypted {
                original, ..
            })
            | TransactionPayload::EncryptedPayload(EncryptedPayload::FailedDecryption {
                original,
                ..
            }) => Cow::Owned(RawTransaction {
                sender: self.sender,
                sequence_number: self.sequence_number,
                payload: TransactionPayload::EncryptedPayload(EncryptedPayload::Encrypted(
                    original.clone(),
                )),
                max_gas_amount: self.max_gas_amount,
                gas_unit_price: self.gas_unit_price,
                expiration_timestamp_secs: self.expiration_timestamp_secs,
                chain_id: self.chain_id,
            }),
            _ => Cow::Borrowed(self),
        }
    }
}

fn gen_auth(
    auth: Auth,
    user_signed_message: &RawTransactionWithData,
) -> Result<AccountAuthenticator> {
    Ok(match auth {
        Auth::Ed25519(private_key) => {
            let sender_signature = private_key.sign(user_signed_message)?;
            AccountAuthenticator::ed25519(Ed25519PublicKey::from(private_key), sender_signature)
        },
        Auth::Abstraction(function_info, sign_function) => {
            let digest = AASigningData::signing_message_digest(
                signing_message(user_signed_message)?,
                function_info.clone(),
            )?;
            AccountAuthenticator::abstraction(
                function_info.clone(),
                digest.clone(),
                sign_function(digest.as_ref()),
            )
        },
        Auth::DerivableAbstraction {
            function_info,
            account_identity,
            sign_function,
        } => {
            let digest = AASigningData::signing_message_digest(
                signing_message(user_signed_message)?,
                function_info.clone(),
            )?;
            AccountAuthenticator::derivable_abstraction(
                function_info.clone(),
                digest.clone(),
                sign_function(digest.as_ref()),
                account_identity.clone(),
            )
        },
    })
}

#[derive(
    Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash,
)]
pub enum RawTransactionWithData {
    MultiAgent {
        raw_txn: RawTransaction,
        secondary_signer_addresses: Vec<AccountAddress>,
    },
    MultiAgentWithFeePayer {
        raw_txn: RawTransaction,
        secondary_signer_addresses: Vec<AccountAddress>,
        fee_payer_address: AccountAddress,
    },
}

impl RawTransactionWithData {
    pub fn new_fee_payer(
        raw_txn: RawTransaction,
        secondary_signer_addresses: Vec<AccountAddress>,
        fee_payer_address: AccountAddress,
    ) -> Self {
        Self::MultiAgentWithFeePayer {
            raw_txn,
            secondary_signer_addresses,
            fee_payer_address,
        }
    }

    pub fn new_multi_agent(
        raw_txn: RawTransaction,
        secondary_signer_addresses: Vec<AccountAddress>,
    ) -> Self {
        Self::MultiAgent {
            raw_txn,
            secondary_signer_addresses,
        }
    }
}

/// 已废弃 payload 的占位包装。
///
/// 该类型用于保持旧序列化/反序列化格式可识别，避免历史数据或 serde 格式分析被破坏。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeprecatedPayload {
    // 避免 `analyze_serde_formats` 报告 0-sized container。
    dummy_value: u64,
}

/// 用户交易可携带的不同 payload 形态。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransactionPayload {
    /// 执行脚本代码的交易。
    Script(Script),
    /// 已废弃的模块包载荷，仅为兼容历史序列化保留。
    ModuleBundle(DeprecatedPayload),
    /// 执行链上已发布 entry function 的交易。
    EntryFunction(EntryFunction),
    /// multisig 交易，允许 multisig 账户所有者以该账户身份执行预先批准的交易。
    Multisig(Multisig),
    /// 支持版本化的新 payload 格式。
    ///
    /// 该格式同时携带可执行内容和额外配置；完全迁移后，上面的旧 payload 变体会继续作为兼容层存在。
    Payload(TransactionPayloadInner),
    /// 加密交易 payload；验签时必须使用加密形态重建签名消息。
    EncryptedPayload(EncryptedPayload),
}

/// 版本化交易 payload 的内部表示。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransactionPayloadInner {
    V1 {
        executable: TransactionExecutable,
        extra_config: TransactionExtraConfig,
    },
}

/// 交易 payload 中真正可执行的部分。
///
/// `Empty` 和 `Encrypted` 是新版 payload 路径中的占位/状态表达，调用方需要结合
/// `TransactionExtraConfig` 或 `EncryptedPayload` 判断是否可直接交给 VM 执行。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransactionExecutable {
    Script(Script),
    EntryFunction(EntryFunction),
    Empty,
    Encrypted,
}

impl TransactionExecutable {
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub fn is_script(&self) -> bool {
        matches!(self, Self::Script(_))
    }

    pub fn is_entry_function(&self) -> bool {
        matches!(self, Self::EntryFunction(_))
    }

    pub fn as_ref(&self) -> TransactionExecutableRef<'_> {
        match self {
            TransactionExecutable::EntryFunction(entry_function) => {
                TransactionExecutableRef::EntryFunction(entry_function)
            },
            TransactionExecutable::Script(script) => TransactionExecutableRef::Script(script),
            TransactionExecutable::Empty => TransactionExecutableRef::Empty,
            TransactionExecutable::Encrypted => TransactionExecutableRef::Encrypted,
        }
    }
}

/// `TransactionExecutable` 的借用形态，避免只读路径克隆脚本或 entry function。
#[derive(Debug, Hash, Eq, PartialEq)]
pub enum TransactionExecutableRef<'a> {
    Script(&'a Script),
    EntryFunction(&'a EntryFunction),
    Empty,
    Encrypted,
}

impl TransactionExecutableRef<'_> {
    pub fn is_empty(&self) -> bool {
        matches!(self, Self::Empty)
    }

    pub fn is_script(&self) -> bool {
        matches!(self, Self::Script(_))
    }

    pub fn is_entry_function(&self) -> bool {
        matches!(self, Self::EntryFunction(_))
    }
}

/// 更高交易限制的倍率，以基础限制的百分比表达。
///
/// `100` 表示 `1x`，`200` 表示 `2x`，`250` 表示 `2.5x`。
///
/// 不变量：该枚举的 BCS 表示必须与 Move 端表示保持一致。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum RequestedMultipliers {
    V1 {
        /// execution gas 倍率，以基础限制百分比表达，`100` 为 `1x`。
        execution_multiplier_percent: u64,
        /// IO gas 倍率，以基础限制百分比表达，`100` 为 `1x`。
        io_multiplier_percent: u64,
    },
}

impl RequestedMultipliers {
    /// 返回 execution gas 倍率百分比，`100` 为 `1x`。
    pub fn execution_multiplier_percent(&self) -> u64 {
        match self {
            Self::V1 {
                execution_multiplier_percent,
                ..
            } => *execution_multiplier_percent,
        }
    }

    /// 返回 IO gas 倍率百分比，`100` 为 `1x`。
    pub fn io_multiplier_percent(&self) -> u64 {
        match self {
            Self::V1 {
                io_multiplier_percent,
                ..
            } => *io_multiplier_percent,
        }
    }
}

/// 携带在交易 payload 中的高交易限制请求。
///
/// 该请求由 staking 证明支持，包括 stake pool owner、delegated voter 或 delegation pool
/// delegator。Move prologue 会对它进行 BCS 反序列化并校验证明。
///
/// 不变量：该枚举的 BCS 表示必须与 Move 端表示保持一致。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum UserTxnLimitsRequest {
    /// fee payer 拥有 stake pool。
    StakePoolOwner { multipliers: RequestedMultipliers },
    /// fee payer 是指定 stake pool 的 delegated voter。
    DelegatedVoter {
        pool_address: AccountAddress,
        multipliers: RequestedMultipliers,
    },
    /// fee payer 是指定 delegation pool 中的 delegator。
    DelegationPoolDelegator {
        pool_address: AccountAddress,
        multipliers: RequestedMultipliers,
    },
}

impl UserTxnLimitsRequest {
    pub fn multipliers(&self) -> &RequestedMultipliers {
        match self {
            Self::StakePoolOwner { multipliers, .. }
            | Self::DelegatedVoter { multipliers, .. }
            | Self::DelegationPoolDelegator { multipliers, .. } => multipliers,
        }
    }
}

/// VM 内部使用的高限制请求。
///
/// 该类型不会序列化进交易 payload。
#[derive(Clone, Debug)]
pub enum TxnLimitsRequest {
    /// 已批准的治理 proposal script。
    ApprovedGovernanceScript,
    /// 用户随交易提交、由 staking 证明支撑的请求。
    Staking(UserTxnLimitsRequest),
}

/// 新版 payload 附带的额外配置。
///
/// 这里承载 multisig 地址、orderless nonce 和高交易限制请求等不属于可执行代码本体的参数。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum TransactionExtraConfig {
    V1 {
        multisig_address: Option<AccountAddress>,
        // 普通交易为 `None`；orderless 交易为 `Some(nonce)`。
        replay_protection_nonce: Option<u64>,
    },
    V2 {
        multisig_address: Option<AccountAddress>,
        replay_protection_nonce: Option<u64>,
        /// 若设置，则表示该交易请求由 staking 证明支撑的更高 gas 限制。
        txn_limits_request: Option<UserTxnLimitsRequest>,
    },
}

impl TransactionPayload {
    pub fn is_multisig(&self) -> bool {
        match self {
            TransactionPayload::EntryFunction(_) => false,
            TransactionPayload::Script(_) => false,
            TransactionPayload::ModuleBundle(_) => false,
            TransactionPayload::Multisig(_) => true,
            TransactionPayload::Payload(TransactionPayloadInner::V1 { extra_config, .. }) => {
                extra_config.is_multisig()
            },
            TransactionPayload::EncryptedPayload(encrypted_payload) => {
                encrypted_payload.extra_config().is_multisig()
            },
        }
    }

    pub fn into_entry_function(self) -> EntryFunction {
        match self {
            Self::EntryFunction(f) => f,
            payload => panic!("Expected EntryFunction(_) payload, found: {:#?}", payload),
        }
    }

    pub fn replay_protection_nonce(&self) -> Option<u64> {
        self.extra_config().replay_protection_nonce()
    }

    pub fn executable(&self) -> Result<TransactionExecutable> {
        match self {
            TransactionPayload::EntryFunction(entry_function) => {
                Ok(TransactionExecutable::EntryFunction(entry_function.clone()))
            },
            TransactionPayload::Script(script) => Ok(TransactionExecutable::Script(script.clone())),
            TransactionPayload::Multisig(multisig) => Ok(multisig.as_transaction_executable()),
            TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
                Ok(executable.clone())
            },
            TransactionPayload::ModuleBundle(_) => {
                Err(format_err!("ModuleBundle variant is deprecated"))
            },
            TransactionPayload::EncryptedPayload(encrypted_payload) => {
                encrypted_payload.executable()
            },
        }
    }

    pub fn executable_ref(&self) -> Result<TransactionExecutableRef<'_>> {
        match self {
            TransactionPayload::EntryFunction(entry_function) => {
                Ok(TransactionExecutableRef::EntryFunction(entry_function))
            },
            TransactionPayload::Script(script) => Ok(TransactionExecutableRef::Script(script)),
            TransactionPayload::Multisig(multisig) => Ok(multisig.as_transaction_executable_ref()),
            TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
                Ok(executable.as_ref())
            },
            TransactionPayload::ModuleBundle(_) => {
                Err(format_err!("ModuleBundle variant is deprecated"))
            },
            TransactionPayload::EncryptedPayload(encrypted_payload) => {
                encrypted_payload.executable_ref()
            },
        }
    }

    pub fn extra_config(&self) -> TransactionExtraConfig {
        match self {
            TransactionPayload::Script(_)
            | TransactionPayload::EntryFunction(_)
            | TransactionPayload::ModuleBundle(_) => TransactionExtraConfig::V1 {
                multisig_address: None,
                replay_protection_nonce: None,
            },
            TransactionPayload::Multisig(multisig) => TransactionExtraConfig::V1 {
                multisig_address: Some(multisig.multisig_address),
                replay_protection_nonce: None,
            },
            TransactionPayload::Payload(TransactionPayloadInner::V1 { extra_config, .. }) => {
                extra_config.clone()
            },
            TransactionPayload::EncryptedPayload(encrypted_payload) => {
                encrypted_payload.extra_config().clone()
            },
        }
    }

    pub fn decryption_failure_reason(&self) -> Option<&DecryptionFailureReason> {
        match self {
            TransactionPayload::EncryptedPayload(ep) => ep.decryption_failure_reason(),
            _ => None,
        }
    }

    // transaction emitter 打印错误时使用。
    pub fn payload_type(&self) -> Cow<'static, str> {
        if self.is_multisig() {
            return "multisig".into();
        }
        match self.executable_ref() {
            Ok(TransactionExecutableRef::EntryFunction(entry_function)) => format!(
                "entry {}::{}",
                entry_function.module(),
                entry_function.function()
            )
            .into(),
            Ok(TransactionExecutableRef::Script(_)) => "script".into(),
            Ok(TransactionExecutableRef::Empty) => "empty".into(),
            Ok(TransactionExecutableRef::Encrypted) => "encrypted".into(),
            Err(_) => "deprecated_payload".into(),
        }
    }

    // SDK 和大量测试在把当前 payload 格式升级为新格式时使用。
    pub fn upgrade_payload_with_rng(
        self,
        rng: &mut impl Rng,
        use_txn_payload_v2_format: bool,
        use_orderless_transactions: bool,
    ) -> Self {
        self.upgrade_payload_with_fn(
            use_txn_payload_v2_format,
            use_orderless_transactions.then_some(|| rng.r#gen()),
        )
    }

    pub fn upgrade_payload_with_fn<F>(
        self,
        use_txn_payload_v2_format: bool,
        use_orderless_transactions: Option<F>,
    ) -> Self
    where
        F: FnOnce() -> u64,
    {
        if use_txn_payload_v2_format {
            let executable = self
                .executable()
                .expect("ModuleBundle variant is deprecated");
            let mut extra_config = self.extra_config();
            if let Some(replay_nonce_f) = use_orderless_transactions {
                extra_config = match extra_config {
                    TransactionExtraConfig::V1 {
                        multisig_address,
                        replay_protection_nonce,
                    } => TransactionExtraConfig::V1 {
                        multisig_address,
                        replay_protection_nonce: replay_protection_nonce
                            .or_else(|| Some(replay_nonce_f())),
                    },
                    TransactionExtraConfig::V2 {
                        multisig_address,
                        replay_protection_nonce,
                        txn_limits_request,
                    } => TransactionExtraConfig::V2 {
                        multisig_address,
                        replay_protection_nonce: replay_protection_nonce
                            .or_else(|| Some(replay_nonce_f())),
                        txn_limits_request,
                    },
                }
            }
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable,
                extra_config,
            })
        } else {
            self
        }
    }

    pub fn set_replay_protection_nonce(self, replay_protection_nonce: u64) -> Self {
        let executable = self
            .executable()
            .expect("ModuleBundle variant is deprecated");
        let extra_config = match self.extra_config() {
            TransactionExtraConfig::V1 {
                multisig_address,
                replay_protection_nonce: old_replay_protection_nonce,
            } => {
                assert!(
                    old_replay_protection_nonce.is_none(),
                    "trying to set replay protection nonce twice."
                );
                TransactionExtraConfig::V1 {
                    multisig_address,
                    replay_protection_nonce: Some(replay_protection_nonce),
                }
            },
            TransactionExtraConfig::V2 {
                multisig_address,
                replay_protection_nonce: old_replay_protection_nonce,
                txn_limits_request,
            } => {
                assert!(
                    old_replay_protection_nonce.is_none(),
                    "trying to set replay protection nonce twice."
                );
                TransactionExtraConfig::V2 {
                    multisig_address,
                    replay_protection_nonce: Some(replay_protection_nonce),
                    txn_limits_request,
                }
            },
        };
        TransactionPayload::Payload(TransactionPayloadInner::V1 {
            executable,
            extra_config,
        })
    }

    pub fn is_encrypted_variant(&self) -> bool {
        matches!(self, Self::EncryptedPayload(_))
    }

    pub fn as_encrypted_payload(&self) -> Option<&EncryptedPayload> {
        match self {
            Self::EncryptedPayload(payload) => Some(payload),
            _ => None,
        }
    }

    pub fn as_encrypted_payload_mut(&mut self) -> Option<&mut EncryptedPayload> {
        match self {
            Self::EncryptedPayload(payload) => Some(payload),
            _ => None,
        }
    }
}

impl TransactionExtraConfig {
    pub fn is_multisig(&self) -> bool {
        self.multisig_address().is_some()
    }

    pub fn replay_protection_nonce(&self) -> Option<u64> {
        match self {
            Self::V1 {
                replay_protection_nonce,
                ..
            }
            | Self::V2 {
                replay_protection_nonce,
                ..
            } => *replay_protection_nonce,
        }
    }

    pub fn is_orderless(&self) -> bool {
        self.replay_protection_nonce().is_some()
    }

    pub fn multisig_address(&self) -> Option<AccountAddress> {
        match self {
            Self::V1 {
                multisig_address, ..
            }
            | Self::V2 {
                multisig_address, ..
            } => *multisig_address,
        }
    }

    pub fn txn_limits_request(&self) -> Option<&UserTxnLimitsRequest> {
        match self {
            Self::V1 { .. } => None,
            Self::V2 {
                txn_limits_request, ..
            } => txn_limits_request.as_ref(),
        }
    }
}

/// writeset 交易的两种来源。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WriteSetPayload {
    /// 直接携带执行后要应用的 `ChangeSet`。
    Direct(ChangeSet),
    /// 通过运行脚本生成 `ChangeSet`。
    Script {
        /// 以指定 signer 身份执行脚本。
        execute_as: AccountAddress,
        /// 被执行的脚本体。
        script: Script,
    },
}

impl WriteSetPayload {
    pub fn should_trigger_reconfiguration_by_default(&self) -> bool {
        match self {
            Self::Direct(_) => true,
            Self::Script { .. } => false,
        }
    }
}

/// 已附带 authenticator 的交易。
///
/// `SignedTransaction` 是客户端提交给验证器的用户交易形态，验证器、mempool、executor 和 VM
/// 会在不同阶段传递它。
///
/// 重要：`SignedTransaction` 只表示“携带签名材料”，并不保证签名已经验证。需要静态表达
/// “签名已通过检查”的路径应使用 [`SignatureCheckedTransaction`] 或
/// `SignatureVerifiedTransaction::Valid`。
#[derive(Clone, Eq, Serialize, Deserialize)]
pub struct SignedTransaction {
    /// 被签名的 raw transaction。
    raw_txn: RawTransaction,

    /// 用于认证交易的公钥、签名和多签/抽象认证信息。
    authenticator: TransactionAuthenticator,

    /// raw transaction 序列化大小缓存，避免重复序列化计算大小。
    #[serde(skip)]
    raw_txn_size: OnceCell<usize>,

    /// authenticator 序列化大小缓存，避免重复序列化计算大小。
    #[serde(skip)]
    authenticator_size: OnceCell<usize>,

    /// 提交哈希缓存；缓存值不参与 serde，也不影响交易相等性。
    #[serde(skip)]
    committed_hash: OnceCell<HashValue>,
}

/// `PartialEq` 忽略可能已初始化或尚未初始化的 `OnceCell` 缓存字段。
impl PartialEq for SignedTransaction {
    fn eq(&self, other: &Self) -> bool {
        self.raw_txn == other.raw_txn && self.authenticator == other.authenticator
    }
}

/// 签名已经验证过的用户交易包装。
///
/// 该类型只能通过 [`SignedTransaction::check_signature`] 和 [`RawTransaction::sign`] 等路径创建。
/// 它的信任边界是静态类型包装：解包回 `SignedTransaction` 后，后续代码若丢失该包装就不再能从
/// 类型上区分是否已验签。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureCheckedTransaction(SignedTransaction);

impl SignatureCheckedTransaction {
    /// 返回内部 `SignedTransaction`，调用方需自行保留“已验签”这一上下文。
    pub fn into_inner(self) -> SignedTransaction {
        self.0
    }

    /// 返回内部 `RawTransaction`。
    pub fn into_raw_transaction(self) -> RawTransaction {
        self.0.into_raw_transaction()
    }
}

impl Deref for SignatureCheckedTransaction {
    type Target = SignedTransaction;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl Debug for SignedTransaction {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "SignedTransaction {{ \n \
             {{ raw_txn: {:#?}, \n \
             authenticator: {:#?}, \n \
             }} \n \
             }}",
            self.raw_txn, self.authenticator
        )
    }
}

impl SignedTransaction {
    pub fn new_signed_transaction(
        raw_txn: RawTransaction,
        authenticator: TransactionAuthenticator,
    ) -> SignedTransaction {
        SignedTransaction {
            raw_txn,
            authenticator,
            raw_txn_size: OnceCell::new(),
            authenticator_size: OnceCell::new(),
            committed_hash: OnceCell::new(),
        }
    }

    pub fn new(
        raw_txn: RawTransaction,
        public_key: Ed25519PublicKey,
        signature: Ed25519Signature,
    ) -> SignedTransaction {
        let authenticator = TransactionAuthenticator::ed25519(public_key, signature);
        SignedTransaction {
            raw_txn,
            authenticator,
            raw_txn_size: OnceCell::new(),
            authenticator_size: OnceCell::new(),
            committed_hash: OnceCell::new(),
        }
    }

    pub fn new_fee_payer(
        raw_txn: RawTransaction,
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
        fee_payer_address: AccountAddress,
        fee_payer_signer: AccountAuthenticator,
    ) -> Self {
        let authenticator = TransactionAuthenticator::fee_payer(
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        );
        Self::new_signed_transaction(raw_txn, authenticator)
    }

    pub fn new_multisig(
        raw_txn: RawTransaction,
        public_key: MultiEd25519PublicKey,
        signature: MultiEd25519Signature,
    ) -> SignedTransaction {
        let authenticator = TransactionAuthenticator::multi_ed25519(public_key, signature);
        Self::new_signed_transaction(raw_txn, authenticator)
    }

    pub fn new_multi_agent(
        raw_txn: RawTransaction,
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
    ) -> Self {
        let authenticator = TransactionAuthenticator::multi_agent(
            sender,
            secondary_signer_addresses,
            secondary_signers,
        );
        Self::new_signed_transaction(raw_txn, authenticator)
    }

    pub fn new_secp256k1_ecdsa(
        raw_txn: RawTransaction,
        public_key: secp256k1_ecdsa::PublicKey,
        signature: secp256k1_ecdsa::Signature,
    ) -> SignedTransaction {
        let authenticator = AccountAuthenticator::single_key(SingleKeyAuthenticator::new(
            AnyPublicKey::secp256k1_ecdsa(public_key),
            AnySignature::secp256k1_ecdsa(signature),
        ));
        Self::new_single_sender(raw_txn, authenticator)
    }

    pub fn new_slh_dsa_sha2_128s(
        raw_txn: RawTransaction,
        public_key: slh_dsa_sha2_128s::PublicKey,
        signature: slh_dsa_sha2_128s::Signature,
    ) -> SignedTransaction {
        let authenticator = AccountAuthenticator::single_key(SingleKeyAuthenticator::new(
            AnyPublicKey::slh_dsa_sha2_128s(public_key),
            AnySignature::slh_dsa_sha2_128s(signature),
        ));
        Self::new_single_sender(raw_txn, authenticator)
    }

    pub fn new_keyless(
        raw_txn: RawTransaction,
        public_key: KeylessPublicKey,
        signature: KeylessSignature,
    ) -> SignedTransaction {
        let authenticator = AccountAuthenticator::single_key(SingleKeyAuthenticator::new(
            AnyPublicKey::keyless(public_key),
            AnySignature::keyless(signature),
        ));
        Self::new_single_sender(raw_txn, authenticator)
    }

    pub fn new_federated_keyless(
        raw_txn: RawTransaction,
        public_key: FederatedKeylessPublicKey,
        signature: KeylessSignature,
    ) -> SignedTransaction {
        let authenticator = AccountAuthenticator::single_key(SingleKeyAuthenticator::new(
            AnyPublicKey::federated_keyless(public_key),
            AnySignature::keyless(signature),
        ));
        Self::new_single_sender(raw_txn, authenticator)
    }

    pub fn new_single_sender(
        raw_txn: RawTransaction,
        authenticator: AccountAuthenticator,
    ) -> SignedTransaction {
        Self::new_signed_transaction(
            raw_txn,
            TransactionAuthenticator::single_sender(authenticator),
        )
    }

    pub fn authenticator(&self) -> TransactionAuthenticator {
        self.authenticator.clone()
    }

    pub fn authenticator_ref(&self) -> &TransactionAuthenticator {
        &self.authenticator
    }

    pub fn sender(&self) -> AccountAddress {
        self.raw_txn.sender
    }

    pub fn into_raw_transaction(self) -> RawTransaction {
        self.raw_txn
    }

    pub fn raw_transaction_ref(&self) -> &RawTransaction {
        &self.raw_txn
    }

    pub fn sequence_number(&self) -> u64 {
        self.raw_txn.sequence_number
    }

    pub fn chain_id(&self) -> ChainId {
        self.raw_txn.chain_id
    }

    pub fn payload(&self) -> &TransactionPayload {
        &self.raw_txn.payload
    }

    pub fn executable_ref(&self) -> Result<TransactionExecutableRef<'_>> {
        self.raw_txn.executable_ref()
    }

    pub fn extra_config(&self) -> TransactionExtraConfig {
        self.raw_txn.extra_config()
    }

    pub fn multisig_address(&self) -> Option<AccountAddress> {
        self.raw_txn.extra_config().multisig_address()
    }

    pub fn is_module_bundle(&self) -> bool {
        matches!(self.raw_txn.payload, TransactionPayload::ModuleBundle(_))
    }

    pub fn max_gas_amount(&self) -> u64 {
        self.raw_txn.max_gas_amount
    }

    pub fn gas_unit_price(&self) -> u64 {
        self.raw_txn.gas_unit_price
    }

    pub fn expiration_timestamp_secs(&self) -> u64 {
        self.raw_txn.expiration_timestamp_secs
    }

    pub fn raw_txn_bytes_len(&self) -> usize {
        *self.raw_txn_size.get_or_init(|| {
            if self.is_encrypted_txn() {
                let enc_raw_txn = self.raw_txn.as_encrypted_variant();
                bcs::serialized_size(enc_raw_txn.as_ref())
                    .expect("Unable to serialize RawTransaction")
            } else {
                bcs::serialized_size(&self.raw_txn).expect("Unable to serialize RawTransaction")
            }
        })
    }

    pub fn txn_bytes_len(&self) -> usize {
        let authenticator_size = *self.authenticator_size.get_or_init(|| {
            bcs::serialized_size(&self.authenticator)
                .expect("Unable to serialize TransactionAuthenticator")
        });
        self.raw_txn_bytes_len() + authenticator_size
    }

    /// 检查该交易签名，签名有效时返回 `SignatureCheckedTransaction`。
    ///
    /// 该方法会消耗 `SignedTransaction` 并把“已验签”状态编码进返回类型。
    pub fn check_signature(self) -> Result<SignatureCheckedTransaction> {
        self.authenticator.verify(&self.raw_txn)?;
        Ok(SignatureCheckedTransaction(self))
    }

    /// 只检查签名是否有效，不改变该值的静态类型。
    pub fn verify_signature(&self) -> Result<()> {
        self.authenticator.verify(&self.raw_txn)?;
        Ok(())
    }

    pub fn contains_duplicate_signers(&self) -> bool {
        let mut all_signer_addresses = self.authenticator.secondary_signer_addresses();
        all_signer_addresses.push(self.sender());
        let mut s = BTreeSet::new();
        all_signer_addresses.iter().any(|a| !s.insert(*a))
    }

    pub fn is_multi_agent(&self) -> bool {
        matches!(
            self.authenticator,
            TransactionAuthenticator::MultiAgent { .. }
        )
    }

    /// 返回该用户交易提交到链上时使用的哈希。
    ///
    /// 加密交易会先恢复为签名边界要求的加密变体再计算哈希。
    pub fn committed_hash(&self) -> HashValue {
        *self.committed_hash.get_or_init(|| {
            if self.is_encrypted_txn() {
                compute_transaction_hash(&Transaction::UserTransaction(
                    self.clone().into_encrypted_variant(),
                ))
            } else {
                compute_transaction_hash(&Transaction::UserTransaction(self.clone()))
            }
        })
    }

    pub fn replay_protector(&self) -> ReplayProtector {
        self.raw_txn.replay_protector()
    }

    pub fn is_encrypted_txn(&self) -> bool {
        self.payload().is_encrypted_variant()
    }

    pub fn payload_mut(&mut self) -> &mut TransactionPayload {
        &mut self.raw_txn.payload
    }

    /// 将带 `EncryptedPayload` 的 `SignedTransaction` 转回验签所需的加密变体。
    ///
    /// 加密交易的签名检查基于 `TransactionExecutable::Encrypted`，而不是解密后的 payload。
    pub fn into_encrypted_variant(self) -> Self {
        SignedTransaction {
            raw_txn: self.raw_txn.as_encrypted_variant().into_owned(),
            authenticator: self.authenticator,
            raw_txn_size: OnceCell::new(),
            authenticator_size: OnceCell::new(),
            committed_hash: OnceCell::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum IndexedTransactionSummary {
    V1 {
        sender: AccountAddress,
        version: Version,
        transaction_hash: HashValue,
        replay_protector: ReplayProtector,
    },
}

impl IndexedTransactionSummary {
    pub fn version(&self) -> Version {
        match self {
            IndexedTransactionSummary::V1 { version, .. } => *version,
        }
    }

    pub fn transaction_hash(&self) -> HashValue {
        match self {
            IndexedTransactionSummary::V1 {
                transaction_hash, ..
            } => *transaction_hash,
        }
    }

    pub fn replay_protector(&self) -> ReplayProtector {
        match self {
            IndexedTransactionSummary::V1 {
                replay_protector, ..
            } => *replay_protector,
        }
    }

    pub fn sender(&self) -> AccountAddress {
        match self {
            IndexedTransactionSummary::V1 { sender, .. } => *sender,
        }
    }
}
/// 携带交易本体、可选事件和 `TransactionInfo` 证明的账本版本记录。
///
/// 同步和 API 路径可用它证明某个版本的交易被指定 `LedgerInfo` 承诺；证明验证前，调用方必须
/// 已信任该 `LedgerInfo`。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct TransactionWithProof {
    pub version: Version,
    pub transaction: Transaction,
    pub events: Option<Vec<ContractEvent>>,
    pub proof: TransactionInfoWithProof,
}

impl TransactionWithProof {
    /// 构造带证明的交易记录。
    pub fn new(
        version: Version,
        transaction: Transaction,
        events: Option<Vec<ContractEvent>>,
        proof: TransactionInfoWithProof,
    ) -> Self {
        Self {
            version,
            transaction,
            events,
            proof,
        }
    }

    /// 使用给定 `LedgerInfo` 验证交易哈希、事件根和交易 accumulator 证明。
    pub fn verify(&self, ledger_info: &LedgerInfo) -> Result<()> {
        let txn_hash = self.transaction.committed_hash();
        ensure!(
            txn_hash == self.proof.transaction_info().transaction_hash(),
            "Transaction hash ({}) not expected ({}).",
            txn_hash,
            self.proof.transaction_info().transaction_hash(),
        );

        if let Some(events) = &self.events {
            let event_hashes: Vec<_> = events.iter().map(CryptoHash::hash).collect();
            let event_root_hash =
                InMemoryEventAccumulator::from_leaves(&event_hashes[..]).root_hash();
            ensure!(
                event_root_hash == self.proof.transaction_info().event_root_hash(),
                "Event root hash ({}) not expected ({}).",
                event_root_hash,
                self.proof.transaction_info().event_root_hash(),
            );
        }

        self.proof.verify(ledger_info, self.version)
    }

    /// 验证 `self` 携带的交易和证明，并要求它匹配指定用户交易参数。
    ///
    /// 若没有返回错误，则保证：
    /// 1. 该交易存在于 `ledger_info` 表示的账本中。
    /// 2. 该交易是 `UserTransaction`。
    /// 3. 该用户交易的 `version`、`sender` 和 `replay_protector` 与参数一致。
    ///
    /// 如果调用点本来就需要从该结构获知这些参数，应直接读取结构内字段后再传入。
    pub fn verify_user_txn(
        &self,
        ledger_info: &LedgerInfo,
        version: Version,
        sender: AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Result<()> {
        let signed_transaction = self
            .transaction
            .try_as_signed_user_txn()
            .context("not user transaction")?;

        ensure!(
            self.version == version,
            "Version ({}) is not expected ({}).",
            self.version,
            version,
        );
        ensure!(
            signed_transaction.sender() == sender,
            "Sender ({}) not expected ({}).",
            signed_transaction.sender(),
            sender,
        );
        ensure!(
            signed_transaction.replay_protector() == replay_protector,
            "Replay protector ({}) not expected ({}).",
            signed_transaction.replay_protector(),
            replay_protector,
        );

        self.verify(ledger_info)
    }
}

/// VM 执行结果的保留状态，包含比 `VMStatus` 更适合持久化的失败分类。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), proptest(no_params))]
pub enum ExecutionStatus {
    Success,
    OutOfGas,
    MoveAbort {
        location: AbortLocation,
        code: u64,
        info: Option<AbortInfo>,
    },
    ExecutionFailure {
        location: AbortLocation,
        function: u16,
        code_offset: u16,
    },
    MiscellaneousError(Option<StatusCode>),
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), proptest(no_params))]
/// Move abort 的可读补充信息。
pub struct AbortInfo {
    pub reason_name: String,
    pub description: String,
}

impl From<KeptVMStatus> for ExecutionStatus {
    fn from(kept_status: KeptVMStatus) -> Self {
        match kept_status {
            KeptVMStatus::Executed => ExecutionStatus::Success,
            KeptVMStatus::OutOfGas => ExecutionStatus::OutOfGas,
            KeptVMStatus::MoveAbort {
                location,
                code,
                message,
            } => ExecutionStatus::MoveAbort {
                location,
                code,
                info: message.map(|message| AbortInfo {
                    reason_name: "".to_string(), // 后续由状态解释层补充。
                    description: message,
                }),
            },
            KeptVMStatus::ExecutionFailure {
                location: loc,
                function: func,
                code_offset: offset,
                message: _,
            } => ExecutionStatus::ExecutionFailure {
                location: loc,
                function: func,
                code_offset: offset,
            },
            KeptVMStatus::MiscellaneousError => ExecutionStatus::MiscellaneousError(None),
        }
    }
}

impl ExecutionStatus {
    pub fn is_success(&self) -> bool {
        matches!(self, ExecutionStatus::Success)
    }

    pub fn aug_with_aux_data(self, aux_data: &TransactionAuxiliaryData) -> Self {
        if let Some(aux_error) = aux_data.get_detail_error_message() {
            if let ExecutionStatus::MiscellaneousError(status_code) = self {
                if status_code.is_none() {
                    return ExecutionStatus::MiscellaneousError(Some(aux_error.status_code()));
                }
            }
        }
        self
    }

    // 仅供 simulation API 展示详细错误信息；生产执行路径不应依赖该合并逻辑。
    pub fn conmbine_vm_status_for_simulation(
        aux_data: &TransactionAuxiliaryData,
        partial_status: TransactionStatus,
    ) -> Self {
        match partial_status {
            TransactionStatus::Keep(exec_status) => exec_status.aug_with_aux_data(aux_data),
            TransactionStatus::Discard(status) => ExecutionStatus::MiscellaneousError(Some(status)),
            _ => ExecutionStatus::MiscellaneousError(None),
        }
    }
}

/// 交易执行后的提交决策。
///
/// VM 根据执行结果决定输出应被 `Keep` 还是 `Discard`：`Keep` 表示写集、事件和 gas 会进入
/// `TransactionOutput`/`TransactionInfo`；`Discard` 表示交易不应提交其输出；`Retry` 用于
/// reconfiguration 等需要重新执行的场景。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionStatus {
    /// 丢弃交易输出，不提交写集和事件。
    Discard(DiscardedVMStatus),

    /// 保留交易输出，并把执行状态写入 `TransactionInfo`。
    Keep(ExecutionStatus),

    /// 需要重试该交易，例如 reconfiguration 后重新执行。
    Retry,
}

impl TransactionStatus {
    pub fn status(&self) -> Result<ExecutionStatus, StatusCode> {
        match self {
            Self::Keep(status) => Ok(status.clone()),
            Self::Discard(code) => Err(*code),
            Self::Retry => Err(StatusCode::UNKNOWN_VALIDATION_STATUS),
        }
    }

    pub fn is_discarded(&self) -> bool {
        match self {
            Self::Discard(_) | Self::Retry => true,
            Self::Keep(_) => false,
        }
    }

    pub fn is_kept(&self) -> bool {
        !self.is_discarded()
    }

    pub fn is_retry(&self) -> bool {
        matches!(self, Self::Retry)
    }

    pub fn as_kept_status(&self) -> Result<ExecutionStatus> {
        match self {
            Self::Keep(s) => Ok(s.clone()),
            status => Err(format_err!("Expected kept status, got {:?}", status)),
        }
    }

    pub fn from_vm_status(
        vm_status: VMStatus,
        features: &Features,
        memory_limit_exceeded_as_miscellaneous_error: bool,
    ) -> Self {
        let status_code = vm_status.status_code();
        // TODO: Move 仓库中的 keep_or_discard 逻辑应废弃，并重构到这里。
        match vm_status.keep_or_discard(
            features.is_enabled(FeatureFlag::ENABLE_FUNCTION_VALUES),
            memory_limit_exceeded_as_miscellaneous_error,
            features.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V10),
        ) {
            Ok(recorded) => match recorded {
                // TODO(bowu): status code 应从 transaction status 中移除。
                KeptVMStatus::MiscellaneousError => {
                    Self::Keep(ExecutionStatus::MiscellaneousError(Some(status_code)))
                },
                _ => Self::Keep(recorded.into()),
            },
            Err(code) => {
                if code.status_type() == StatusType::InvariantViolation
                    && features.is_enabled(FeatureFlag::CHARGE_INVARIANT_VIOLATION)
                {
                    Self::Keep(ExecutionStatus::MiscellaneousError(Some(code)))
                } else {
                    Self::Discard(code)
                }
            },
        }
    }

    pub fn from_executed_vm_status(vm_status: VMStatus) -> Self {
        if vm_status == VMStatus::Executed {
            Self::Keep(ExecutionStatus::Success)
        } else {
            panic!("Auto-conversion should not be called with non-executed status.")
        }
    }
}

impl From<ExecutionStatus> for TransactionStatus {
    fn from(txn_execution_status: ExecutionStatus) -> Self {
        Self::Keep(txn_execution_status)
    }
}

/// VM validator 对交易做静态/准入检查后的结果。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct VMValidatorResult {
    /// 校验结果：`None` 表示通过校验，`Some(DiscardedVMStatus)` 表示应丢弃该交易。
    status: Option<DiscardedVMStatus>,

    /// 交易优先级分数，例如基于 gas price。
    ///
    /// 仅当 `status` 为 `None` 时使用，值越大优先级越高。
    score: u64,
}

impl VMValidatorResult {
    pub fn new(vm_status: Option<DiscardedVMStatus>, score: u64) -> Self {
        debug_assert!(
            match vm_status {
                None => true,
                Some(status) =>
                    status.status_type() == StatusType::Unknown
                        || status.status_type() == StatusType::Validation
                        || status.status_type() == StatusType::InvariantViolation
                        || status.status_type() == StatusType::Execution,
            },
            "Unexpected discarded status: {:?}",
            vm_status
        );
        Self {
            status: vm_status,
            score,
        }
    }

    pub fn error(vm_status: DiscardedVMStatus) -> Self {
        Self {
            status: Some(vm_status),
            score: 0,
        }
    }

    pub fn status(&self) -> Option<DiscardedVMStatus> {
        self.status
    }

    pub fn score(&self) -> u64 {
        self.score
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// VM 错误的可持久化补充信息。
pub struct VMErrorDetail {
    pub status_code: StatusCode,
    pub message: Option<String>,
}

impl VMErrorDetail {
    pub fn new(status_code: StatusCode, message: Option<String>) -> Self {
        Self {
            status_code,
            message,
        }
    }

    pub fn status_code(&self) -> StatusCode {
        self.status_code
    }

    pub fn message(&self) -> &Option<String> {
        &self.message
    }
}
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// `TransactionOutput` 之外的辅助执行数据。
///
/// 这些数据不参与 `TransactionInfo` 哈希，主要用于返回更详细的模拟或调试错误信息。
pub struct TransactionAuxiliaryDataV1 {
    pub detail_error_message: Option<VMErrorDetail>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 交易辅助数据的版本化容器。
pub enum TransactionAuxiliaryData {
    #[default]
    None,
    V1(TransactionAuxiliaryDataV1),
}

impl TransactionAuxiliaryData {
    pub fn get_detail_error_message(&self) -> Option<&VMErrorDetail> {
        match self {
            Self::V1(data) => data.detail_error_message.as_ref(),
            _ => None,
        }
    }
}

/// VM 执行一笔交易后产生的输出。
///
/// 该结构描述执行后的状态变更、事件、gas 和提交状态。只有 `TransactionStatus::Keep` 的输出
/// 才会作为提交结果进入存储；`auxiliary_data` 不参与 `TransactionInfo` 哈希，只承载额外错误信息。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TransactionOutput {
    /// 该交易执行后要应用到状态存储的写集。
    write_set: WriteSet,

    /// 该交易执行过程中产生的事件列表。
    events: Vec<ContractEvent>,

    /// 执行消耗的 gas 数量。
    gas_used: u64,

    /// 执行状态；详细错误信息不存放在这里，而是放入 `auxiliary_data`。
    status: TransactionStatus,

    /// 交易辅助数据，包含不参与哈希计算的详细错误信息。
    #[serde(skip)]
    auxiliary_data: TransactionAuxiliaryData,
}

impl TransactionOutput {
    /// 构造交易执行输出。
    ///
    /// 调用方负责保证 `write_set`、`events`、`gas_used` 和 `status` 与 VM 执行结果一致。
    pub fn new(
        write_set: WriteSet,
        events: Vec<ContractEvent>,
        gas_used: u64,
        status: TransactionStatus,
        auxiliary_data: TransactionAuxiliaryData,
    ) -> Self {
        // TODO: 增加 feature flag 后再启用。
        TransactionOutput {
            write_set,
            events,
            gas_used,
            status,
            auxiliary_data,
        }
    }

    /// 构造带写集的成功输出，常用于测试或系统路径。
    pub fn new_success_with_write_set(write_set: WriteSet) -> Self {
        Self {
            write_set,
            events: vec![],
            gas_used: 0,
            status: TransactionStatus::Keep(ExecutionStatus::Success),
            auxiliary_data: TransactionAuxiliaryData::None,
        }
    }

    /// 构造没有写入和事件的成功输出。
    pub fn new_empty_success() -> Self {
        Self::new_success_with_write_set(WriteSet::default())
    }

    /// 拆出写集和事件；gas、状态和辅助数据会被丢弃。
    ///
    /// 仅应在调用方明确只需要状态变更和事件的兼容路径使用。
    pub fn into(self) -> (WriteSet, Vec<ContractEvent>) {
        (self.write_set, self.events)
    }

    /// 查看执行后要应用的写集。
    pub fn write_set(&self) -> &WriteSet {
        &self.write_set
    }

    // total_supply 分片聚合路径使用的特殊更新函数。`TransactionOutput` 已经物化写集；
    // 为了把各分片的 total_supply delta 聚合回写集，重新物化整份写集成本较高，因此这里保留
    // 原地更新的兼容路径。
    pub fn update_total_supply(&mut self, value: u128) {
        self.write_set.update_total_supply(value);
    }

    /// 查看执行产生的事件。
    pub fn events(&self) -> &[ContractEvent] {
        &self.events
    }

    /// 返回执行消耗的 gas。
    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    /// 返回交易输出的提交状态。
    pub fn status(&self) -> &TransactionStatus {
        &self.status
    }

    /// 返回不参与提交哈希的辅助数据。
    pub fn auxiliary_data(&self) -> &TransactionAuxiliaryData {
        &self.auxiliary_data
    }

    /// 完整拆出交易输出的所有组成部分。
    pub fn unpack(
        self,
    ) -> (
        WriteSet,
        Vec<ContractEvent>,
        u64,
        TransactionStatus,
        TransactionAuxiliaryData,
    ) {
        let Self {
            write_set,
            events,
            gas_used,
            status,
            auxiliary_data,
        } = self;
        (write_set, events, gas_used, status, auxiliary_data)
    }

    /// 校验该输出是否与已提交的 `TransactionInfo` 摘要一致。
    ///
    /// 该函数重新计算写集哈希和事件 accumulator 根，并比较 gas、状态等字段。调用方可传入
    /// 期望写集/事件用于错误信息展示；它们不参与额外逻辑。
    pub fn ensure_match_transaction_info(
        &self,
        version: Version,
        txn_info: &TransactionInfo,
        expected_write_set: Option<&WriteSet>,
        expected_events: Option<&[ContractEvent]>,
    ) -> Result<()> {
        const ERR_MSG: &str = "TransactionOutput does not match TransactionInfo";

        let expected_txn_status: TransactionStatus = txn_info.status().clone().into();
        ensure!(
            self.status() == &expected_txn_status,
            "{}: version:{}, status:{:?}, auxiliary data:{:?}, expected:{:?}",
            ERR_MSG,
            version,
            self.status(),
            self.auxiliary_data(),
            expected_txn_status,
        );

        ensure!(
            self.gas_used() == txn_info.gas_used(),
            "{}: version:{}, gas_used:{:?}, expected:{:?}",
            ERR_MSG,
            version,
            self.gas_used(),
            txn_info.gas_used(),
        );

        let write_set_hash = CryptoHash::hash(self.write_set());
        ensure!(
            write_set_hash == txn_info.state_change_hash(),
            "{}: version:{}, write_set_hash:{:?}, expected:{:?}, write_set: {:?}, expected(if known): {:?}",
            ERR_MSG,
            version,
            write_set_hash,
            txn_info.state_change_hash(),
            self.write_set,
            expected_write_set,
        );

        let event_hashes = self
            .events()
            .iter()
            .map(CryptoHash::hash)
            .collect::<Vec<_>>();
        let event_root_hash = InMemoryEventAccumulator::from_leaves(&event_hashes).root_hash;
        ensure!(
            event_root_hash == txn_info.event_root_hash(),
            "{}: version:{}, event_root_hash:{:?}, expected:{:?}, events: {:?}, expected(if known): {:?}",
            ERR_MSG,
            version,
            event_root_hash,
            txn_info.event_root_hash(),
            self.events(),
            expected_events,
        );

        Ok(())
    }

    /// 从事件列表末尾向前查找 fee statement。
    pub fn try_extract_fee_statement(&self) -> Result<Option<FeeStatement>> {
        // fee statement 预期是最后一个事件，因此从后向前查找。
        for event in self.events.iter().rev() {
            if let Some(fee_statement) = event.try_v2_typed(&FEE_STATEMENT_EVENT_TYPE)? {
                return Ok(Some(fee_statement));
            }
        }
        Ok(None)
    }

    /// 判断该输出是否包含 new epoch 事件。
    pub fn has_new_epoch_event(&self) -> bool {
        self.events.iter().any(ContractEvent::is_new_epoch_event)
    }

    /// 以状态存储可应用的 `(StateKey, Option<StateValue>)` 形态查看写集。
    pub fn state_update_refs(&self) -> impl Iterator<Item = (&StateKey, Option<&StateValue>)> + '_ {
        self.write_set.state_update_refs()
    }

    /// 附加热状态提升信息；该信息当前不参与 `TransactionInfo` 哈希。
    pub fn add_hotness(&mut self, hotness: BTreeMap<StateKey, HotStateOp>) {
        self.write_set.add_hotness(hotness);
    }
}

/// 存入交易 accumulator 的提交摘要。
///
/// `TransactionInfo` 将交易哈希、写集哈希、事件根、状态 checkpoint、gas 和执行状态绑定在一起。
/// 轻客户端和同步证明通过它验证某个版本的交易及执行结果是否被 `LedgerInfo` 中的 accumulator
/// 根承诺。
#[derive(Clone, CryptoHasher, BCSCryptoHash, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum TransactionInfo {
    V0(TransactionInfoV0),
}

impl TransactionInfo {
    /// 构造当前版本的交易提交摘要。
    pub fn new(
        transaction_hash: HashValue,
        state_change_hash: HashValue,
        event_root_hash: HashValue,
        state_checkpoint_hash: Option<HashValue>,
        gas_used: u64,
        status: ExecutionStatus,
        auxiliary_info_hash: Option<HashValue>,
    ) -> Self {
        Self::V0(TransactionInfoV0::new(
            transaction_hash,
            state_change_hash,
            event_root_hash,
            state_checkpoint_hash,
            gas_used,
            status,
            auxiliary_info_hash,
        ))
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_placeholder(
        gas_used: u64,
        state_checkpoint_hash: Option<HashValue>,
        status: ExecutionStatus,
    ) -> Self {
        Self::new(
            HashValue::default(),
            HashValue::default(),
            HashValue::default(),
            state_checkpoint_hash,
            gas_used,
            status,
            Some(HashValue::default()),
        )
    }

    #[cfg(any(test, feature = "fuzzing"))]
    fn dummy() -> Self {
        Self::new(
            HashValue::default(),
            HashValue::default(),
            HashValue::default(),
            None,
            0,
            ExecutionStatus::Success,
            Some(HashValue::default()),
        )
    }
}

impl Deref for TransactionInfo {
    type Target = TransactionInfoV0;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::V0(txn_info) => txn_info,
        }
    }
}

#[derive(Clone, CryptoHasher, BCSCryptoHash, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// `TransactionInfo` 的 V0 持久化形态。
pub struct TransactionInfoV0 {
    /// 执行消耗的 gas 数量。
    gas_used: u64,

    /// VM 执行状态。
    ///
    /// 对非成功执行，该字段记录总体错误类别；execution failure 和 Move abort 可携带更详细信息，
    /// 其它错误通常只保留粗粒度分类。
    status: ExecutionStatus,

    /// 交易本身的提交哈希。
    transaction_hash: HashValue,

    /// 该交易所有事件组成的 Merkle accumulator 根哈希。
    event_root_hash: HashValue,

    /// 该交易对全局状态造成的全部变更摘要，即输出写集哈希。
    state_change_hash: HashValue,

    /// 该交易结束后全局状态 Sparse Merkle Tree 的根哈希。
    ///
    /// 具体协议配置可能只周期性生成该值，例如按区块生成。
    state_checkpoint_hash: Option<HashValue>,

    /// `PersistedAuxiliaryInfo` 的摘要哈希。
    auxiliary_info_hash: Option<HashValue>,
}

impl TransactionInfoV0 {
    /// 构造 V0 交易提交摘要。
    pub fn new(
        transaction_hash: HashValue,
        state_change_hash: HashValue,
        event_root_hash: HashValue,
        state_checkpoint_hash: Option<HashValue>,
        gas_used: u64,
        status: ExecutionStatus,
        auxiliary_info_hash: Option<HashValue>,
    ) -> Self {
        Self {
            gas_used,
            status,
            transaction_hash,
            event_root_hash,
            state_change_hash,
            state_checkpoint_hash,
            auxiliary_info_hash,
        }
    }

    pub fn transaction_hash(&self) -> HashValue {
        self.transaction_hash
    }

    pub fn state_change_hash(&self) -> HashValue {
        self.state_change_hash
    }

    pub fn has_state_checkpoint_hash(&self) -> bool {
        self.state_checkpoint_hash().is_some()
    }

    pub fn state_checkpoint_hash(&self) -> Option<HashValue> {
        self.state_checkpoint_hash
    }

    pub fn auxiliary_info_hash(&self) -> Option<HashValue> {
        self.auxiliary_info_hash
    }

    pub fn ensure_state_checkpoint_hash(&self) -> Result<HashValue> {
        self.state_checkpoint_hash
            .ok_or_else(|| format_err!("State checkpoint hash not present in TransactionInfo"))
    }

    pub fn event_root_hash(&self) -> HashValue {
        self.event_root_hash
    }

    pub fn gas_used(&self) -> u64 {
        self.gas_used
    }

    pub fn status(&self) -> &ExecutionStatus {
        &self.status
    }
}

impl Display for TransactionInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "TransactionInfo: [txn_hash: {}, state_change_hash: {}, event_root_hash: {}, state_checkpoint_hash: {:?}, gas_used: {}, recorded_status: {:?}]",
            self.transaction_hash(), self.state_change_hash(), self.event_root_hash(), self.state_checkpoint_hash(), self.gas_used(), self.status(),
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TransactionToCommit {
    pub transaction: Transaction,
    pub transaction_info: TransactionInfo,
    pub write_set: WriteSet,
    pub events: Vec<ContractEvent>,
    pub is_reconfig: bool,
    pub transaction_auxiliary_data: TransactionAuxiliaryData,
}

impl TransactionToCommit {
    pub fn new(
        transaction: Transaction,
        transaction_info: TransactionInfo,
        write_set: WriteSet,
        events: Vec<ContractEvent>,
        is_reconfig: bool,
        transaction_auxiliary_data: TransactionAuxiliaryData,
    ) -> Self {
        TransactionToCommit {
            transaction,
            transaction_info,
            write_set,
            events,
            is_reconfig,
            transaction_auxiliary_data,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy() -> Self {
        Self {
            transaction: Transaction::StateCheckpoint(HashValue::zero()),
            transaction_info: TransactionInfo::dummy(),
            write_set: Default::default(),
            events: vec![],
            is_reconfig: false,
            transaction_auxiliary_data: TransactionAuxiliaryData::default(),
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_with_events(events: Vec<ContractEvent>) -> Self {
        Self {
            events,
            ..Self::dummy()
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_with_transaction_info(transaction_info: TransactionInfo) -> Self {
        Self {
            transaction_info,
            ..Self::dummy()
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_with_transaction(transaction: Transaction) -> Self {
        Self {
            transaction,
            transaction_info: TransactionInfo::dummy(),
            ..Self::dummy()
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy_with_transaction_auxiliary_data(
        transaction_auxiliary_data: TransactionAuxiliaryData,
    ) -> Self {
        Self {
            transaction_auxiliary_data,
            ..Self::dummy()
        }
    }

    pub fn transaction(&self) -> &Transaction {
        &self.transaction
    }

    pub fn transaction_info(&self) -> &TransactionInfo {
        &self.transaction_info
    }

    pub fn has_state_checkpoint_hash(&self) -> bool {
        self.transaction_info().has_state_checkpoint_hash()
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn set_transaction_info(&mut self, txn_info: TransactionInfo) {
        self.transaction_info = txn_info
    }

    pub fn write_set(&self) -> &WriteSet {
        &self.write_set
    }

    pub fn state_update_refs(&self) -> impl Iterator<Item = (&StateKey, Option<&StateValue>)> + '_ {
        self.write_set.state_update_refs()
    }

    pub fn events(&self) -> &[ContractEvent] {
        &self.events
    }

    pub fn gas_used(&self) -> u64 {
        self.transaction_info.gas_used()
    }

    pub fn status(&self) -> &ExecutionStatus {
        self.transaction_info.status()
    }

    pub fn is_reconfig(&self) -> bool {
        self.is_reconfig
    }

    pub fn transaction_auxiliary_data(&self) -> &TransactionAuxiliaryData {
        &self.transaction_auxiliary_data
    }
}

/// 连续交易列表及其 `TransactionInfo` 证明。
///
/// 该结构用于状态同步/API 返回一段连续交易，可选携带每笔交易事件。验证时需要一个已信任的
/// `LedgerInfo` 作为根。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TransactionListWithProof {
    pub transactions: Vec<Transaction>,
    pub events: Option<Vec<Vec<ContractEvent>>>,
    pub first_transaction_version: Option<Version>,
    pub proof: TransactionInfoListWithProof,
}

impl TransactionListWithProof {
    /// 构造带证明的交易列表。
    pub fn new(
        transactions: Vec<Transaction>,
        events: Option<Vec<Vec<ContractEvent>>>,
        first_transaction_version: Option<Version>,
        proof: TransactionInfoListWithProof,
    ) -> Self {
        Self {
            transactions,
            events,
            first_transaction_version,
            proof,
        }
    }

    /// 构造空证明，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::new(
            vec![],
            None,
            None,
            TransactionInfoListWithProof::new_empty(),
        )
    }

    /// 返回交易列表中的首个版本。
    pub fn get_first_transaction_version(&self) -> Option<Version> {
        self.first_transaction_version
    }

    /// 返回交易列表中的交易数量。
    pub fn get_num_transactions(&self) -> usize {
        self.transactions.len()
    }

    /// 使用给定 `ledger_info` 验证交易列表和证明。
    ///
    /// 成功返回时保证：
    /// 1. 所有交易都存在于 `ledger_info` 承诺的交易 accumulator 中。
    /// 2. 列表中的交易版本连续。
    /// 3. 如果 `first_transaction_version` 为 `None`，列表为空；否则列表从该版本开始。
    /// 4. 如果携带事件，事件列表与证明中的事件根哈希一致。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_version: Option<Version>,
    ) -> Result<()> {
        // 校验首个交易版本与调用方期望一致。
        ensure!(
            self.get_first_transaction_version() == first_transaction_version,
            "First transaction version ({:?}) doesn't match given version ({:?}).",
            self.get_first_transaction_version(),
            first_transaction_version,
        );

        // 校验交易数量与 `TransactionInfo` 数量一致。
        ensure!(
            self.proof.transaction_infos.len() == self.get_num_transactions(),
            "The number of TransactionInfo objects ({}) does not match the number of \
             transactions ({}).",
            self.proof.transaction_infos.len(),
            self.get_num_transactions(),
        );

        // 校验交易哈希与对应 `TransactionInfo` 中记录的哈希一致。
        self.transactions
            .par_iter()
            .zip_eq(self.proof.transaction_infos.par_iter())
            .map(|(txn, txn_info)| {
                let txn_hash = txn.committed_hash();
                ensure!(
                    txn_hash == txn_info.transaction_hash(),
                    "The hash of transaction does not match the transaction info in proof. \
                     Transaction hash: {:x}. Transaction hash in txn_info: {:x}.",
                    txn_hash,
                    txn_info.transaction_hash(),
                );
                Ok(())
            })
            .collect::<Result<Vec<_>>>()?;

        // 校验这些 `TransactionInfo` 被 `ledger_info` 的 accumulator 根证明。
        self.proof
            .verify(ledger_info, self.get_first_transaction_version())?;

        // 如果响应携带事件，则校验事件根。
        if let Some(event_lists) = &self.events {
            ensure!(
                event_lists.len() == self.get_num_transactions(),
                "The length of event_lists ({}) does not match the number of transactions ({}).",
                event_lists.len(),
                self.get_num_transactions(),
            );
            event_lists
                .into_par_iter()
                .zip_eq(self.proof.transaction_infos.par_iter())
                .map(|(events, txn_info)| verify_events_against_root_hash(events, txn_info))
                .collect::<Result<Vec<_>>>()?;
        }

        Ok(())
    }
}

// 为兼容未来变更/扩展，该类型必须保持 enum 形态。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum TransactionListWithProofV2 {
    TransactionListWithAuxiliaryInfos(TransactionListWithAuxiliaryInfos),
}

impl TransactionListWithProofV2 {
    pub fn new(transaction_list_with_auxiliary_infos: TransactionListWithAuxiliaryInfos) -> Self {
        Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos)
    }

    /// 构造空证明，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::TransactionListWithAuxiliaryInfos(TransactionListWithAuxiliaryInfos::new_empty())
    }

    /// 从 V1 交易列表构造 V2 列表。
    pub fn new_from_v1(transaction_list_with_proof: TransactionListWithProof) -> Self {
        Self::TransactionListWithAuxiliaryInfos(TransactionListWithAuxiliaryInfos::new_from_v1(
            transaction_list_with_proof,
        ))
    }

    /// 消耗自身并返回内部 V1 交易列表证明。
    pub fn consume_transaction_list_with_proof(self) -> TransactionListWithProof {
        match self {
            Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos) => {
                transaction_list_with_auxiliary_infos.transaction_list_with_proof
            },
        }
    }

    /// 返回交易列表中的首个版本。
    pub fn get_first_transaction_version(&self) -> Option<Version> {
        match self {
            Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos) => {
                transaction_list_with_auxiliary_infos
                    .transaction_list_with_proof
                    .get_first_transaction_version()
            },
        }
    }

    /// 返回交易列表中的交易数量。
    pub fn get_num_transactions(&self) -> usize {
        match self {
            Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos) => {
                transaction_list_with_auxiliary_infos
                    .transaction_list_with_proof
                    .get_num_transactions()
            },
        }
    }

    /// 返回内部 V1 交易列表证明引用。
    pub fn get_transaction_list_with_proof(&self) -> &TransactionListWithProof {
        match self {
            Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos) => {
                &transaction_list_with_auxiliary_infos.transaction_list_with_proof
            },
        }
    }

    /// 返回内部持久化辅助信息引用。
    pub fn get_persisted_auxiliary_infos(&self) -> &Vec<PersistedAuxiliaryInfo> {
        match self {
            Self::TransactionListWithAuxiliaryInfos(transaction_list_with_auxiliary_infos) => {
                &transaction_list_with_auxiliary_infos.persisted_auxiliary_infos
            },
        }
    }

    /// 将 V2 交易列表证明拆成 V1 列表证明和持久化辅助信息。
    pub fn into_parts(self) -> (TransactionListWithProof, Vec<PersistedAuxiliaryInfo>) {
        match self {
            Self::TransactionListWithAuxiliaryInfos(txn_list_with_auxiliary_infos) => (
                txn_list_with_auxiliary_infos.transaction_list_with_proof,
                txn_list_with_auxiliary_infos.persisted_auxiliary_infos,
            ),
        }
    }

    /// 使用给定 `ledger_info` 验证 V2 交易列表证明。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_output_version: Option<Version>,
    ) -> Result<()> {
        match self {
            Self::TransactionListWithAuxiliaryInfos(inner) => {
                inner.verify(ledger_info, first_transaction_output_version)
            },
        }
    }
}

/// 带持久化辅助信息的交易列表证明。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TransactionListWithAuxiliaryInfos {
    pub transaction_list_with_proof: TransactionListWithProof,
    pub persisted_auxiliary_infos: Vec<PersistedAuxiliaryInfo>,
}

impl TransactionListWithAuxiliaryInfos {
    pub fn new(
        transaction_list_with_proof: TransactionListWithProof,
        persisted_auxiliary_infos: Vec<PersistedAuxiliaryInfo>,
    ) -> Self {
        Self {
            transaction_list_with_proof,
            persisted_auxiliary_infos,
        }
    }

    /// 构造空列表，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::new(TransactionListWithProof::new_empty(), vec![])
    }

    /// 从 V1 交易列表构造带辅助信息的列表。
    ///
    /// 该兼容路径会把所有 auxiliary info 设为 `None`。
    pub fn new_from_v1(transaction_list_with_proof: TransactionListWithProof) -> Self {
        let num_transaction_infos = transaction_list_with_proof.proof.transaction_infos.len();
        let persisted_auxiliary_infos = vec![PersistedAuxiliaryInfo::None; num_transaction_infos];

        Self {
            transaction_list_with_proof,
            persisted_auxiliary_infos,
        }
    }

    /// 使用给定 `ledger_info` 验证交易列表及辅助信息。
    ///
    /// 先验证内部交易列表证明，再用证明中的 `TransactionInfo` 校验辅助信息哈希。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_version: Option<Version>,
    ) -> Result<()> {
        // 先验证内部交易列表证明。
        self.transaction_list_with_proof
            .verify(ledger_info, first_transaction_version)?;

        // 再对照 `TransactionInfo` 校验辅助信息。
        verify_auxiliary_infos_against_transaction_infos(
            &self.persisted_auxiliary_infos,
            &self.transaction_list_with_proof.proof.transaction_infos,
        )
    }
}

/// 连续交易输出列表及其 `TransactionInfo` 证明。
///
/// 该结构同时携带交易本体和执行输出，用于验证某段版本的提交结果是否与 `LedgerInfo` 承诺一致。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TransactionOutputListWithProof {
    pub transactions_and_outputs: Vec<(Transaction, TransactionOutput)>,
    pub first_transaction_output_version: Option<Version>,
    pub proof: TransactionInfoListWithProof,
}

impl TransactionOutputListWithProof {
    /// 构造带证明的交易输出列表。
    pub fn new(
        transactions_and_outputs: Vec<(Transaction, TransactionOutput)>,
        first_transaction_output_version: Option<Version>,
        proof: TransactionInfoListWithProof,
    ) -> Self {
        Self {
            transactions_and_outputs,
            first_transaction_output_version,
            proof,
        }
    }

    /// 构造空证明，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::new(vec![], None, TransactionInfoListWithProof::new_empty())
    }

    /// 返回交易输出列表中的首个版本。
    pub fn get_first_output_version(&self) -> Option<Version> {
        self.first_transaction_output_version
    }

    /// 返回交易输出数量。
    pub fn get_num_outputs(&self) -> usize {
        self.transactions_and_outputs.len()
    }

    /// 使用给定 `ledger_info` 验证交易输出列表和证明。
    ///
    /// 成功返回时保证：
    /// 1. 所有 `TransactionInfo` 都存在于 `ledger_info` 承诺的 accumulator 中。
    /// 2. 如果 `first_transaction_output_version` 为 `None`，列表为空；否则列表从该版本开始。
    /// 3. 每个输出的事件、gas、写集和状态分别匹配证明中的事件根、gas used、状态变更哈希和执行状态。
    /// 4. 每笔交易哈希与对应 `TransactionInfo` 记录一致。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_output_version: Option<Version>,
    ) -> Result<()> {
        // 校验首个交易输出版本与调用方期望一致。
        ensure!(
            self.get_first_output_version() == first_transaction_output_version,
            "First transaction and output version ({:?}) doesn't match given version ({:?}).",
            self.get_first_output_version(),
            first_transaction_output_version,
        );

        // 校验交易输出数量与 `TransactionInfo` 数量一致。
        ensure!(
            self.proof.transaction_infos.len() == self.get_num_outputs(),
            "The number of TransactionInfo objects ({}) does not match the number of \
             transactions and outputs ({}).",
            self.proof.transaction_infos.len(),
            self.get_num_outputs(),
        );

        // 校验事件、写集、状态、gas 和交易哈希。
        self.transactions_and_outputs.par_iter().zip_eq(self.proof.transaction_infos.par_iter())
        .map(|((txn, txn_output), txn_info)| {
            // 按期望事件根校验事件列表。
            verify_events_against_root_hash(&txn_output.events, txn_info)?;

            // 校验输出写集哈希与 `TransactionInfo` 中的状态变更哈希一致。
            let write_set_hash = CryptoHash::hash(&txn_output.write_set);
            ensure!(
                txn_info.state_change_hash() == write_set_hash,
                "The write set in transaction output does not match the transaction info \
                     in proof. Hash of write set in transaction output: {}. Write set hash in txn_info: {}.",
                write_set_hash,
                txn_info.state_change_hash(),
            );

            // 校验输出记录的 gas 与 `TransactionInfo` 一致。
            ensure!(
                txn_output.gas_used() == txn_info.gas_used(),
                "The gas used in transaction output does not match the transaction info \
                     in proof. Gas used in transaction output: {}. Gas used in txn_info: {}.",
                txn_output.gas_used(),
                txn_info.gas_used(),
            );

            // 校验输出执行状态与 `TransactionInfo` 一致。
            ensure!(
                *txn_output.status() == TransactionStatus::Keep(txn_info.status().clone()),
                "The execution status of transaction output does not match the transaction \
                     info in proof. Status in transaction output: {:?}. Status in txn_info: {:?}.",
                txn_output.status(),
                txn_info.status(),
            );

            // 校验交易哈希与对应 `TransactionInfo` 一致。
            let txn_hash = txn.committed_hash();
            ensure!(
                txn_hash == txn_info.transaction_hash(),
                "The transaction hash does not match the hash in transaction info. \
                     Transaction hash: {:x}. Transaction hash in txn_info: {:x}.",
                txn_hash,
                txn_info.transaction_hash(),
            );
            Ok(())
        })
        .collect::<Result<Vec<_>>>()?;

        // 校验这些 `TransactionInfo` 被 `ledger_info` 的 accumulator 根证明。
        self.proof
            .verify(ledger_info, self.get_first_output_version())?;

        Ok(())
    }
}

/// 通过事件 accumulator hasher 重新计算根哈希，校验事件列表是否匹配 `TransactionInfo`。
fn verify_events_against_root_hash(
    events: &[ContractEvent],
    transaction_info: &TransactionInfo,
) -> Result<()> {
    let event_hashes: Vec<_> = events.iter().map(CryptoHash::hash).collect();
    let event_root_hash = InMemoryEventAccumulator::from_leaves(&event_hashes).root_hash();
    ensure!(
        event_root_hash == transaction_info.event_root_hash(),
        "The event root hash calculated doesn't match that carried on the \
                         transaction info! Calculated hash {:?}, transaction info hash {:?}",
        event_root_hash,
        transaction_info.event_root_hash()
    );
    Ok(())
}

// 为兼容未来变更/扩展，该类型必须保持 enum 形态。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub enum TransactionOutputListWithProofV2 {
    TransactionOutputListWithAuxiliaryInfos(TransactionOutputListWithAuxiliaryInfos),
}

impl TransactionOutputListWithProofV2 {
    pub fn new(
        transaction_output_list_with_auxiliary_infos: TransactionOutputListWithAuxiliaryInfos,
    ) -> Self {
        Self::TransactionOutputListWithAuxiliaryInfos(transaction_output_list_with_auxiliary_infos)
    }

    /// 构造空证明，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::TransactionOutputListWithAuxiliaryInfos(
            TransactionOutputListWithAuxiliaryInfos::new_empty(),
        )
    }

    /// 从 V1 输出列表构造 V2 输出列表。
    pub fn new_from_v1(transaction_output_list_with_proof: TransactionOutputListWithProof) -> Self {
        Self::TransactionOutputListWithAuxiliaryInfos(
            TransactionOutputListWithAuxiliaryInfos::new_from_v1(
                transaction_output_list_with_proof,
            ),
        )
    }

    /// 消耗自身并返回内部 V1 输出列表证明。
    pub fn consume_output_list_with_proof(self) -> TransactionOutputListWithProof {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => {
                output_list_with_auxiliary_infos.transaction_output_list_with_proof
            },
        }
    }

    /// 返回交易输出列表中的首个版本。
    pub fn get_first_output_version(&self) -> Option<Version> {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => {
                output_list_with_auxiliary_infos
                    .transaction_output_list_with_proof
                    .get_first_output_version()
            },
        }
    }

    /// 返回交易输出数量。
    pub fn get_num_outputs(&self) -> usize {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => {
                output_list_with_auxiliary_infos
                    .transaction_output_list_with_proof
                    .get_num_outputs()
            },
        }
    }

    /// 返回内部 V1 输出列表证明引用。
    pub fn get_output_list_with_proof(&self) -> &TransactionOutputListWithProof {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => {
                &output_list_with_auxiliary_infos.transaction_output_list_with_proof
            },
        }
    }

    /// 返回内部持久化辅助信息引用。
    pub fn get_persisted_auxiliary_infos(&self) -> &Vec<PersistedAuxiliaryInfo> {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => {
                &output_list_with_auxiliary_infos.persisted_auxiliary_infos
            },
        }
    }

    /// 将 V2 输出列表证明拆成 V1 输出列表证明和持久化辅助信息。
    pub fn into_parts(self) -> (TransactionOutputListWithProof, Vec<PersistedAuxiliaryInfo>) {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(output_list_with_auxiliary_infos) => (
                output_list_with_auxiliary_infos.transaction_output_list_with_proof,
                output_list_with_auxiliary_infos.persisted_auxiliary_infos,
            ),
        }
    }

    /// 使用给定 `ledger_info` 验证 V2 输出列表证明。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_output_version: Option<Version>,
    ) -> Result<()> {
        match self {
            Self::TransactionOutputListWithAuxiliaryInfos(inner) => {
                inner.verify(ledger_info, first_transaction_output_version)
            },
        }
    }
}

/// 带持久化辅助信息的交易输出列表证明。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
pub struct TransactionOutputListWithAuxiliaryInfos {
    pub transaction_output_list_with_proof: TransactionOutputListWithProof,
    pub persisted_auxiliary_infos: Vec<PersistedAuxiliaryInfo>,
}

impl TransactionOutputListWithAuxiliaryInfos {
    pub fn new(
        transaction_output_list_with_proof: TransactionOutputListWithProof,
        persisted_auxiliary_infos: Vec<PersistedAuxiliaryInfo>,
    ) -> Self {
        Self {
            transaction_output_list_with_proof,
            persisted_auxiliary_infos,
        }
    }

    /// 构造空列表，主要供测试和空响应使用。
    pub fn new_empty() -> Self {
        Self::new(TransactionOutputListWithProof::new_empty(), vec![])
    }

    /// 从 V1 输出列表构造带辅助信息的输出列表。
    ///
    /// 该兼容路径会把所有 auxiliary info 设为 `None`。
    fn new_from_v1(transaction_output_list_with_proof: TransactionOutputListWithProof) -> Self {
        let num_transaction_infos = transaction_output_list_with_proof
            .proof
            .transaction_infos
            .len();
        let persisted_auxiliary_infos = vec![PersistedAuxiliaryInfo::None; num_transaction_infos];

        Self {
            transaction_output_list_with_proof,
            persisted_auxiliary_infos,
        }
    }

    /// 使用给定 `ledger_info` 验证交易输出列表及辅助信息。
    ///
    /// 先验证内部交易输出列表证明，再用证明中的 `TransactionInfo` 校验辅助信息哈希。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        first_transaction_output_version: Option<Version>,
    ) -> Result<()> {
        // 先验证内部交易输出列表证明。
        self.transaction_output_list_with_proof
            .verify(ledger_info, first_transaction_output_version)?;

        // 再对照 `TransactionInfo` 校验辅助信息。
        verify_auxiliary_infos_against_transaction_infos(
            &self.persisted_auxiliary_infos,
            &self
                .transaction_output_list_with_proof
                .proof
                .transaction_infos,
        )
    }
}

/// 对照给定 `TransactionInfo` 校验辅助信息。
///
/// 注意：调用方应先通过 ledger info proof 验证 `TransactionInfo`；本函数只检查 auxiliary info
/// 与 `TransactionInfo` 中辅助信息哈希的一致性。
fn verify_auxiliary_infos_against_transaction_infos(
    auxiliary_infos: &[PersistedAuxiliaryInfo],
    transaction_infos: &[TransactionInfo],
) -> Result<()> {
    // 校验辅助信息数量与 `TransactionInfo` 数量一致。
    ensure!(
        auxiliary_infos.len() == transaction_infos.len(),
        "The number of auxiliary infos ({}) does not match the number of transaction infos ({})",
        auxiliary_infos.len(),
        transaction_infos.len(),
    );

    // 校验辅助信息哈希与 `TransactionInfo` 中记录的一致。
    auxiliary_infos
        .par_iter()
        .zip_eq(transaction_infos.par_iter())
        .map(|(aux_info, txn_info)| {
            match aux_info {
                PersistedAuxiliaryInfo::None
                | PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 { .. } => {
                    ensure!(
                        txn_info.auxiliary_info_hash().is_none(),
                        "The transaction info has an auxiliary info hash: {:?}, \
                             but the persisted auxiliary info is None!",
                        txn_info.auxiliary_info_hash()
                    );
                },
                PersistedAuxiliaryInfo::V1 { .. } => {
                    let aux_info_hash = CryptoHash::hash(aux_info);
                    ensure!(
                        txn_info.auxiliary_info_hash() == Some(aux_info_hash),
                        "The auxiliary info hash does not match the transaction info! \
                             Auxiliary info hash: {:?}. Auxiliary info hash in txn_info: {:?}.",
                        aux_info_hash,
                        txn_info.auxiliary_info_hash()
                    );
                },
            }
            Ok(())
        })
        .collect::<Result<Vec<_>>>()?;

    Ok(())
}

/// 某账户下按 sequence number 连续排列且携带证明的有序交易列表。
///
/// 该类型只适用于 sequence-number 交易，不适用于 orderless nonce 交易。
#[derive(Clone, Debug, Eq, PartialEq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct AccountOrderedTransactionsWithProof(pub Vec<TransactionWithProof>);

impl AccountOrderedTransactionsWithProof {
    pub fn new(txns_with_proofs: Vec<TransactionWithProof>) -> Self {
        Self(txns_with_proofs)
    }

    pub fn new_empty() -> Self {
        Self::new(Vec::new())
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn inner(&self) -> &[TransactionWithProof] {
        &self.0
    }

    pub fn into_inner(self) -> Vec<TransactionWithProof> {
        self.0
    }

    /// 验证该账户下的有序交易列表。
    ///
    /// 成功返回时保证：
    /// 1. 所有交易都与给定 `ledger_info` 一致。
    /// 2. 所有交易都由 `account` 发送。
    /// 3. 交易按 sequence number 连续排列，并从 `start_seq_num` 开始。
    /// 4. 返回交易数量不超过 `limit`。
    /// 5. 事件是否存在与 `events_expected` 一致。
    /// 6. 交易版本不新于请求的 ledger version。
    pub fn verify(
        &self,
        ledger_info: &LedgerInfo,
        account: AccountAddress,
        start_seq_num: u64,
        limit: u64,
        include_events: bool,
        ledger_version: Version,
    ) -> Result<()> {
        ensure!(
            self.len() as u64 <= limit,
            "number of account transactions ({}) exceeded limit ({})",
            self.len(),
            limit,
        );

        self.0
            .iter()
            .enumerate()
            .try_for_each(|(seq_num_offset, txn_with_proof)| {
                let expected_seq_num = start_seq_num.saturating_add(seq_num_offset as u64);
                let txn_version = txn_with_proof.version;

                ensure!(
                    include_events == txn_with_proof.events.is_some(),
                    "unexpected events or missing events"
                );
                ensure!(
                    txn_version <= ledger_version,
                    "transaction with version ({}) greater than requested ledger version ({})",
                    txn_version,
                    ledger_version,
                );

                txn_with_proof.verify_user_txn(
                    ledger_info,
                    txn_version,
                    account,
                    ReplayProtector::SequenceNumber(expected_seq_num),
                )
            })
    }
}

/// 使用 BCS 序列化计算 `Transaction` 提交哈希。
///
/// 这是非用户交易哈希计算的单一来源；用户交易优先使用 `SignedTransaction` 内部缓存。
fn compute_transaction_hash(txn: &Transaction) -> HashValue {
    use aptos_crypto::hash::CryptoHasher;
    let bytes = bcs::to_bytes(txn).expect("Transaction serialization should not fail");
    let mut hasher = TransactionHasher::default();
    hasher.update(&bytes);
    hasher.finish()
}

/// Aptos 节点内部处理和持久化的交易枚举。
///
/// 大多数交易是用户交易，因此这里接受较大的枚举变体以避免在主路径增加额外装箱。
#[allow(clippy::large_enum_variant)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[cfg_attr(any(test, feature = "fuzzing"), derive(BCSCryptoHash))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, CryptoHasher)]
pub enum Transaction {
    /// 用户提交的交易，例如转账或发布模块等。
    ///
    /// TODO: 后续应将 `SignedTransaction` 及相关类型重命名为更明确的 signed user transaction。
    UserTransaction(SignedTransaction),

    /// 将 `WriteSet` 直接应用到当前存储的交易，通常由 `aptos-db-bootstrapper` 手动应用。
    GenesisTransaction(WriteSetPayload),

    /// 区块开始时更新 block metadata 资源的系统交易，用于未启用链上随机数的路径。
    BlockMetadata(BlockMetadata),

    /// 让 executor 更新全局状态树并在 `TransactionInfo` 中记录根哈希的系统交易。
    ///
    /// 内部哈希是唯一 block id，用于生成唯一的 state checkpoint 交易哈希。
    StateCheckpoint(HashValue),

    /// 仅由 validator 提议的交易，主要用于更新链上配置。
    ValidatorTransaction(ValidatorTransaction),

    /// 区块开始时更新 block metadata 资源的系统交易，用于启用链上随机数的路径。
    BlockMetadataExt(BlockMetadataExt),

    /// 区块结束时的系统交易，用于更新全局状态树并在 `TransactionInfo` 中记录根哈希。
    ///
    /// 内部 block id 保证交易哈希唯一。该变体替代 `StateCheckpoint`，并可携带更多区块结束数据。
    BlockEpilogue(BlockEpiloguePayload),
}

impl From<BlockMetadataExt> for Transaction {
    fn from(metadata: BlockMetadataExt) -> Self {
        match metadata {
            BlockMetadataExt::V0(v0) => Transaction::BlockMetadata(v0),
            vx => Transaction::BlockMetadataExt(vx),
        }
    }
}

impl Transaction {
    pub fn block_epilogue_v0(block_id: HashValue, block_end_info: BlockEndInfo) -> Self {
        Self::BlockEpilogue(BlockEpiloguePayload::V0 {
            block_id,
            block_end_info,
        })
    }

    pub fn block_epilogue_v1(
        block_id: HashValue,
        block_end_info: BlockEndInfoExt,
        fee_distribution: FeeDistribution,
    ) -> Self {
        Self::BlockEpilogue(BlockEpiloguePayload::V1 {
            block_id,
            block_end_info,
            fee_distribution,
        })
    }

    pub fn try_as_signed_user_txn(&self) -> Option<&SignedTransaction> {
        match self {
            Transaction::UserTransaction(txn) => Some(txn),
            _ => None,
        }
    }

    pub fn try_as_block_metadata(&self) -> Option<&BlockMetadata> {
        match self {
            Transaction::BlockMetadata(bm) => Some(bm),
            _ => None,
        }
    }

    pub fn try_as_block_metadata_ext(&self) -> Option<&BlockMetadataExt> {
        match self {
            Transaction::BlockMetadataExt(bme) => Some(bme),
            _ => None,
        }
    }

    pub fn try_as_validator_txn(&self) -> Option<&ValidatorTransaction> {
        match self {
            Transaction::ValidatorTransaction(t) => Some(t),
            _ => None,
        }
    }

    pub fn type_name(&self) -> &'static str {
        match self {
            Transaction::UserTransaction(_) => "user_transaction",
            Transaction::GenesisTransaction(_) => "genesis_transaction",
            Transaction::BlockMetadata(_) => "block_metadata",
            Transaction::StateCheckpoint(_) => "state_checkpoint",
            Transaction::BlockEpilogue(_) => "block_epilogue",
            Transaction::ValidatorTransaction(vt) => vt.type_name(),
            Transaction::BlockMetadataExt(bmet) => bmet.type_name(),
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy() -> Self {
        Transaction::StateCheckpoint(HashValue::zero())
    }

    pub fn is_non_reconfig_block_ending(&self) -> bool {
        match self {
            Transaction::StateCheckpoint(_) | Transaction::BlockEpilogue(_) => true,
            Transaction::UserTransaction(_)
            | Transaction::GenesisTransaction(_)
            | Transaction::BlockMetadata(_)
            | Transaction::BlockMetadataExt(_)
            | Transaction::ValidatorTransaction(_) => false,
        }
    }

    pub fn is_block_start(&self) -> bool {
        match self {
            Transaction::BlockMetadata(_) | Transaction::BlockMetadataExt(_) => true,
            Transaction::StateCheckpoint(_)
            | Transaction::BlockEpilogue(_)
            | Transaction::UserTransaction(_)
            | Transaction::GenesisTransaction(_)
            | Transaction::ValidatorTransaction(_) => false,
        }
    }

    /// 返回交易提交到账本时使用的哈希。
    ///
    /// 用户交易使用 `SignedTransaction` 中的缓存哈希；系统交易使用本文件中的 BCS 哈希计算。
    pub fn committed_hash(&self) -> HashValue {
        match self {
            Transaction::UserTransaction(txn) => txn.committed_hash(),
            _ => compute_transaction_hash(self),
        }
    }
}

impl TryFrom<Transaction> for SignedTransaction {
    type Error = Error;

    fn try_from(txn: Transaction) -> Result<Self> {
        match txn {
            Transaction::UserTransaction(txn) => Ok(txn),
            _ => Err(format_err!("Not a user transaction.")),
        }
    }
}

/// 区块执行器可执行交易类型的抽象。
///
/// 实现该 trait 的交易会在执行后通过 `Value` 表达对 key-value 状态存储的副作用。executor 使用
/// 这些关联类型在真实交易和 mock/test 交易之间复用调度与提交逻辑。
pub trait BlockExecutableTransaction: Sync + Send + Clone + 'static {
    type Key: PartialOrd + Ord + Send + Sync + Clone + Hash + Eq + ModulePath + Debug;
    /// 某些 key 内包含多个由 tag 区分的 resources。
    ///
    /// 读取这些 key 时需要指定 tag，输出时则需要合并同一 key 下的资源。该关联类型保持泛型，
    /// 主要是为了测试替换和未来按 resource 细分 write-set 格式。
    type Tag: PartialOrd
        + Ord
        + Send
        + Sync
        + Clone
        + Hash
        + Eq
        + Debug
        + DeserializeOwned
        + Serialize;
    type Value: Send + Sync + Debug + Clone + Eq + PartialEq + TransactionWrite;
    type Event: Send + Sync + Debug + Clone + TransactionEvent;

    /// 用户交易的字节大小；非用户交易返回 0。
    fn user_txn_bytes_len(&self) -> usize;

    /// 若不是用户交易则返回 `None`。
    fn try_as_signed_user_txn(&self) -> Option<&SignedTransaction> {
        None
    }

    fn state_checkpoint(_block_id: HashValue) -> Self {
        unimplemented!()
    }

    fn block_epilogue_v0(_block_id: HashValue, _block_end_info: BlockEndInfo) -> Self {
        unimplemented!()
    }

    fn block_epilogue_v1(
        _block_id: HashValue,
        _block_end_info: TBlockEndInfoExt<Self::Key>,
        _fee_distribution: FeeDistribution,
    ) -> Self {
        unimplemented!()
    }

    fn pre_write_values(&self) -> Vec<(Self::Key, Self::Value)> {
        vec![]
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ViewFunctionError {
    // 表示来自 `MoveAbort` 的错误，并携带可从模块 metadata 展示的错误信息。
    // `ExecutionStatus` 用于按 entry function 的 MoveAbort 相同方式构造错误消息。
    MoveAbort(ExecutionStatus, Option<StatusCode>),
    // 通用错误消息，直接把字符串展示在错误响应中。
    ErrorMessage(String, Option<StatusCode>),
}

impl std::fmt::Display for ViewFunctionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ViewFunctionError::MoveAbort(status, vm_status) => {
                write!(
                    f,
                    "Execution status: {:?}, VM status: {:?}",
                    status, vm_status
                )
            },
            ViewFunctionError::ErrorMessage(msg, vm_status) => {
                write!(f, "Error: {}, VM status: {:?}", msg, vm_status)
            },
        }
    }
}

pub struct ViewFunctionOutput {
    pub values: Result<Vec<Vec<u8>>, ViewFunctionError>,
    pub gas_used: u64,
}

impl ViewFunctionOutput {
    pub fn new(values: Result<Vec<Vec<u8>>, ViewFunctionError>, gas_used: u64) -> Self {
        Self { values, gas_used }
    }

    pub fn new_ok(values: Vec<Vec<u8>>, gas_used: u64) -> Self {
        Self {
            values: Ok(values),
            gas_used,
        }
    }

    pub fn new_error_message(
        message: String,
        vm_status: Option<StatusCode>,
        gas_used: u64,
    ) -> Self {
        Self {
            values: Err(ViewFunctionError::ErrorMessage(message, vm_status)),
            gas_used,
        }
    }

    pub fn new_move_abort_error(
        status: ExecutionStatus,
        vm_status: Option<StatusCode>,
        gas_used: u64,
    ) -> Self {
        Self {
            values: Err(ViewFunctionError::MoveAbort(status, vm_status)),
            gas_used,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct AuxiliaryInfo {
    persisted_info: PersistedAuxiliaryInfo,
    ephemeral_info: Option<EphemeralAuxiliaryInfo>,
}

impl AuxiliaryInfo {
    pub fn new(
        persisted_info: PersistedAuxiliaryInfo,
        ephemeral_info: Option<EphemeralAuxiliaryInfo>,
    ) -> Self {
        Self {
            persisted_info,
            ephemeral_info,
        }
    }

    pub fn into_persisted_info(self) -> PersistedAuxiliaryInfo {
        self.persisted_info
    }

    pub fn persisted_info(&self) -> &PersistedAuxiliaryInfo {
        &self.persisted_info
    }

    pub fn ephemeral_info(&self) -> &Option<EphemeralAuxiliaryInfo> {
        &self.ephemeral_info
    }

    pub fn persisted_info_hash(&self) -> Option<HashValue> {
        match self.persisted_info {
            PersistedAuxiliaryInfo::V1 { .. } => Some(self.persisted_info.hash()),
            PersistedAuxiliaryInfo::None
            | PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 { .. } => None,
        }
    }
}

impl Default for AuxiliaryInfo {
    fn default() -> Self {
        Self {
            persisted_info: PersistedAuxiliaryInfo::None, // Use None by default for compatibility
            ephemeral_info: None,
        }
    }
}

impl AuxiliaryInfo {
    pub fn new_timestamp_not_yet_assigned(transaction_index: u32) -> Self {
        Self {
            persisted_info: PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 { transaction_index },
            ephemeral_info: None,
        }
    }

    pub fn transaction_index_kind(
        &self,
    ) -> crate::transaction::user_transaction_context::TransactionIndexKind {
        use crate::transaction::user_transaction_context::TransactionIndexKind;
        match self.persisted_info {
            PersistedAuxiliaryInfo::V1 { transaction_index } => {
                TransactionIndexKind::BlockExecution { transaction_index }
            },
            PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 { transaction_index } => {
                TransactionIndexKind::ValidationOrSimulation { transaction_index }
            },
            PersistedAuxiliaryInfo::None => TransactionIndexKind::NotAvailable,
        }
    }
}

impl AuxiliaryInfoTrait for AuxiliaryInfo {
    fn new_empty() -> Self {
        Self {
            persisted_info: PersistedAuxiliaryInfo::None,
            ephemeral_info: None,
        }
    }

    fn transaction_index(&self) -> Option<u32> {
        match self.persisted_info {
            PersistedAuxiliaryInfo::V1 { transaction_index }
            | PersistedAuxiliaryInfo::TimestampNotYetAssignedV1 { transaction_index } => {
                Some(transaction_index)
            },
            PersistedAuxiliaryInfo::None => None,
        }
    }

    fn proposer_index(&self) -> Option<u64> {
        self.ephemeral_info
            .map(|EphemeralAuxiliaryInfo { proposer_index }| proposer_index)
    }

    fn auxiliary_info_at_txn_index(txn_index: u32) -> Self {
        Self {
            persisted_info: PersistedAuxiliaryInfo::V1 {
                transaction_index: txn_index,
            },
            ephemeral_info: None,
        }
    }
}

#[derive(
    Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, CryptoHasher, BCSCryptoHash,
)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum PersistedAuxiliaryInfo {
    None,
    // 交易在区块中的索引（shuffler 之后、执行之前）。
    // 该索引可能与最终上链提交的交易索引略有不同，因为这里也会计算之后可能被丢弃的交易。
    V1 { transaction_index: u32 },
    // 模拟或验证交易时，交易不在真实区块上下文中执行，timestamp 尚未分配。
    // 多交易模拟仍需要跟踪交易索引；单交易模拟或验证时索引固定为 0。
    TimestampNotYetAssignedV1 { transaction_index: u32 },
}

pub trait AuxiliaryInfoTrait: Clone {
    fn transaction_index(&self) -> Option<u32>;
    fn proposer_index(&self) -> Option<u64>;
    fn new_empty() -> Self;
    fn auxiliary_info_at_txn_index(txn_index: u32) -> Self;
}

#[derive(Debug, Clone, Copy)]
pub struct EphemeralAuxiliaryInfo {
    // TODO(grao): execution pool 实现后，可能需要把该信息持久化到链上。
    pub proposer_index: u64,
}
