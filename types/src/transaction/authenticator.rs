// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    account_address::AccountAddress,
    function_info::FunctionInfo,
    keyless::{
        EphemeralCertificate, FederatedKeylessPublicKey, KeylessPublicKey, KeylessSignature,
        TransactionAndProof,
    },
    transaction::{
        webauthn::PartialAuthenticatorAssertionResponse, RawTransaction, RawTransactionWithData,
    },
};
use anyhow::{bail, ensure, Error, Result};
use aptos_crypto::{
    ed25519::{Ed25519PublicKey, Ed25519Signature},
    hash::CryptoHash,
    multi_ed25519::{MultiEd25519PublicKey, MultiEd25519Signature},
    secp256k1_ecdsa, secp256r1_ecdsa, signing_message, slh_dsa_sha2_128s,
    traits::Signature,
    CryptoMaterialError, HashValue, ValidCryptoMaterial, ValidCryptoMaterialStringExt,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher, DeserializeKey, SerializeKey};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use rand::{rngs::OsRng, Rng};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::{convert::TryFrom, fmt, str::FromStr};
use thiserror::Error;

/// `TransactionAuthenticator` 支持的签名数量上限，统计所有包含的 `AccountAuthenticator`。
pub const MAX_NUM_OF_SIGS: usize = 32;

/// 交易或账户认证相关错误。
#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("{:?}", self)]
pub enum AuthenticationError {
    /// 签名数量超过当前支持上限。
    MaxSignaturesExceeded,
}

/// 账户认证证明的轻量表示。
///
/// 普通 key-based 认证返回派生出的 authentication key；抽象认证返回链上验证函数和认证数据；
/// `None` 表示该认证器无法提供可静态派生的认证证明。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthenticationProof {
    Key(Vec<u8>),
    Abstract {
        function_info: FunctionInfo,
        auth_data: AbstractAuthenticationData,
    },
    None,
}

impl AuthenticationProof {
    pub fn is_abstracted(&self) -> bool {
        matches!(self, Self::Abstract { .. })
    }

    pub fn optional_auth_key(&self) -> Option<Vec<u8>> {
        match self {
            Self::Key(data) => Some(data.clone()),
            Self::Abstract { .. } => None,
            Self::None => None,
        }
    }
}

/// 用户交易携带的顶层认证器。
///
/// `TransactionAuthenticator` 负责表达单签、多签、multi-agent、fee-payer 和 single-sender 等
/// 签名布局。`verify` 只检查静态签名材料是否能验证给定 raw transaction；账户地址下保存的
/// `AuthenticationKey`、抽象认证函数、keyless JWK 等链上条件仍由 VM prologue 或链上逻辑验证。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum TransactionAuthenticator {
    /// 单个 Ed25519 签名。
    Ed25519 {
        public_key: Ed25519PublicKey,
        signature: Ed25519Signature,
    },
    /// Ed25519 K-of-N 多签。
    MultiEd25519 {
        public_key: MultiEd25519PublicKey,
        signature: MultiEd25519Signature,
    },
    /// multi-agent 交易，包含 sender 和 secondary signers。
    MultiAgent {
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
    },
    /// 可带 fee payer 的 multi-agent 交易。
    FeePayer {
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
        fee_payer_address: AccountAddress,
        fee_payer_signer: AccountAuthenticator,
    },
    SingleSender {
        sender: AccountAuthenticator,
    },
}

impl TransactionAuthenticator {
    /// 创建 Ed25519 单签认证器。
    pub fn ed25519(public_key: Ed25519PublicKey, signature: Ed25519Signature) -> Self {
        Self::Ed25519 {
            public_key,
            signature,
        }
    }

    /// 创建带可选 multi-agent 语义的 fee-payer 认证器。
    pub fn fee_payer(
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
        fee_payer_address: AccountAddress,
        fee_payer_signer: AccountAuthenticator,
    ) -> Self {
        Self::FeePayer {
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        }
    }

    /// 创建 Ed25519 多签认证器。
    pub fn multi_ed25519(
        public_key: MultiEd25519PublicKey,
        signature: MultiEd25519Signature,
    ) -> Self {
        Self::MultiEd25519 {
            public_key,
            signature,
        }
    }

    /// 创建 multi-agent 认证器。
    pub fn multi_agent(
        sender: AccountAuthenticator,
        secondary_signer_addresses: Vec<AccountAddress>,
        secondary_signers: Vec<AccountAuthenticator>,
    ) -> Self {
        Self::MultiAgent {
            sender,
            secondary_signer_addresses,
            secondary_signers,
        }
    }

    /// 创建 single-sender 认证器。
    pub fn single_sender(sender: AccountAuthenticator) -> Self {
        Self::SingleSender { sender }
    }

    /// 检查所有账户认证器的静态签名是否匹配给定 raw transaction。
    ///
    /// 该函数不读取链上账户状态，因此不证明 signer 地址下的 authentication key 一定匹配；这部分由
    /// VM prologue 完成。加密交易会先重建为签名时的加密形态再验签。
    pub fn verify(&self, raw_txn: &RawTransaction) -> Result<()> {
        let num_sigs: usize = self.sender().number_of_signatures()
            + self
                .secondary_signers()
                .iter()
                .map(|auth| auth.number_of_signatures())
                .sum::<usize>();
        if num_sigs > MAX_NUM_OF_SIGS {
            return Err(Error::new(AuthenticationError::MaxSignaturesExceeded));
        }
        // 加密交易的签名覆盖原始加密形态，而不是解密后的 payload；验签前需要重建签名消息。
        let raw_txn_for_signing = raw_txn.as_encrypted_variant();
        match self {
            Self::Ed25519 {
                public_key,
                signature,
            } => signature.verify(&raw_txn_for_signing, public_key),
            Self::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => {
                // fee-payer 模型允许不同 signer 对 fee payer 地址的处理存在兼容差异。
                // 现代路径允许部分 signer 对真实地址签名、部分 signer 对零地址签名；遗留路径则假设
                // 已对真实 fee payer 地址签名。这里同时尝试两类消息，只在两者都无法验证时失败。
                let mut to_verify = vec![sender];
                let _ = secondary_signers
                    .iter()
                    .map(|signer| to_verify.push(signer))
                    .collect::<Vec<_>>();

                let no_fee_payer_address_message = RawTransactionWithData::new_fee_payer(
                    raw_txn_for_signing.clone().into_owned(),
                    secondary_signer_addresses.clone(),
                    AccountAddress::ZERO,
                );

                let mut remaining = to_verify
                    .iter()
                    .filter(|verifier| verifier.verify(&no_fee_payer_address_message).is_err())
                    .collect::<Vec<_>>();

                remaining.push(&fee_payer_signer);

                let fee_payer_address_message = RawTransactionWithData::new_fee_payer(
                    raw_txn_for_signing.into_owned(),
                    secondary_signer_addresses.clone(),
                    *fee_payer_address,
                );

                for verifier in remaining {
                    verifier.verify(&fee_payer_address_message)?;
                }

                Ok(())
            },
            Self::MultiEd25519 {
                public_key,
                signature,
            } => signature.verify(&raw_txn_for_signing, public_key),
            Self::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                let message = RawTransactionWithData::new_multi_agent(
                    raw_txn_for_signing.into_owned(),
                    secondary_signer_addresses.clone(),
                );
                sender.verify(&message)?;
                for signer in secondary_signers {
                    signer.verify(&message)?;
                }
                Ok(())
            },
            Self::SingleSender { sender } => sender.verify(&raw_txn_for_signing),
        }
    }

    pub fn sender(&self) -> AccountAuthenticator {
        match self {
            Self::Ed25519 {
                public_key,
                signature,
            } => AccountAuthenticator::ed25519(public_key.clone(), signature.clone()),
            Self::FeePayer { sender, .. } => sender.clone(),
            Self::MultiEd25519 {
                public_key,
                signature,
            } => AccountAuthenticator::multi_ed25519(public_key.clone(), signature.clone()),
            Self::MultiAgent { sender, .. } => sender.clone(),
            Self::SingleSender { sender } => sender.clone(),
        }
    }

    pub fn secondary_signer_addresses(&self) -> Vec<AccountAddress> {
        match self {
            Self::Ed25519 { .. } | Self::MultiEd25519 { .. } | Self::SingleSender { .. } => {
                vec![]
            },
            Self::FeePayer {
                sender: _,
                secondary_signer_addresses,
                ..
            } => secondary_signer_addresses.to_vec(),
            Self::MultiAgent {
                sender: _,
                secondary_signer_addresses,
                ..
            } => secondary_signer_addresses.to_vec(),
        }
    }

    pub fn secondary_signers(&self) -> Vec<AccountAuthenticator> {
        match self {
            Self::Ed25519 { .. } | Self::MultiEd25519 { .. } | Self::SingleSender { .. } => {
                vec![]
            },
            Self::FeePayer {
                sender: _,
                secondary_signer_addresses: _,
                secondary_signers,
                ..
            } => secondary_signers.to_vec(),
            Self::MultiAgent {
                sender: _,
                secondary_signer_addresses: _,
                secondary_signers,
            } => secondary_signers.to_vec(),
        }
    }

    pub fn fee_payer_address(&self) -> Option<AccountAddress> {
        match self {
            Self::Ed25519 { .. }
            | Self::MultiEd25519 { .. }
            | Self::MultiAgent { .. }
            | Self::SingleSender { .. } => None,
            Self::FeePayer {
                sender: _,
                secondary_signer_addresses: _,
                secondary_signers: _,
                fee_payer_address,
                ..
            } => Some(*fee_payer_address),
        }
    }

    pub fn fee_payer_signer(&self) -> Option<AccountAuthenticator> {
        match self {
            Self::Ed25519 { .. }
            | Self::MultiEd25519 { .. }
            | Self::MultiAgent { .. }
            | Self::SingleSender { .. } => None,
            Self::FeePayer {
                sender: _,
                secondary_signer_addresses: _,
                secondary_signers: _,
                fee_payer_address: _,
                fee_payer_signer,
            } => Some(fee_payer_signer.clone()),
        }
    }

    /// 收集交易中所有 signer 的 `(address, auth_key)`。
    ///
    /// 返回顺序固定为 sender、secondary signers、fee payer。若任一 signer 使用不兼容加密交易的
    /// 认证器（如 keyless、抽象认证等），则返回 `None`。
    pub fn all_signer_auth_keys(
        &self,
        sender_address: AccountAddress,
    ) -> Option<Vec<(AccountAddress, AuthenticationKey)>> {
        let mut result = Vec::new();

        let sender_auth = self.sender();
        if !sender_auth.supports_encrypted_txn() {
            return None;
        }
        result.push((sender_address, sender_auth.authentication_key()?));

        let secondary_addresses = self.secondary_signer_addresses();
        let secondary_auths = self.secondary_signers();
        if secondary_addresses.len() != secondary_auths.len() {
            return None;
        }
        for (addr, auth) in secondary_addresses.into_iter().zip(secondary_auths.iter()) {
            if !auth.supports_encrypted_txn() {
                return None;
            }
            result.push((addr, auth.authentication_key()?));
        }

        if let (Some(fee_payer_addr), Some(fee_payer_auth)) =
            (self.fee_payer_address(), self.fee_payer_signer())
        {
            if !fee_payer_auth.supports_encrypted_txn() {
                return None;
            }
            result.push((fee_payer_addr, fee_payer_auth.authentication_key()?));
        }

        Some(result)
    }

    pub fn all_signers(&self) -> Vec<AccountAuthenticator> {
        match self {
            // 强制任何新增的 `TransactionAuthenticator` 变体都显式更新该函数。
            Self::Ed25519 { .. }
            | Self::MultiEd25519 { .. }
            | Self::MultiAgent { .. }
            | Self::FeePayer { .. }
            | Self::SingleSender { .. } => {
                let mut account_authenticators: Vec<AccountAuthenticator> = vec![];
                account_authenticators.push(self.sender());
                account_authenticators.extend(self.secondary_signers());
                if let Some(fee_payer_signer) = self.fee_payer_signer() {
                    account_authenticators.push(fee_payer_signer);
                }
                account_authenticators
            },
        }
    }

    pub fn to_single_key_authenticators(&self) -> Result<Vec<SingleKeyAuthenticator>> {
        let account_authenticators = self.all_signers();
        let mut single_key_authenticators: Vec<SingleKeyAuthenticator> =
            Vec::with_capacity(MAX_NUM_OF_SIGS);
        for account_authenticator in account_authenticators {
            match account_authenticator {
                AccountAuthenticator::Ed25519 {
                    public_key,
                    signature,
                } => {
                    let authenticator = SingleKeyAuthenticator {
                        public_key: AnyPublicKey::ed25519(public_key.clone()),
                        signature: AnySignature::ed25519(signature.clone()),
                    };
                    single_key_authenticators.push(authenticator);
                },
                AccountAuthenticator::MultiEd25519 {
                    public_key,
                    signature,
                } => {
                    let public_keys = MultiKey::from(public_key);
                    let signatures: Vec<AnySignature> = signature
                        .signatures()
                        .iter()
                        .map(|sig| AnySignature::ed25519(sig.clone()))
                        .collect();
                    let signatures_bitmap = aptos_bitvec::BitVec::from(signature.bitmap().to_vec());
                    let authenticator = MultiKeyAuthenticator {
                        public_keys,
                        signatures,
                        signatures_bitmap,
                    };
                    single_key_authenticators.extend(authenticator.to_single_key_authenticators()?);
                },
                AccountAuthenticator::SingleKey { authenticator } => {
                    single_key_authenticators.push(authenticator);
                },
                AccountAuthenticator::MultiKey { authenticator } => {
                    single_key_authenticators.extend(authenticator.to_single_key_authenticators()?);
                },
                AccountAuthenticator::NoAccountAuthenticator => {
                    // 这种情况不会向向量中加入 single-key authenticator。
                },
                AccountAuthenticator::Abstract { .. } => {},
            };
        }
        Ok(single_key_authenticators)
    }
}

impl fmt::Display for TransactionAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ed25519 { .. } => {
                write!(
                    f,
                    "TransactionAuthenticator[scheme: Ed25519, sender: {}]",
                    self.sender()
                )
            },
            Self::FeePayer {
                sender,
                secondary_signer_addresses,
                secondary_signers,
                fee_payer_address,
                fee_payer_signer,
            } => {
                let mut sec_addrs: String = "".to_string();
                for sec_addr in secondary_signer_addresses {
                    sec_addrs = format!("{}\n\t\t\t{:#?},", sec_addrs, sec_addr);
                }
                let mut sec_signers: String = "".to_string();
                for sec_signer in secondary_signers {
                    sec_signers = format!("{}\n\t\t\t{:#?},", sec_signers, sec_signer);
                }
                write!(
                    f,
                    "TransactionAuthenticator[\n\
                        \tscheme: MultiAgent, \n\
                        \tsender: {}\n\
                        \tsecondary signer addresses: {}\n\
                        \tsecondary signers: {}\n\n
                        \tfee payer address: {}\n\n
                        \tfee payer signer: {}]",
                    sender, sec_addrs, sec_signers, fee_payer_address, fee_payer_signer,
                )
            },
            Self::MultiEd25519 { .. } => {
                write!(
                    f,
                    "TransactionAuthenticator[scheme: MultiEd25519, sender: {}]",
                    self.sender()
                )
            },
            Self::MultiAgent {
                sender,
                secondary_signer_addresses,
                secondary_signers,
            } => {
                let mut sec_addrs: String = "".to_string();
                for sec_addr in secondary_signer_addresses {
                    sec_addrs = format!("{}\n\t\t\t{:#?},", sec_addrs, sec_addr);
                }
                let mut sec_signers: String = "".to_string();
                for sec_signer in secondary_signers {
                    sec_signers = format!("{}\n\t\t\t{:#?},", sec_signers, sec_signer);
                }
                write!(
                    f,
                    "TransactionAuthenticator[\n\
                        \tscheme: MultiAgent, \n\
                        \tsender: {}\n\
                        \tsecondary signer addresses: {}\n\
                        \tsecondary signers: {}]",
                    sender, sec_addrs, sec_signers,
                )
            },
            Self::SingleSender { sender } => {
                write!(
                    f,
                    "TransactionAuthenticator[scheme: SingleSender, sender: {}]",
                    sender
                )
            },
        }
    }
}

#[derive(Debug)]
#[repr(u8)]
pub enum Scheme {
    Ed25519 = 0,
    MultiEd25519 = 1,
    SingleKey = 2,
    MultiKey = 3,
    Abstraction = 4,
    DeriveDomainAbstraction = 5,
    NoScheme = 250,
    /// 用于派生 object/resource account 地址的 scheme 标识，不用于 authentication key。
    ///
    /// 该标识对哈希做 domain separation；如果没有这种隔离，攻击者可能构造与既有
    /// MultiEd25519 钱包地址碰撞的派生账户并获取 signer。新增派生 scheme 应放在下方。
    DeriveAuid = 251,
    DeriveObjectAddressFromObject = 252,
    DeriveObjectAddressFromGuid = 253,
    DeriveObjectAddressFromSeed = 254,
    DeriveResourceAccountAddress = 255,
}

impl fmt::Display for Scheme {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let display = match self {
            Scheme::Ed25519 => "Ed25519",
            Scheme::MultiEd25519 => "MultiEd25519",
            Scheme::SingleKey => "SingleKey",
            Scheme::MultiKey => "MultiKey",
            Scheme::NoScheme => "NoScheme",
            Scheme::Abstraction => "Abstraction",
            Scheme::DeriveDomainAbstraction => "DeriveDomainAbstraction",
            Scheme::DeriveAuid => "DeriveAuid",
            Scheme::DeriveObjectAddressFromObject => "DeriveObjectAddressFromObject",
            Scheme::DeriveObjectAddressFromGuid => "DeriveObjectAddressFromGuid",
            Scheme::DeriveObjectAddressFromSeed => "DeriveObjectAddressFromSeed",
            Scheme::DeriveResourceAccountAddress => "DeriveResourceAccountAddress",
        };
        write!(f, "Scheme::{}", display)
    }
}

/// 单个账户 signer 的认证器。
///
/// 它抽象了不同签名方案，并需要定义两类能力：
/// 1. 如何用公钥校验消息签名。
/// 2. 如何把公钥转换为 `(public_key | signature_scheme_id)` 形式的
///    `AuthenticationKeyPreimage`。
///
/// 链上 `Account` 存储的是由公钥字节和 scheme id 做 sha3 得到的 `AuthenticationKey`；静态验签
/// 只证明签名和公钥匹配，链上账户 key 是否匹配仍由 prologue 校验。
#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum AccountAuthenticator {
    /// Ed25519 单签。
    Ed25519 {
        public_key: Ed25519PublicKey,
        signature: Ed25519Signature,
    },
    /// Ed25519 K-of-N 多签。
    MultiEd25519 {
        public_key: MultiEd25519PublicKey,
        signature: MultiEd25519Signature,
    },
    SingleKey {
        authenticator: SingleKeyAuthenticator,
    },
    MultiKey {
        authenticator: MultiKeyAuthenticator,
    },
    NoAccountAuthenticator,
    Abstract {
        authenticator: AbstractAuthenticator,
    }, // 新增 scheme 时放在这里。
}

/// 抽象认证器。
///
/// 抽象认证不一定直接包含传统意义上的公钥和签名，而是携带一个链上认证函数及其认证数据。
/// 静态验签阶段只校验 signing message digest 与 `function_info` 绑定正确；真正调用链上函数验证
/// `auth_data` 的步骤会延后到 VM prologue。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Hash)]
pub struct AbstractAuthenticator {
    /// 抽象 `authenticator` 应由 `function_info` 指向的函数验证，验证对象为
    /// `signing_message_digest = sha3_256(signing_message(AASigningData(original_signing_message, function_info)))`。
    ///
    /// 例如认证函数可以形如：
    ///
    ///   fun verify(owner: signer, authenticator: vector<u8>, signing_message_digest: vector<u8>) -> signer
    ///
    /// 它可以执行如下逻辑：
    /// 1. 在某个表中查找 `owner` 的公钥。
    /// 2. 将 `authenticator` 解析为 RSA 签名。
    /// 3. 用该公钥验证 RSA 签名是否覆盖 `signing_message_digest`。
    ///
    /// 注意：抽象认证器不完全遵循“authenticator = 公钥 + 签名”的传统 `AccountAuthenticator`
    /// 模型。
    function_info: FunctionInfo,
    auth_data: AbstractAuthenticationData,
}

impl AbstractAuthenticator {
    pub fn new(function_info: FunctionInfo, auth_data: AbstractAuthenticationData) -> Self {
        Self {
            function_info,
            auth_data,
        }
    }

    pub fn function_info(&self) -> &FunctionInfo {
        &self.function_info
    }

    pub fn auth_data(&self) -> &AbstractAuthenticationData {
        &self.auth_data
    }

    pub fn signing_message_digest(&self) -> &Vec<u8> {
        match &self.auth_data {
            AbstractAuthenticationData::V1 {
                signing_message_digest,
                ..
            } => signing_message_digest,
            AbstractAuthenticationData::DerivableV1 {
                signing_message_digest,
                ..
            } => signing_message_digest,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, Hash)]
pub enum AbstractAuthenticationData {
    V1 {
        #[serde(with = "serde_bytes")]
        signing_message_digest: Vec<u8>,
        #[serde(with = "serde_bytes")]
        abstract_signature: Vec<u8>,
    },
    DerivableV1 {
        #[serde(with = "serde_bytes")]
        signing_message_digest: Vec<u8>,
        #[serde(with = "serde_bytes")]
        abstract_signature: Vec<u8>,
        #[serde(with = "serde_bytes")]
        abstract_public_key: Vec<u8>,
    },
}

impl AbstractAuthenticationData {
    pub fn signing_message_digest(&self) -> &Vec<u8> {
        match &self {
            Self::V1 {
                signing_message_digest,
                ..
            }
            | Self::DerivableV1 {
                signing_message_digest,
                ..
            } => signing_message_digest,
        }
    }

    pub fn abstract_signature(&self) -> &Vec<u8> {
        match &self {
            Self::V1 {
                abstract_signature, ..
            }
            | Self::DerivableV1 {
                abstract_signature, ..
            } => abstract_signature,
        }
    }

    pub fn abstract_public_key(&self) -> Option<&Vec<u8>> {
        match &self {
            Self::V1 { .. } => None,
            Self::DerivableV1 {
                abstract_public_key,
                ..
            } => Some(abstract_public_key),
        }
    }
}

#[derive(
    Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash,
)]
pub enum AASigningData {
    V1 {
        original_signing_message: Vec<u8>,
        function_info: FunctionInfo,
    },
}

impl AASigningData {
    pub fn new(original_signing_message: Vec<u8>, function_info: FunctionInfo) -> Self {
        Self::V1 {
            original_signing_message,
            function_info,
        }
    }

    pub fn signing_message_digest(
        original_signing_message: Vec<u8>,
        function_info: FunctionInfo,
    ) -> Result<Vec<u8>> {
        Ok(HashValue::sha3_256_of(
            signing_message(&AASigningData::V1 {
                original_signing_message,
                function_info,
            })?
            .as_slice(),
        )
        .to_vec())
    }
}

impl AccountAuthenticator {
    /// 返回签名方案的唯一 scheme 标识。
    pub fn scheme(&self) -> Scheme {
        match self {
            Self::Ed25519 { .. } => Scheme::Ed25519,
            Self::MultiEd25519 { .. } => Scheme::MultiEd25519,
            Self::SingleKey { .. } => Scheme::SingleKey,
            Self::MultiKey { .. } => Scheme::MultiKey,
            Self::NoAccountAuthenticator => Scheme::NoScheme,
            Self::Abstract { .. } => Scheme::Abstraction,
        }
    }

    /// 创建 Ed25519 单签账户认证器。
    pub fn ed25519(public_key: Ed25519PublicKey, signature: Ed25519Signature) -> Self {
        Self::Ed25519 {
            public_key,
            signature,
        }
    }

    /// 创建 Ed25519 多签账户认证器。
    pub fn multi_ed25519(
        public_key: MultiEd25519PublicKey,
        signature: MultiEd25519Signature,
    ) -> Self {
        Self::MultiEd25519 {
            public_key,
            signature,
        }
    }

    /// 创建通用单签账户认证器。
    pub fn single_key(authenticator: SingleKeyAuthenticator) -> Self {
        Self::SingleKey { authenticator }
    }

    /// 创建通用多 key 账户认证器。
    pub fn multi_key(authenticator: MultiKeyAuthenticator) -> Self {
        Self::MultiKey { authenticator }
    }

    /// 创建不可静态派生 authentication key 的抽象认证器。
    pub fn abstraction(
        function_info: FunctionInfo,
        signing_message_digest: Vec<u8>,
        abstract_signature: Vec<u8>,
    ) -> Self {
        Self::Abstract {
            authenticator: AbstractAuthenticator::new(
                function_info,
                AbstractAuthenticationData::V1 {
                    signing_message_digest,
                    abstract_signature,
                },
            ),
        }
    }

    /// 创建可通过 domain abstraction 静态派生 authentication key 的抽象认证器。
    pub fn derivable_abstraction(
        function_info: FunctionInfo,
        signing_message_digest: Vec<u8>,
        abstract_signature: Vec<u8>,
        abstract_public_key: Vec<u8>,
    ) -> Self {
        Self::Abstract {
            authenticator: AbstractAuthenticator::new(
                function_info,
                AbstractAuthenticationData::DerivableV1 {
                    signing_message_digest,
                    abstract_signature,
                    abstract_public_key,
                },
            ),
        }
    }

    pub fn is_abstracted(&self) -> bool {
        matches!(self, Self::Abstract { .. })
    }

    pub fn supports_encrypted_txn(&self) -> bool {
        match self {
            Self::Ed25519 { .. } | Self::MultiEd25519 { .. } => true,
            Self::SingleKey { authenticator } => {
                authenticator.public_key().supports_encrypted_txn()
            },
            Self::MultiKey { authenticator } => {
                authenticator.public_keys().supports_encrypted_txn()
            },
            Self::Abstract { .. } | Self::NoAccountAuthenticator => false,
        }
    }

    /// 检查该账户认证器的静态签名材料是否匹配消息。
    ///
    /// 对抽象认证器，这里只校验 digest 绑定关系，具体认证函数执行会延后到 prologue。
    pub fn verify<T: Serialize + CryptoHash>(&self, message: &T) -> Result<()> {
        match self {
            Self::Ed25519 {
                public_key,
                signature,
            } => signature.verify(message, public_key),
            Self::MultiEd25519 {
                public_key,
                signature,
            } => signature.verify(message, public_key),
            Self::SingleKey { authenticator } => authenticator.verify(message),
            Self::MultiKey { authenticator } => authenticator.verify(message),
            Self::NoAccountAuthenticator => bail!("No signature to verify."),
            // 抽象认证会延后到 prologue 后的链上认证函数执行。
            Self::Abstract { authenticator } => {
                let original_signing_message = signing_message(message)?;
                ensure!(
                    authenticator.signing_message_digest()
                        == &AASigningData::signing_message_digest(
                            original_signing_message,
                            authenticator.function_info().clone()
                        )?,
                    "The signing message digest provided in Abstract Authenticator is not expected"
                );
                Ok(())
            },
        }
    }

    /// 返回认证器中公钥材料的原始字节；无静态公钥的认证器返回空向量。
    pub fn public_key_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519 { public_key, .. } => public_key.to_bytes().to_vec(),
            Self::MultiEd25519 { public_key, .. } => public_key.to_bytes().to_vec(),
            Self::SingleKey { authenticator } => authenticator.public_key_bytes(),
            Self::MultiKey { authenticator } => authenticator.public_key_bytes(),
            Self::NoAccountAuthenticator => vec![],
            Self::Abstract { .. } => vec![],
        }
    }

    /// 返回认证器中签名材料的原始字节；抽象认证返回 `auth_data` 中的抽象签名。
    pub fn signature_bytes(&self) -> Vec<u8> {
        match self {
            Self::Ed25519 { signature, .. } => signature.to_bytes().to_vec(),
            Self::MultiEd25519 { signature, .. } => signature.to_bytes().to_vec(),
            Self::SingleKey { authenticator } => authenticator.signature_bytes(),
            Self::MultiKey { authenticator } => authenticator.signature_bytes(),
            Self::NoAccountAuthenticator => vec![],
            Self::Abstract { authenticator } => {
                authenticator.auth_data().abstract_signature().clone()
            },
        }
    }

    /// 从认证器公钥和 scheme id 派生 authentication key。
    ///
    /// 不支持无状态 key 派生的认证器（如 V1 Abstract、`NoAccountAuthenticator`）返回 `None`。
    pub fn authentication_key(&self) -> Option<AuthenticationKey> {
        match self {
            Self::Ed25519 { .. }
            | Self::MultiEd25519 { .. }
            | Self::SingleKey { .. }
            | Self::MultiKey { .. } => Some(AuthenticationKey::from_preimage(
                self.public_key_bytes(),
                self.scheme(),
            )),
            Self::Abstract { authenticator } => {
                match authenticator.auth_data().abstract_public_key() {
                    Some(abstract_public_key) => {
                        // `DerivableV1` 通过 function_info 和 abstract_public_key 派生 auth key。
                        let func_info_bytes = bcs::to_bytes(authenticator.function_info())
                            .expect("FunctionInfo serialization should not fail");
                        Some(AuthenticationKey::domain_abstraction_address(
                            func_info_bytes,
                            abstract_public_key,
                        ))
                    },
                    None => None, // V1 Abstract 没有可用公钥。
                }
            },
            Self::NoAccountAuthenticator => None,
        }
    }

    /// 返回从该认证器派生出的认证证明。
    pub fn authentication_proof(&self) -> AuthenticationProof {
        match self {
            Self::NoAccountAuthenticator => AuthenticationProof::None,
            Self::Abstract { authenticator } => AuthenticationProof::Abstract {
                function_info: authenticator.function_info().clone(),
                auth_data: authenticator.auth_data().clone(),
            },
            Self::Ed25519 { .. }
            | Self::MultiEd25519 { .. }
            | Self::SingleKey { .. }
            | Self::MultiKey { .. } => AuthenticationProof::Key(
                AuthenticationKey::from_preimage(self.public_key_bytes(), self.scheme()).to_vec(),
            ),
        }
    }

    /// 返回该账户认证器包含的签名数量。
    pub fn number_of_signatures(&self) -> usize {
        match self {
            Self::Ed25519 { .. } => 1,
            Self::MultiEd25519 { signature, .. } => signature.signatures().len(),
            Self::SingleKey { .. } => 1,
            Self::MultiKey { authenticator } => authenticator.signatures.len(),
            Self::NoAccountAuthenticator => 0,
            Self::Abstract { .. } => 0,
        }
    }
}

/// 账户 authentication key。
///
/// 账户创建时，账户地址取自 authentication key 的最后 32 字节。后续密钥轮换时，链上账户存储的
/// authentication key 是 prologue 验证签名材料和账户权限的信任边界。
#[derive(
    Clone,
    Copy,
    CryptoHasher,
    Debug,
    DeserializeKey,
    Eq,
    Hash,
    Ord,
    PartialEq,
    PartialOrd,
    SerializeKey,
)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct AuthenticationKey([u8; AuthenticationKey::LENGTH]);

impl AuthenticationKey {
    /// authentication key 的字节长度。
    pub const LENGTH: usize = AccountAddress::LENGTH;

    /// 从原始字节创建 authentication key。
    pub const fn new(bytes: [u8; Self::LENGTH]) -> Self {
        Self(bytes)
    }

    /// 返回预期上无法签名控制的 authentication key。
    ///
    /// 该值可用于主动放弃账户控制权。
    pub const fn zero() -> Self {
        Self([0; 32])
    }

    /// 对 preimage 取 sha3 哈希创建 authentication key。
    pub fn from_preimage(mut public_key_bytes: Vec<u8>, scheme: Scheme) -> AuthenticationKey {
        public_key_bytes.push(scheme as u8);
        AuthenticationKey::new(*HashValue::sha3_256_of(&public_key_bytes).as_ref())
    }

    /// 从交易派生的 AUID 构造 preimage，形态为 `(txn_hash || auid_scheme_id)`。
    pub fn auid(mut txn_hash: Vec<u8>, auid_counter: u64) -> Self {
        txn_hash.extend(auid_counter.to_le_bytes().to_vec());
        Self::from_preimage(txn_hash, Scheme::DeriveAuid)
    }

    pub fn object_address_from_object(
        source: &AccountAddress,
        derive_from: &AccountAddress,
    ) -> AuthenticationKey {
        let mut bytes = source.to_vec();
        bytes.append(&mut derive_from.to_vec());
        Self::from_preimage(bytes, Scheme::DeriveObjectAddressFromObject)
    }

    pub fn domain_abstraction_address(
        func_info_bcs_bytes: Vec<u8>,
        account_identity: &[u8],
    ) -> AuthenticationKey {
        let mut bytes = func_info_bcs_bytes;
        bytes.append(&mut bcs::to_bytes(account_identity).expect("must serialize byte array"));
        Self::from_preimage(bytes, Scheme::DeriveDomainAbstraction)
    }

    /// 从 Ed25519 公钥创建 authentication key。
    pub fn ed25519(public_key: &Ed25519PublicKey) -> AuthenticationKey {
        Self::from_preimage(public_key.to_bytes().to_vec(), Scheme::Ed25519)
    }

    /// 从 MultiEd25519 公钥创建 authentication key。
    pub fn multi_ed25519(public_key: &MultiEd25519PublicKey) -> Self {
        Self::from_preimage(public_key.to_bytes(), Scheme::MultiEd25519)
    }

    /// 从 `AnyPublicKey` 创建 authentication key。
    pub fn any_key(public_key: AnyPublicKey) -> AuthenticationKey {
        Self::from_preimage(public_key.to_bytes(), Scheme::SingleKey)
    }

    /// 从多个 `AnyPublicKey` 创建 multi-key authentication key。
    pub fn multi_key(public_keys: MultiKey) -> AuthenticationKey {
        Self::from_preimage(public_keys.to_bytes(), Scheme::MultiKey)
    }

    /// 将 authentication key 解释为账户地址。
    pub fn account_address(&self) -> AccountAddress {
        AccountAddress::new(self.0)
    }

    /// 返回 authentication key 的字节向量。
    pub fn to_vec(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    /// 创建随机 authentication key，仅用于测试。
    pub fn random() -> Self {
        let mut rng = OsRng;
        let buf: [u8; Self::LENGTH] = rng.r#gen();
        AuthenticationKey::new(buf)
    }
}

impl ValidCryptoMaterial for AuthenticationKey {
    const AIP_80_PREFIX: &'static str = "";

    fn to_bytes(&self) -> Vec<u8> {
        self.to_vec()
    }
}

impl fmt::Display for AccountAuthenticator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AccountAuthenticator[scheme id: {:?}, public key: {}, signature: {}]",
            self.scheme(),
            hex::encode(self.public_key_bytes()),
            hex::encode(self.signature_bytes())
        )
    }
}

impl TryFrom<&[u8]> for AuthenticationKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> std::result::Result<AuthenticationKey, CryptoMaterialError> {
        if bytes.len() != Self::LENGTH {
            return Err(CryptoMaterialError::WrongLengthError);
        }
        let mut addr = [0u8; Self::LENGTH];
        addr.copy_from_slice(bytes);
        Ok(AuthenticationKey(addr))
    }
}

impl TryFrom<Vec<u8>> for AuthenticationKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: Vec<u8>) -> std::result::Result<AuthenticationKey, CryptoMaterialError> {
        AuthenticationKey::try_from(&bytes[..])
    }
}

impl FromStr for AuthenticationKey {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        ensure!(
            !s.is_empty(),
            "authentication key string should not be empty.",
        );
        let bytes_out = ::hex::decode(s)?;
        let key = AuthenticationKey::try_from(bytes_out.as_slice())?;
        Ok(key)
    }
}

impl AsRef<[u8]> for AuthenticationKey {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::LowerHex for AuthenticationKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", hex::encode(self.0))
    }
}

impl fmt::Display for AuthenticationKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        // 转发给 `LowerHex` 实现，并通过 `#` 标志添加 `0x` 前缀。
        write!(f, "{:#x}", self)
    }
}

#[derive(Clone, Debug, Eq, Hash, PartialEq, Serialize, Deserialize)]
pub struct MultiKeyAuthenticator {
    public_keys: MultiKey,
    signatures: Vec<AnySignature>,
    signatures_bitmap: aptos_bitvec::BitVec,
}

impl MultiKeyAuthenticator {
    pub fn new(public_keys: MultiKey, signatures: Vec<(u8, AnySignature)>) -> Result<Self> {
        ensure!(
            public_keys.len() < (u8::MAX as usize),
            "Too many public keys, {}, in MultiKeyAuthenticator.",
            public_keys.len(),
        );

        let mut signatures_bitmap = aptos_bitvec::BitVec::with_num_bits(public_keys.len() as u16);
        let mut any_signatures = vec![];

        for (idx, signature) in signatures {
            ensure!(
                (idx as usize) < public_keys.len(),
                "Signature index is out of public key range, {} < {}.",
                idx,
                public_keys.len(),
            );
            ensure!(
                !signatures_bitmap.is_set(idx as u16),
                "Duplicate signature index, {}.",
                idx
            );
            signatures_bitmap.set(idx as u16);
            any_signatures.push(signature);
        }

        Ok(MultiKeyAuthenticator {
            public_keys,
            signatures: any_signatures,
            signatures_bitmap,
        })
    }

    pub fn public_keys(&self) -> &MultiKey {
        &self.public_keys
    }

    pub fn signatures(&self) -> Vec<(u8, &AnySignature)> {
        let mut values = vec![];
        for (idx, signature) in
            std::iter::zip(self.signatures_bitmap.iter_ones(), self.signatures.iter())
        {
            values.push((idx as u8, signature));
        }
        values
    }

    pub fn to_single_key_authenticators(&self) -> Result<Vec<SingleKeyAuthenticator>> {
        ensure!(
            self.signatures_bitmap.last_set_bit().is_some(),
            "There were no signatures set in the bitmap."
        );

        ensure!(
            (self.signatures_bitmap.last_set_bit().unwrap() as usize) < self.public_keys.len(),
            "Mismatch in the position of the last signature and the number of PKs, {} >= {}.",
            self.signatures_bitmap.last_set_bit().unwrap(),
            self.public_keys.len(),
        );
        ensure!(
            self.signatures_bitmap.count_ones() as usize == self.signatures.len(),
            "Mismatch in number of signatures and the number of bits set in the signatures_bitmap, {} != {}.",
            self.signatures_bitmap.count_ones(),
            self.signatures.len(),
        );
        ensure!(
            self.signatures.len() >= self.public_keys.signatures_required() as usize,
            "Not enough signatures for verification, {} < {}.",
            self.signatures.len(),
            self.public_keys.signatures_required(),
        );
        let authenticators: Vec<SingleKeyAuthenticator> =
            std::iter::zip(self.signatures_bitmap.iter_ones(), self.signatures.iter())
                .map(|(idx, sig)| SingleKeyAuthenticator {
                    public_key: self.public_keys.public_keys[idx].clone(),
                    signature: sig.clone(),
                })
                .collect();
        Ok(authenticators)
    }

    pub fn verify<T: Serialize + CryptoHash>(&self, message: &T) -> Result<()> {
        let authenticators = self.to_single_key_authenticators()?;
        authenticators
            .iter()
            .try_for_each(|authenticator| authenticator.verify(message))?;
        Ok(())
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_keys.to_bytes()
    }

    pub fn signature_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&(&self.signatures, &self.signatures_bitmap))
            .expect("Only unhandleable errors happen here.")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct MultiKey {
    public_keys: Vec<AnyPublicKey>,
    signatures_required: u8,
}

impl From<MultiEd25519PublicKey> for MultiKey {
    fn from(multi_ed25519_public_key: MultiEd25519PublicKey) -> Self {
        let public_keys: Vec<AnyPublicKey> = multi_ed25519_public_key
            .public_keys()
            .iter()
            .map(|key| AnyPublicKey::ed25519(key.clone()))
            .collect();
        let signatures_required = *multi_ed25519_public_key.threshold();
        MultiKey {
            public_keys,
            signatures_required,
        }
    }
}

impl MultiKey {
    pub fn new(public_keys: Vec<AnyPublicKey>, signatures_required: u8) -> Result<Self> {
        ensure!(
            signatures_required > 0,
            "The number of required signatures is 0."
        );

        ensure!(
            public_keys.len() <= MAX_NUM_OF_SIGS, // This max number of signatures is also the max number of public keys.
            "The number of public keys is greater than {}.",
            MAX_NUM_OF_SIGS
        );

        ensure!(
            public_keys.len() >= signatures_required as usize,
            "The number of public keys is smaller than the number of required signatures, {} < {}",
            public_keys.len(),
            signatures_required
        );

        Ok(Self {
            public_keys,
            signatures_required,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.public_keys.is_empty()
    }

    pub fn len(&self) -> usize {
        self.public_keys.len()
    }

    pub fn public_keys(&self) -> &[AnyPublicKey] {
        &self.public_keys
    }

    pub fn supports_encrypted_txn(&self) -> bool {
        self.public_keys
            .iter()
            .all(|pk| pk.supports_encrypted_txn())
    }

    pub fn signatures_required(&self) -> u8 {
        self.signatures_required
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).expect("Only unhandleable errors happen here.")
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub struct SingleKeyAuthenticator {
    public_key: AnyPublicKey,
    signature: AnySignature,
}

impl SingleKeyAuthenticator {
    pub fn new(public_key: AnyPublicKey, signature: AnySignature) -> Self {
        Self {
            public_key,
            signature,
        }
    }

    pub fn public_key(&self) -> &AnyPublicKey {
        &self.public_key
    }

    pub fn public_key_bytes(&self) -> Vec<u8> {
        self.public_key.to_bytes()
    }

    pub fn signature(&self) -> &AnySignature {
        &self.signature
    }

    pub fn signature_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self.signature).expect("Only unhandleable errors happen here.")
    }

    pub fn verify<T: Serialize + CryptoHash>(&self, message: &T) -> Result<()> {
        self.signature.verify(&self.public_key, message)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum AnySignature {
    Ed25519 {
        signature: Ed25519Signature,
    },
    Secp256k1Ecdsa {
        signature: secp256k1_ecdsa::Signature,
    },
    WebAuthn {
        signature: PartialAuthenticatorAssertionResponse,
    },
    Keyless {
        signature: KeylessSignature,
    },
    SlhDsa_Sha2_128s {
        signature: Box<slh_dsa_sha2_128s::Signature>,
    },
}

impl AnySignature {
    pub fn ed25519(signature: Ed25519Signature) -> Self {
        Self::Ed25519 { signature }
    }

    pub fn secp256k1_ecdsa(signature: secp256k1_ecdsa::Signature) -> Self {
        Self::Secp256k1Ecdsa { signature }
    }

    pub fn slh_dsa_sha2_128s(signature: slh_dsa_sha2_128s::Signature) -> Self {
        Self::SlhDsa_Sha2_128s {
            signature: Box::new(signature),
        }
    }

    pub fn webauthn(signature: PartialAuthenticatorAssertionResponse) -> Self {
        Self::WebAuthn { signature }
    }

    pub fn keyless(signature: KeylessSignature) -> Self {
        Self::Keyless { signature }
    }

    pub fn name(&self) -> &'static str {
        match self {
            Self::Ed25519 { .. } => "Ed25519",
            Self::Secp256k1Ecdsa { .. } => "Secp256k1Ecdsa",
            Self::SlhDsa_Sha2_128s { .. } => "SlhDsaSha2_128s",
            Self::WebAuthn { .. } => "WebAuthn",
            Self::Keyless { .. } => "Keyless",
        }
    }

    pub fn verify<T: Serialize + CryptoHash>(
        &self,
        public_key: &AnyPublicKey,
        message: &T,
    ) -> Result<()> {
        match (self, public_key) {
            (Self::Ed25519 { signature }, AnyPublicKey::Ed25519 { public_key }) => {
                signature.verify(message, public_key)
            },
            (Self::Secp256k1Ecdsa { signature }, AnyPublicKey::Secp256k1Ecdsa { public_key }) => {
                signature.verify(message, public_key)
            },
            (
                Self::SlhDsa_Sha2_128s { signature },
                AnyPublicKey::SlhDsa_Sha2_128s { public_key },
            ) => signature.verify(message, public_key),
            (Self::WebAuthn { signature }, _) => signature.verify(message, public_key),
            (Self::Keyless { signature }, AnyPublicKey::Keyless { public_key: _ }) => {
                Self::verify_keyless_ephemeral_signature(message, signature)
            },
            (Self::Keyless { signature }, AnyPublicKey::FederatedKeyless { public_key: _ }) => {
                Self::verify_keyless_ephemeral_signature(message, signature)
            },
            _ => bail!("Invalid key, signature pairing"),
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("Only unhandleable errors happen here.")
    }

    fn verify_keyless_ephemeral_signature<T: Serialize + CryptoHash>(
        message: &T,
        signature: &KeylessSignature,
    ) -> Result<()> {
        // 这里只验证 `(TXN [+ ZKP])` 上的 ephemeral signature。
        // 其余验证（即 OpenID 签名或其 ZKPoK）在 `AptosVM::run_prologue` 中完成。
        //
        // 原因是验证 OpenID 签名或其 ZKPoK 所需的 JWK 只能在 `AptosVM` 内从链上状态读取。
        //
        // 延迟验证才真正保证下面使用的 `signature.ephemeral_pubkey` 是 OIDC provider 签过的公钥。

        let mut txn_and_zkp = TransactionAndProof {
            message,
            proof: None,
        };

        // 如果走 ZK 路径，把 ZK proof 放入 `txn_and_zkp`。
        match &signature.cert {
            EphemeralCertificate::ZeroKnowledgeSig(proof) => txn_and_zkp.proof = Some(proof.proof),
            EphemeralCertificate::OpenIdSig(_) => {},
        }

        signature
            .ephemeral_signature
            .verify(&txn_and_zkp, &signature.ephemeral_pubkey)
    }
}

impl TryFrom<&[u8]> for AnySignature {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<AnySignature>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[allow(non_camel_case_types)]
pub enum AnyPublicKey {
    Ed25519 {
        public_key: Ed25519PublicKey,
    },
    Secp256k1Ecdsa {
        public_key: secp256k1_ecdsa::PublicKey,
    },
    Secp256r1Ecdsa {
        public_key: secp256r1_ecdsa::PublicKey,
    },
    Keyless {
        public_key: KeylessPublicKey,
    },
    FederatedKeyless {
        public_key: FederatedKeylessPublicKey,
    },
    SlhDsa_Sha2_128s {
        public_key: slh_dsa_sha2_128s::PublicKey,
    },
}

impl AnyPublicKey {
    pub fn ed25519(public_key: Ed25519PublicKey) -> Self {
        Self::Ed25519 { public_key }
    }

    pub fn secp256k1_ecdsa(public_key: secp256k1_ecdsa::PublicKey) -> Self {
        Self::Secp256k1Ecdsa { public_key }
    }

    pub fn secp256r1_ecdsa(public_key: secp256r1_ecdsa::PublicKey) -> Self {
        Self::Secp256r1Ecdsa { public_key }
    }

    pub fn slh_dsa_sha2_128s(public_key: slh_dsa_sha2_128s::PublicKey) -> Self {
        Self::SlhDsa_Sha2_128s { public_key }
    }

    pub fn keyless(public_key: KeylessPublicKey) -> Self {
        Self::Keyless { public_key }
    }

    pub fn federated_keyless(public_key: FederatedKeylessPublicKey) -> Self {
        Self::FederatedKeyless { public_key }
    }

    pub fn supports_encrypted_txn(&self) -> bool {
        match self {
            Self::Ed25519 { .. }
            | Self::Secp256k1Ecdsa { .. }
            | Self::Secp256r1Ecdsa { .. }
            | Self::SlhDsa_Sha2_128s { .. } => true,
            Self::Keyless { .. } | Self::FederatedKeyless { .. } => false,
        }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("Only unhandleable errors happen here.")
    }
}

impl TryFrom<&[u8]> for AnyPublicKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<AnyPublicKey>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub enum EphemeralSignature {
    Ed25519 {
        signature: Ed25519Signature,
    },
    WebAuthn {
        signature: PartialAuthenticatorAssertionResponse,
    },
}

impl EphemeralSignature {
    pub fn ed25519(signature: Ed25519Signature) -> Self {
        Self::Ed25519 { signature }
    }

    pub fn web_authn(signature: PartialAuthenticatorAssertionResponse) -> Self {
        Self::WebAuthn { signature }
    }

    pub fn verify<T: Serialize + CryptoHash>(
        &self,
        message: &T,
        public_key: &EphemeralPublicKey,
    ) -> Result<()> {
        match (self, public_key) {
            (Self::Ed25519 { signature }, EphemeralPublicKey::Ed25519 { public_key }) => {
                signature.verify(message, public_key)
            },
            (Self::WebAuthn { signature }, EphemeralPublicKey::Secp256r1Ecdsa { public_key }) => {
                signature.verify(message, &AnyPublicKey::secp256r1_ecdsa(public_key.clone()))
            },
            _ => {
                bail!("Unsupported ephemeral signature and public key combination");
            },
        }
    }

    pub fn verify_arbitrary_msg(
        &self,
        message: &[u8],
        public_key: &EphemeralPublicKey,
    ) -> Result<()> {
        match (self, public_key) {
            (Self::Ed25519 { signature }, EphemeralPublicKey::Ed25519 { public_key }) => {
                signature.verify_arbitrary_msg(message, public_key)
            },
            (Self::WebAuthn { signature }, EphemeralPublicKey::Secp256r1Ecdsa { public_key }) => {
                signature.verify_arbitrary_msg(
                    message,
                    &AnyPublicKey::secp256r1_ecdsa(public_key.clone()),
                )
            },
            _ => {
                bail!("Unsupported ephemeral signature and public key combination");
            },
        }
    }
}

impl TryFrom<&[u8]> for EphemeralSignature {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<EphemeralSignature>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash)]
#[cfg_attr(feature = "fuzzing", derive(arbitrary::Arbitrary))]
pub enum EphemeralPublicKey {
    Ed25519 {
        public_key: Ed25519PublicKey,
    },
    Secp256r1Ecdsa {
        public_key: secp256r1_ecdsa::PublicKey,
    },
}

impl EphemeralPublicKey {
    pub fn ed25519(public_key: Ed25519PublicKey) -> Self {
        Self::Ed25519 { public_key }
    }

    pub fn secp256r1_ecdsa(public_key: secp256r1_ecdsa::PublicKey) -> Self {
        Self::Secp256r1Ecdsa { public_key }
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(self).expect("Only unhandleable errors happen here.")
    }
}

impl TryFrom<&[u8]> for EphemeralPublicKey {
    type Error = CryptoMaterialError;

    fn try_from(bytes: &[u8]) -> Result<Self, CryptoMaterialError> {
        bcs::from_bytes::<EphemeralPublicKey>(bytes)
            .map_err(|_e| CryptoMaterialError::DeserializationError)
    }
}

impl<'de> Deserialize<'de> for EphemeralPublicKey {
    fn deserialize<D>(deserializer: D) -> std::result::Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        if deserializer.is_human_readable() {
            let s = <String>::deserialize(deserializer)?;
            EphemeralPublicKey::try_from(
                hex::decode(s).map_err(serde::de::Error::custom)?.as_slice(),
            )
            .map_err(serde::de::Error::custom)
        } else {
            // 为保持 Serde 数据模型并辅助格式分析工具，反序列化时仍使用同名容器包装实际值。
            #[derive(::serde::Deserialize)]
            #[serde(rename = "EphemeralPublicKey")]
            enum Value {
                Ed25519 {
                    public_key: Ed25519PublicKey,
                },
                Secp256r1Ecdsa {
                    public_key: secp256r1_ecdsa::PublicKey,
                },
            }

            let value = Value::deserialize(deserializer)?;
            Ok(match value {
                Value::Ed25519 { public_key } => EphemeralPublicKey::Ed25519 { public_key },
                Value::Secp256r1Ecdsa { public_key } => {
                    EphemeralPublicKey::Secp256r1Ecdsa { public_key }
                },
            })
        }
    }
}

impl Serialize for EphemeralPublicKey {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if serializer.is_human_readable() {
            hex::encode(self.to_bytes().as_slice()).serialize(serializer)
        } else {
            // 与反序列化保持一致：使用同名容器维持外部数据模型。
            #[derive(::serde::Serialize)]
            #[serde(rename = "EphemeralPublicKey")]
            enum Value {
                Ed25519 {
                    public_key: Ed25519PublicKey,
                },
                Secp256r1Ecdsa {
                    public_key: secp256r1_ecdsa::PublicKey,
                },
            }

            let value = match self {
                EphemeralPublicKey::Ed25519 { public_key } => Value::Ed25519 {
                    public_key: public_key.clone(),
                },
                EphemeralPublicKey::Secp256r1Ecdsa { public_key } => Value::Secp256r1Ecdsa {
                    public_key: public_key.clone(),
                },
            };

            value.serialize(serializer)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        chain_id::ChainId,
        keyless::test_utils::{
            get_sample_esk, get_sample_groth16_sig_and_pk, get_sample_openid_sig_and_pk,
            maul_raw_groth16_txn,
        },
        secret_sharing::{Ciphertext, EvalProof},
        transaction::{
            encrypted_payload::{DecryptedPlaintext, EncryptedInner, EncryptedPayload},
            webauthn::AssertionSignature,
            SignedTransaction, TransactionExecutable, TransactionExtraConfig, TransactionPayload,
        },
    };
    use aptos_crypto::{
        ed25519::Ed25519PrivateKey,
        secp256k1_ecdsa,
        secp256r1_ecdsa::{PublicKey, Signature},
        PrivateKey, SigningKey, Uniform,
    };
    use hex::FromHex;

    #[test]
    fn test_from_str_should_not_panic_by_given_empty_string() {
        assert!(AuthenticationKey::from_str("").is_err());
    }

    #[test]
    fn authentication_key_derivation_matches_supported_authenticators() {
        let sender = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();
        let ed25519_auth =
            AccountAuthenticator::ed25519(sender_pub.clone(), Ed25519Signature::dummy_signature());
        assert_eq!(
            ed25519_auth.authentication_key(),
            Some(AuthenticationKey::ed25519(&sender_pub)),
        );

        let function_info = FunctionInfo::new(
            AccountAddress::ONE,
            "test_module".to_owned(),
            "test_function".to_owned(),
        );
        let abstract_public_key = b"derivable-auth-key".to_vec();
        let derivable_auth = AccountAuthenticator::derivable_abstraction(
            function_info.clone(),
            vec![1, 2, 3],
            vec![4, 5, 6],
            abstract_public_key.clone(),
        );
        assert_eq!(
            derivable_auth.authentication_key(),
            Some(AuthenticationKey::domain_abstraction_address(
                bcs::to_bytes(&function_info).unwrap(),
                &abstract_public_key,
            )),
        );

        let v1_abstract_auth =
            AccountAuthenticator::abstraction(function_info, vec![7, 8, 9], vec![10, 11, 12]);
        assert_eq!(v1_abstract_auth.authentication_key(), None);
        assert_eq!(
            AccountAuthenticator::NoAccountAuthenticator.authentication_key(),
            None
        );
    }

    #[test]
    fn verify_ed25519_single_key_auth() {
        let sender = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();

        let ed_sender_auth = AuthenticationKey::ed25519(&sender_pub);
        let ed_sender_addr = ed_sender_auth.account_address();

        let single_sender_auth =
            AuthenticationKey::any_key(AnyPublicKey::ed25519(sender_pub.clone()));
        let single_sender_addr = single_sender_auth.account_address();
        assert!(ed_sender_addr != single_sender_addr);

        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_signed_transaction(
            single_sender_addr,
            0,
            &sender,
            sender_pub.clone(),
            None,
            0,
            0,
            None,
        )
        .into_raw_transaction();

        let signature = sender.sign(&raw_txn).unwrap();
        let sk_auth = SingleKeyAuthenticator::new(
            AnyPublicKey::ed25519(sender_pub),
            AnySignature::ed25519(signature),
        );
        let account_auth = AccountAuthenticator::single_key(sk_auth);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn, account_auth);
        signed_txn.verify_signature().unwrap();
    }

    #[test]
    fn verify_secp256k1_ecdsa_single_key_auth() {
        let fake_sender = Ed25519PrivateKey::generate_for_testing();
        let fake_sender_pub = fake_sender.public_key();

        let sender = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();

        let single_sender_auth =
            AuthenticationKey::any_key(AnyPublicKey::secp256k1_ecdsa(sender_pub.clone()));
        let single_sender_addr = single_sender_auth.account_address();

        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_signed_transaction(
            single_sender_addr,
            0,
            &fake_sender,
            fake_sender_pub.clone(),
            None,
            0,
            0,
            None,
        )
        .into_raw_transaction();

        let signature = sender.sign(&raw_txn).unwrap();
        let sk_auth = SingleKeyAuthenticator::new(
            AnyPublicKey::secp256k1_ecdsa(sender_pub),
            AnySignature::secp256k1_ecdsa(signature),
        );
        let account_auth = AccountAuthenticator::single_key(sk_auth);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn, account_auth);
        signed_txn.verify_signature().unwrap();
    }

    #[test]
    fn verify_multi_key_auth() {
        let sender0 = Ed25519PrivateKey::generate_for_testing();
        let sender0_pub = sender0.public_key();
        let any_sender0_pub = AnyPublicKey::ed25519(sender0_pub.clone());
        let sender1 = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let sender1_pub = sender1.public_key();
        let any_sender1_pub = AnyPublicKey::secp256k1_ecdsa(sender1_pub);

        let keys = vec![
            any_sender0_pub.clone(),
            any_sender1_pub.clone(),
            any_sender1_pub.clone(),
        ];
        let multi_key = MultiKey::new(keys, 2).unwrap();

        let sender_auth = AuthenticationKey::multi_key(multi_key.clone());
        let sender_addr = sender_auth.account_address();

        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_signed_transaction(
            sender_addr,
            0,
            &sender0,
            sender0_pub,
            None,
            0,
            0,
            None,
        )
        .into_raw_transaction();

        let signature0 = AnySignature::ed25519(sender0.sign(&raw_txn).unwrap());
        let sender0_auth = SingleKeyAuthenticator {
            public_key: any_sender0_pub,
            signature: signature0.clone(),
        };
        let signature1 = AnySignature::secp256k1_ecdsa(sender1.sign(&raw_txn).unwrap());
        let sender1_auth = SingleKeyAuthenticator {
            public_key: any_sender1_pub,
            signature: signature1.clone(),
        };

        let mk_auth_0 =
            MultiKeyAuthenticator::new(multi_key.clone(), vec![(0, signature0.clone())]).unwrap();
        mk_auth_0.to_single_key_authenticators().unwrap_err();
        let account_auth = AccountAuthenticator::multi_key(mk_auth_0);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn.clone(), account_auth);
        signed_txn.verify_signature().unwrap_err();

        let mk_auth_1 =
            MultiKeyAuthenticator::new(multi_key.clone(), vec![(1, signature1.clone())]).unwrap();
        mk_auth_1.to_single_key_authenticators().unwrap_err();
        let account_auth = AccountAuthenticator::multi_key(mk_auth_1);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn.clone(), account_auth);
        signed_txn.verify_signature().unwrap_err();

        let mk_auth_01 = MultiKeyAuthenticator::new(multi_key.clone(), vec![
            (0, signature0.clone()),
            (1, signature1.clone()),
        ])
        .unwrap();
        let single_key_authenticators = mk_auth_01.to_single_key_authenticators().unwrap();
        assert_eq!(single_key_authenticators, vec![
            sender0_auth.clone(),
            sender1_auth.clone()
        ]);
        let account_auth = AccountAuthenticator::multi_key(mk_auth_01);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn.clone(), account_auth);
        signed_txn.verify_signature().unwrap();

        let mk_auth_02 = MultiKeyAuthenticator::new(multi_key.clone(), vec![
            (0, signature0.clone()),
            (2, signature1.clone()),
        ])
        .unwrap();
        let single_key_authenticators = mk_auth_02.to_single_key_authenticators().unwrap();
        assert_eq!(single_key_authenticators, vec![
            sender0_auth.clone(),
            sender1_auth.clone()
        ]);
        let account_auth = AccountAuthenticator::multi_key(mk_auth_02);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn.clone(), account_auth);
        signed_txn.verify_signature().unwrap();

        let mk_auth_12 = MultiKeyAuthenticator::new(multi_key.clone(), vec![
            (1, signature1.clone()),
            (2, signature1.clone()),
        ])
        .unwrap();
        let single_key_authenticators = mk_auth_12.to_single_key_authenticators().unwrap();
        assert_eq!(single_key_authenticators, vec![
            sender1_auth.clone(),
            sender1_auth.clone()
        ]);
        let account_auth = AccountAuthenticator::multi_key(mk_auth_12);
        let signed_txn = SignedTransaction::new_single_sender(raw_txn.clone(), account_auth);
        signed_txn.verify_signature().unwrap();

        MultiKeyAuthenticator::new(multi_key.clone(), vec![
            (0, signature0.clone()),
            (0, signature0.clone()),
        ])
        .unwrap_err();
    }

    #[test]
    fn verify_fee_payer_with_optional_fee_payer_address() {
        // 该大测试验证不同签名组合是否能被对应 verifier 接受。
        let sender = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();
        let sender_auth = AuthenticationKey::ed25519(&sender_pub);
        let sender_addr = sender_auth.account_address();

        let fee_payer = Ed25519PrivateKey::generate_for_testing();
        let fee_payer_pub = fee_payer.public_key();
        let fee_payer_auth = AuthenticationKey::ed25519(&fee_payer_pub);
        let fee_payer_addr = fee_payer_auth.account_address();

        let second_sender_0 = Ed25519PrivateKey::generate_for_testing();
        let second_sender_0_pub = second_sender_0.public_key();
        let second_sender_0_auth = AuthenticationKey::ed25519(&second_sender_0_pub);
        let second_sender_0_addr = second_sender_0_auth.account_address();

        let second_sender_1 = Ed25519PrivateKey::generate_for_testing();
        let second_sender_1_pub = second_sender_1.public_key();
        let second_sender_1_auth = AuthenticationKey::ed25519(&second_sender_1_pub);
        let second_sender_1_addr = second_sender_1_auth.account_address();

        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_signed_transaction(
            sender_addr,
            0,
            &sender,
            sender_pub,
            None,
            0,
            0,
            None,
        )
        .into_raw_transaction();

        let original_fee_payer = raw_txn
            .clone()
            .sign_fee_payer(
                &sender,
                vec![second_sender_0_addr, second_sender_1_addr],
                vec![&second_sender_0, &second_sender_0],
                fee_payer_addr,
                &fee_payer,
            )
            .unwrap()
            .into_inner();
        original_fee_payer.clone().check_signature().unwrap();

        let (_sender_actual, second_signers_actual, fee_payer_signer_actual) =
            match original_fee_payer.authenticator_ref() {
                TransactionAuthenticator::FeePayer {
                    sender,
                    secondary_signer_addresses: _,
                    secondary_signers,
                    fee_payer_address: _,
                    fee_payer_signer,
                } => (sender, secondary_signers, fee_payer_signer),
                _ => panic!("Impossible path."),
            };

        let new_fee_payer = raw_txn
            .clone()
            .sign_fee_payer(
                &sender,
                vec![second_sender_0_addr, second_sender_1_addr],
                vec![&second_sender_0, &second_sender_0],
                AccountAddress::ZERO,
                &fee_payer,
            )
            .unwrap()
            .into_inner();
        new_fee_payer.clone().check_signature().unwrap();

        let (sender_zero, second_signers_zero, fee_payer_signer_zero) =
            match new_fee_payer.authenticator_ref() {
                TransactionAuthenticator::FeePayer {
                    sender,
                    secondary_signer_addresses: _,
                    secondary_signers,
                    fee_payer_address: _,
                    fee_payer_signer,
                } => (sender, secondary_signers, fee_payer_signer),
                _ => panic!("Impossible path."),
            };

        let bad_fee_payer = raw_txn
            .clone()
            .sign_fee_payer(
                &sender,
                vec![second_sender_0_addr, second_sender_1_addr],
                vec![&second_sender_0, &second_sender_0],
                AccountAddress::ONE,
                &fee_payer,
            )
            .unwrap()
            .into_inner();

        let (sender_bad, second_signers_bad, fee_payer_signer_bad) =
            match bad_fee_payer.authenticator_ref() {
                TransactionAuthenticator::FeePayer {
                    sender,
                    secondary_signer_addresses: _,
                    secondary_signers,
                    fee_payer_address: _,
                    fee_payer_signer,
                } => (sender, secondary_signers, fee_payer_signer),
                _ => panic!("Impossible path."),
            };

        let fee_payer_unset_at_signing = TransactionAuthenticator::fee_payer(
            sender_zero.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_zero.clone(),
            fee_payer_addr,
            fee_payer_signer_zero.clone(),
        );
        fee_payer_unset_at_signing.verify(&raw_txn).unwrap_err();

        let fee_payer_partial_at_signing_0 = TransactionAuthenticator::fee_payer(
            sender_zero.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_zero.clone(),
            fee_payer_addr,
            fee_payer_signer_actual.clone(),
        );
        fee_payer_partial_at_signing_0.verify(&raw_txn).unwrap();

        let fee_payer_partial_at_signing_1 = TransactionAuthenticator::fee_payer(
            sender_zero.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_actual.clone(),
            fee_payer_addr,
            fee_payer_signer_actual.clone(),
        );
        fee_payer_partial_at_signing_1.verify(&raw_txn).unwrap();

        let fee_payer_bad_0 = TransactionAuthenticator::fee_payer(
            sender_bad.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_actual.clone(),
            fee_payer_addr,
            fee_payer_signer_actual.clone(),
        );
        fee_payer_bad_0.verify(&raw_txn).unwrap_err();

        let fee_payer_bad_1 = TransactionAuthenticator::fee_payer(
            sender_zero.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_bad.clone(),
            fee_payer_addr,
            fee_payer_signer_actual.clone(),
        );
        fee_payer_bad_1.verify(&raw_txn).unwrap_err();

        let fee_payer_bad_2 = TransactionAuthenticator::fee_payer(
            sender_zero.clone(),
            vec![second_sender_0_addr, second_sender_1_addr],
            second_signers_actual.clone(),
            fee_payer_addr,
            fee_payer_signer_bad.clone(),
        );
        fee_payer_bad_2.verify(&raw_txn).unwrap_err();
    }

    #[test]
    fn to_single_key_authenticators() {
        let sender = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender.public_key();
        let second_any_pub = AnyPublicKey::ed25519(sender_pub.clone());
        let sender_auth_key = AuthenticationKey::ed25519(&sender_pub);
        let sender_addr = sender_auth_key.account_address();

        let second_sender0 = Ed25519PrivateKey::generate_for_testing();
        let second_sender0_pub = second_sender0.public_key();
        let second_sender0_any_pub = AnyPublicKey::ed25519(second_sender0_pub.clone());
        let second_sender0_auth_key = AuthenticationKey::any_key(second_sender0_any_pub.clone());
        let second_sender0_addr = second_sender0_auth_key.account_address();

        let second_sender1 = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let second_sender1_pub = second_sender1.public_key();
        let second_sender1_any_pub = AnyPublicKey::secp256k1_ecdsa(second_sender1_pub.clone());
        let second_sender1_auth_key = AuthenticationKey::any_key(second_sender1_any_pub.clone());
        let second_sender1_addr = second_sender1_auth_key.account_address();

        let fee_payer0 = Ed25519PrivateKey::generate_for_testing();
        let fee_payer0_pub = fee_payer0.public_key();
        let fee_payer0_any_pub = AnyPublicKey::ed25519(fee_payer0_pub.clone());

        let fee_payer1 = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let fee_payer1_pub = fee_payer1.public_key();
        let fee_payer1_any_pub = AnyPublicKey::secp256k1_ecdsa(fee_payer1_pub.clone());

        let fee_payer2 = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let fee_payer2_pub = fee_payer2.public_key();
        let fee_payer2_any_pub = AnyPublicKey::secp256k1_ecdsa(fee_payer2_pub.clone());

        let keys = vec![
            fee_payer0_any_pub.clone(),
            fee_payer1_any_pub.clone(),
            fee_payer2_any_pub.clone(),
        ];
        let multi_key = MultiKey::new(keys, 2).unwrap();

        let multi_key_fee_payer_auth_key = AuthenticationKey::multi_key(multi_key.clone());
        let multi_key_fee_payer_addr = multi_key_fee_payer_auth_key.account_address();

        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_signed_transaction(
            sender_addr,
            0,
            &sender,
            sender_pub.clone(),
            None,
            0,
            0,
            None,
        )
        .into_raw_transaction();

        let sender_sig = sender.sign(&raw_txn).unwrap();
        let second_sender0_sig = AnySignature::ed25519(second_sender0.sign(&raw_txn).unwrap());
        let second_sender1_sig =
            AnySignature::secp256k1_ecdsa(second_sender1.sign(&raw_txn).unwrap());
        let fee_payer0_sig = AnySignature::ed25519(fee_payer0.sign(&raw_txn).unwrap());
        let fee_payer1_sig = AnySignature::secp256k1_ecdsa(fee_payer1.sign(&raw_txn).unwrap());

        let sender_sk_auth = SingleKeyAuthenticator {
            public_key: second_any_pub,
            signature: AnySignature::ed25519(sender_sig.clone()),
        };
        let second_sender0_sk_auth = SingleKeyAuthenticator {
            public_key: second_sender0_any_pub,
            signature: second_sender0_sig.clone(),
        };
        let second_sender1_sk_auth = SingleKeyAuthenticator {
            public_key: second_sender1_any_pub,
            signature: second_sender1_sig.clone(),
        };
        let fee_payer0_sk_auth = SingleKeyAuthenticator {
            public_key: fee_payer0_any_pub,
            signature: fee_payer0_sig.clone(),
        };
        let fee_payer1_sk_auth = SingleKeyAuthenticator {
            public_key: fee_payer1_any_pub,
            signature: fee_payer1_sig.clone(),
        };

        let sender_auth = AccountAuthenticator::Ed25519 {
            public_key: sender_pub,
            signature: sender_sig,
        };
        let second_sender0_auth = AccountAuthenticator::single_key(second_sender0_sk_auth.clone());
        let second_sender1_auth = AccountAuthenticator::single_key(second_sender1_sk_auth.clone());
        let fee_payer_multi_key_auth = AccountAuthenticator::multi_key(
            MultiKeyAuthenticator::new(multi_key.clone(), vec![
                (0, fee_payer0_sig.clone()),
                (1, fee_payer1_sig.clone()),
            ])
            .unwrap(),
        );

        let txn_auth = TransactionAuthenticator::fee_payer(
            sender_auth.clone(),
            vec![second_sender0_addr, second_sender1_addr],
            vec![second_sender0_auth.clone(), second_sender1_auth.clone()],
            multi_key_fee_payer_addr,
            fee_payer_multi_key_auth.clone(),
        );

        let authenticators = txn_auth.all_signers();
        assert_eq!(authenticators, vec![
            sender_auth,
            second_sender0_auth,
            second_sender1_auth,
            fee_payer_multi_key_auth
        ]);

        let single_key_authenticators = txn_auth.to_single_key_authenticators().unwrap();
        assert_eq!(single_key_authenticators, vec![
            sender_sk_auth,
            second_sender0_sk_auth,
            second_sender1_sk_auth,
            fee_payer0_sk_auth,
            fee_payer1_sk_auth
        ]);
    }

    #[test]
    fn verify_webauthn_single_key_auth() {
        let public_key_bytes = Vec::from_hex("04c5d2864ca7d52815f25f452b34dd0a14c38279fd1c1d93b971cb7f5180fd5b86463f085b6c8ae8071e7ecadf6ccffa588a8ae424d5a6486d4fc58546f5007dc8").unwrap();
        let public_key = PublicKey::try_from(public_key_bytes.as_slice()).unwrap();

        let raw_txn_bcs_bytes: Vec<u8> = vec![
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 13, 97, 112, 116, 111, 115, 95, 97, 99,
            99, 111, 117, 110, 116, 14, 116, 114, 97, 110, 115, 102, 101, 114, 95, 99, 111, 105,
            110, 115, 1, 7, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 1, 10, 97, 112, 116, 111, 115, 95, 99, 111, 105, 110, 9, 65, 112,
            116, 111, 115, 67, 111, 105, 110, 0, 2, 32, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 8, 232, 3, 0, 0, 0, 0, 0, 0, 232,
            3, 0, 0, 0, 0, 0, 0, 100, 0, 0, 0, 0, 0, 0, 0, 128, 116, 23, 188, 190, 0, 0, 0, 89,
        ];
        let raw_transaction: RawTransaction =
            bcs::from_bytes(raw_txn_bcs_bytes.as_slice()).unwrap();

        let authenticator_data: Vec<u8> = vec![
            73, 150, 13, 229, 136, 14, 140, 104, 116, 52, 23, 15, 100, 118, 96, 91, 143, 228, 174,
            185, 162, 134, 50, 199, 153, 92, 243, 186, 131, 29, 151, 99, 29, 0, 0, 0, 0,
        ];

        let client_data_json: Vec<u8> = vec![
            123, 34, 116, 121, 112, 101, 34, 58, 34, 119, 101, 98, 97, 117, 116, 104, 110, 46, 103,
            101, 116, 34, 44, 34, 99, 104, 97, 108, 108, 101, 110, 103, 101, 34, 58, 34, 101, 85,
            102, 49, 97, 88, 119, 100, 116, 72, 75, 110, 73, 89, 85, 88, 107, 84, 103, 72, 120,
            109, 87, 116, 89, 81, 95, 85, 48, 99, 51, 79, 56, 76, 100, 109, 120, 51, 80, 84, 65,
            95, 103, 34, 44, 34, 111, 114, 105, 103, 105, 110, 34, 58, 34, 104, 116, 116, 112, 58,
            47, 47, 108, 111, 99, 97, 108, 104, 111, 115, 116, 58, 53, 49, 55, 51, 34, 44, 34, 99,
            114, 111, 115, 115, 79, 114, 105, 103, 105, 110, 34, 58, 102, 97, 108, 115, 101, 125,
        ];

        let signature: Vec<u8> = vec![
            113, 168, 216, 132, 231, 240, 12, 39, 184, 16, 246, 230, 166, 142, 70, 117, 131, 2, 3,
            155, 44, 87, 236, 192, 192, 28, 110, 2, 33, 143, 17, 200, 62, 221, 102, 227, 147, 24,
            126, 96, 10, 168, 199, 184, 85, 11, 3, 212, 24, 148, 12, 118, 60, 116, 123, 117, 228,
            159, 139, 235, 130, 6, 114, 60,
        ];
        let secp256r1_signature = Signature::try_from(signature.as_slice()).unwrap();

        let paar = PartialAuthenticatorAssertionResponse::new(
            AssertionSignature::Secp256r1Ecdsa {
                signature: secp256r1_signature.clone(),
            },
            authenticator_data,
            client_data_json,
        );
        let sk_auth = SingleKeyAuthenticator::new(
            AnyPublicKey::secp256r1_ecdsa(public_key),
            AnySignature::webauthn(paar),
        );
        let account_auth = AccountAuthenticator::single_key(sk_auth);
        let signed_txn = SignedTransaction::new_single_sender(raw_transaction, account_auth);

        let verification_result = signed_txn.verify_signature();
        assert!(verification_result.is_ok());
    }

    #[test]
    fn test_keyless_openid_txn() {
        let esk = get_sample_esk();
        let (mut sig, pk) = get_sample_openid_sig_and_pk();
        let sender_addr =
            AuthenticationKey::any_key(AnyPublicKey::keyless(pk.clone())).account_address();
        let mut raw_txn = crate::test_helpers::transaction_test_helpers::get_test_raw_transaction(
            sender_addr,
            0,
            None,
            None,
            None,
            None,
        );
        sig.ephemeral_signature = EphemeralSignature::ed25519(
            esk.sign(&TransactionAndProof {
                message: raw_txn.clone(),
                proof: None,
            })
            .unwrap(),
        );

        let single_key_auth =
            SingleKeyAuthenticator::new(AnyPublicKey::keyless(pk), AnySignature::keyless(sig));
        let account_auth = AccountAuthenticator::single_key(single_key_auth);
        let signed_txn =
            SignedTransaction::new_single_sender(raw_txn.clone(), account_auth.clone());
        signed_txn.verify_signature().unwrap();

        // 签名错误的 TXN。
        raw_txn.expiration_timestamp_secs += 1;
        let signed_txn = SignedTransaction::new_single_sender(raw_txn, account_auth);
        assert!(signed_txn.verify_signature().is_err());
    }

    #[test]
    fn test_keyless_groth16_txn() {
        let esk = get_sample_esk();
        let (mut sig, pk) = get_sample_groth16_sig_and_pk();
        let sender_addr =
            AuthenticationKey::any_key(AnyPublicKey::keyless(pk.clone())).account_address();
        let mut raw_txn = crate::test_helpers::transaction_test_helpers::get_test_raw_transaction(
            sender_addr,
            0,
            None,
            None,
            None,
            None,
        );
        let mut txn_and_zkp = TransactionAndProof {
            message: raw_txn.clone(),
            proof: None,
        };
        match &mut sig.cert {
            EphemeralCertificate::ZeroKnowledgeSig(proof) => {
                txn_and_zkp.proof = Some(proof.proof);
            },
            EphemeralCertificate::OpenIdSig(_) => panic!("Internal inconsistency"),
        }
        sig.ephemeral_signature = EphemeralSignature::ed25519(esk.sign(&txn_and_zkp).unwrap());

        let single_key_auth =
            SingleKeyAuthenticator::new(AnyPublicKey::keyless(pk), AnySignature::keyless(sig));
        let account_auth = AccountAuthenticator::single_key(single_key_auth);
        let signed_txn =
            SignedTransaction::new_single_sender(raw_txn.clone(), account_auth.clone());

        signed_txn.verify_signature().unwrap();

        // 签名错误的 TXN。
        raw_txn.expiration_timestamp_secs += 1;
        let signed_txn = SignedTransaction::new_single_sender(raw_txn, account_auth);
        assert!(signed_txn.verify_signature().is_err());
    }

    #[test]
    fn test_groth16_txn_fails_non_malleability_check() {
        let (sig, pk) = get_sample_groth16_sig_and_pk();
        let sender_addr =
            AuthenticationKey::any_key(AnyPublicKey::keyless(pk.clone())).account_address();
        let raw_txn = crate::test_helpers::transaction_test_helpers::get_test_raw_transaction(
            sender_addr,
            0,
            None,
            None,
            None,
            None,
        );
        let signed_txn = maul_raw_groth16_txn(pk, sig, raw_txn);

        assert!(signed_txn.verify_signature().is_err());
    }

    #[test]
    fn test_multi_key_with_33_keys_fails() {
        let mut keys = Vec::new();
        for _ in 0..33 {
            let private_key = Ed25519PrivateKey::generate(&mut rand::thread_rng());
            let public_key = private_key.public_key();
            keys.push(AnyPublicKey::ed25519(public_key));
        }

        let result = MultiKey::new(keys, 3);
        assert!(result.is_err());
        assert_eq!(
            result.unwrap_err().to_string(),
            "The number of public keys is greater than 32."
        );
    }

    /// 测试辅助函数：构造 `EncryptedPayload::Encrypted` 的 `TransactionPayload`。
    fn make_encrypted_payload() -> (
        TransactionPayload,
        Ciphertext,
        TransactionExtraConfig,
        HashValue,
        u64,
    ) {
        let ciphertext = Ciphertext::random();
        let extra_config = TransactionExtraConfig::V1 {
            multisig_address: None,
            replay_protection_nonce: None,
        };
        let payload_hash = HashValue::random();
        let encryption_epoch = 7;
        let payload =
            TransactionPayload::EncryptedPayload(EncryptedPayload::Encrypted(EncryptedInner {
                ciphertext: ciphertext.clone(),
                extra_config: extra_config.clone(),
                payload_hash,
                encryption_epoch,
                claimed_entry_fun: None,
            }));
        (
            payload,
            ciphertext,
            extra_config,
            payload_hash,
            encryption_epoch,
        )
    }

    /// 通过把 signed transaction 的 payload 从 `Encrypted` 改为 `Decrypted` 来模拟解密。
    fn simulate_decryption(
        signed_txn: &mut SignedTransaction,
        ciphertext: Ciphertext,
        extra_config: TransactionExtraConfig,
        payload_hash: HashValue,
        encryption_epoch: u64,
    ) {
        *signed_txn.payload_mut() =
            TransactionPayload::EncryptedPayload(EncryptedPayload::Decrypted {
                original: EncryptedInner {
                    ciphertext,
                    extra_config,
                    payload_hash,
                    encryption_epoch,
                    claimed_entry_fun: None,
                },
                eval_proof: EvalProof::random(),
                decrypted: DecryptedPlaintext::new(TransactionExecutable::Empty, [42; 16]),
            });
    }

    #[test]
    fn verify_ed25519_encrypted_payload_after_decryption() {
        let sender_key = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender_key.public_key();
        let sender_addr = AuthenticationKey::ed25519(&sender_pub).account_address();

        let (payload, ciphertext, extra_config, payload_hash, encryption_epoch) =
            make_encrypted_payload();
        let raw_txn = RawTransaction::new(
            sender_addr,
            0,
            payload,
            1_000_000,
            100,
            100,
            ChainId::test(),
        );
        let signature = sender_key.sign(&raw_txn).unwrap();
        let mut signed_txn = SignedTransaction::new(raw_txn, sender_pub, signature);

        // 原始 `Encrypted` payload 应通过验签。
        signed_txn.verify_signature().unwrap();

        // 模拟解密（`Encrypted` -> `Decrypted`）。
        simulate_decryption(
            &mut signed_txn,
            ciphertext,
            extra_config,
            payload_hash,
            encryption_epoch,
        );

        // `as_encrypted_variant()` 会转回原始加密形态，因此签名仍应通过验证。
        signed_txn.verify_signature().unwrap();
    }

    #[test]
    fn verify_fee_payer_encrypted_payload_after_decryption() {
        let sender_key = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender_key.public_key();
        let sender_addr = AuthenticationKey::ed25519(&sender_pub).account_address();

        let fee_payer_key = Ed25519PrivateKey::generate(&mut rand::thread_rng());
        let fee_payer_pub = fee_payer_key.public_key();
        let fee_payer_addr = AuthenticationKey::ed25519(&fee_payer_pub).account_address();

        let (payload, ciphertext, extra_config, payload_hash, encryption_epoch) =
            make_encrypted_payload();
        let raw_txn = RawTransaction::new(
            sender_addr,
            0,
            payload,
            1_000_000,
            100,
            100,
            ChainId::test(),
        );

        // 构造 fee-payer signing message 并签名。
        let fee_payer_message =
            RawTransactionWithData::new_fee_payer(raw_txn.clone(), vec![], fee_payer_addr);
        let sender_sig = sender_key.sign(&fee_payer_message).unwrap();
        let fee_payer_sig = fee_payer_key.sign(&fee_payer_message).unwrap();

        let sender_auth = AccountAuthenticator::ed25519(sender_pub, sender_sig);
        let fee_payer_auth = AccountAuthenticator::ed25519(fee_payer_pub, fee_payer_sig);

        let mut signed_txn = SignedTransaction::new_fee_payer(
            raw_txn,
            sender_auth,
            vec![],
            vec![],
            fee_payer_addr,
            fee_payer_auth,
        );

        // `Encrypted` payload 应通过验签。
        signed_txn.verify_signature().unwrap();

        // 模拟解密。
        simulate_decryption(
            &mut signed_txn,
            ciphertext,
            extra_config,
            payload_hash,
            encryption_epoch,
        );

        // 解密后仍应通过验签。
        signed_txn.verify_signature().unwrap();
    }

    #[test]
    fn verify_multi_agent_encrypted_payload_after_decryption() {
        let sender_key = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender_key.public_key();
        let sender_addr = AuthenticationKey::ed25519(&sender_pub).account_address();

        let secondary_key = Ed25519PrivateKey::generate(&mut rand::thread_rng());
        let secondary_pub = secondary_key.public_key();
        let secondary_addr = AuthenticationKey::ed25519(&secondary_pub).account_address();

        let (payload, ciphertext, extra_config, payload_hash, encryption_epoch) =
            make_encrypted_payload();
        let raw_txn = RawTransaction::new(
            sender_addr,
            0,
            payload,
            1_000_000,
            100,
            100,
            ChainId::test(),
        );

        let multi_agent_message =
            RawTransactionWithData::new_multi_agent(raw_txn.clone(), vec![secondary_addr]);
        let sender_sig = sender_key.sign(&multi_agent_message).unwrap();
        let secondary_sig = secondary_key.sign(&multi_agent_message).unwrap();

        let sender_auth = AccountAuthenticator::ed25519(sender_pub, sender_sig);
        let secondary_auth = AccountAuthenticator::ed25519(secondary_pub, secondary_sig);

        let mut signed_txn =
            SignedTransaction::new_multi_agent(raw_txn, sender_auth, vec![secondary_addr], vec![
                secondary_auth,
            ]);

        signed_txn.verify_signature().unwrap();

        simulate_decryption(
            &mut signed_txn,
            ciphertext,
            extra_config,
            payload_hash,
            encryption_epoch,
        );

        signed_txn.verify_signature().unwrap();
    }

    #[test]
    fn verify_single_sender_encrypted_payload_after_decryption() {
        let sender_key = Ed25519PrivateKey::generate_for_testing();
        let sender_pub = sender_key.public_key();
        let sender_addr =
            AuthenticationKey::any_key(AnyPublicKey::ed25519(sender_pub.clone())).account_address();

        let (payload, ciphertext, extra_config, payload_hash, encryption_epoch) =
            make_encrypted_payload();
        let raw_txn = RawTransaction::new(
            sender_addr,
            0,
            payload,
            1_000_000,
            100,
            100,
            ChainId::test(),
        );

        let signature = sender_key.sign(&raw_txn).unwrap();
        let sk_auth = SingleKeyAuthenticator::new(
            AnyPublicKey::ed25519(sender_pub),
            AnySignature::ed25519(signature),
        );
        let account_auth = AccountAuthenticator::single_key(sk_auth);
        let mut signed_txn = SignedTransaction::new_single_sender(raw_txn, account_auth);

        signed_txn.verify_signature().unwrap();

        simulate_decryption(
            &mut signed_txn,
            ciphertext,
            extra_config,
            payload_hash,
            encryption_epoch,
        );

        signed_txn.verify_signature().unwrap();
    }
}
