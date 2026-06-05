// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::{ed25519::Ed25519PublicKey, HashValue};
use aptos_types::transaction::{
    authenticator::{AccountAuthenticator, AnyPublicKey, TransactionAuthenticator},
    EntryFunction, MultisigTransactionPayload, Script, SignedTransaction, TransactionExecutableRef,
    TransactionPayload, TransactionPayloadInner,
};
use move_core_types::{account_address::AccountAddress, transaction_argument::TransactionArgument};
use serde::{Deserialize, Serialize};

/// transaction filter 会按规则判断某笔 transaction 在客户端/工具层是否应被保留或排除。
///
/// 规则按定义顺序应用，第一条匹配规则决定结果；如果没有规则匹配，默认允许。这里的
/// allow/deny 只影响本地筛选结果，不代表链上执行、mempool、共识或验证规则。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionFilter {
    transaction_rules: Vec<TransactionRule>,
}

impl TransactionFilter {
    pub fn new(transaction_rules: Vec<TransactionRule>) -> Self {
        Self { transaction_rules }
    }

    /// 当该客户端/工具层 filter 允许 transaction 通过时返回 true。
    pub fn allows_transaction(&self, signed_transaction: &SignedTransaction) -> bool {
        // 空 filter 默认允许 transaction 通过。
        if self.is_empty() {
            return true;
        }

        // 检查是否有规则匹配该 transaction。
        for transaction_rule in &self.transaction_rules {
            if transaction_rule.matches(signed_transaction) {
                return match transaction_rule {
                    TransactionRule::Allow(_) => true,
                    TransactionRule::Deny(_) => false,
                };
            }
        }

        true // 没有规则匹配时默认允许该 transaction。
    }

    /// 返回不包含任何规则的空 transaction filter。
    pub fn empty() -> Self {
        Self {
            transaction_rules: Vec::new(),
        }
    }

    /// 筛选给定 transactions，仅返回客户端/工具层允许的项。
    pub fn filter_transactions(
        &self,
        transactions: Vec<SignedTransaction>,
    ) -> Vec<SignedTransaction> {
        transactions
            .into_iter()
            .filter(|txn| self.allows_transaction(txn))
            .collect()
    }

    /// 当 filter 为空（即没有规则）时返回 true。
    pub fn is_empty(&self) -> bool {
        self.transaction_rules.is_empty()
    }

    /// 向 filter 添加匹配所有 transactions 的 all matcher。
    pub fn add_all_filter(self, allow: bool) -> Self {
        let transaction_matcher = TransactionMatcher::All;
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 添加一条包含多个 matchers 的 filter rule。
    pub fn add_multiple_matchers_filter(
        mut self,
        allow: bool,
        transaction_matchers: Vec<TransactionMatcher>,
    ) -> Self {
        let transaction_rule = if allow {
            TransactionRule::Allow(transaction_matchers)
        } else {
            TransactionRule::Deny(transaction_matchers)
        };
        self.transaction_rules.push(transaction_rule);

        self
    }
}

// 这些方法便于测试中创建和验证 filters。
#[cfg(any(test, feature = "fuzzing"))]
impl TransactionFilter {
    /// 向 filter 添加 account address matcher。
    pub fn add_account_address_filter(self, allow: bool, account_address: AccountAddress) -> Self {
        let transaction_matcher = TransactionMatcher::AccountAddress(account_address);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 encrypted transaction matcher。
    pub fn add_encrypted_transaction_filter(self, allow: bool) -> Self {
        let transaction_matcher = TransactionMatcher::EncryptedTransaction;
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 entry function matcher。
    pub fn add_entry_function_filter(
        self,
        allow: bool,
        address: AccountAddress,
        module_name: String,
        function: String,
    ) -> Self {
        let transaction_matcher = TransactionMatcher::EntryFunction(address, module_name, function);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 module address matcher。
    pub fn add_module_address_filter(self, allow: bool, address: AccountAddress) -> Self {
        let transaction_matcher = TransactionMatcher::ModuleAddress(address);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 public key matcher。
    pub fn add_public_key_filter(self, allow: bool, public_key: AnyPublicKey) -> Self {
        let transaction_matcher = TransactionMatcher::PublicKey(public_key);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 sender address matcher。
    pub fn add_sender_filter(self, allow: bool, sender: AccountAddress) -> Self {
        let transaction_matcher = TransactionMatcher::Sender(sender);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }

    /// 向 filter 添加 transaction ID matcher。
    pub fn add_transaction_id_filter(self, allow: bool, txn_id: HashValue) -> Self {
        let transaction_matcher = TransactionMatcher::TransactionId(txn_id);
        self.add_multiple_matchers_filter(allow, vec![transaction_matcher])
    }
}

/// 基于一组 matchers 定义客户端/工具层 allow 或 deny 行为的 transaction rule。
/// 只有所有 matchers 都匹配时，该规则才生效。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionRule {
    Allow(Vec<TransactionMatcher>),
    Deny(Vec<TransactionMatcher>),
}

impl TransactionRule {
    /// 当该规则匹配给定 transaction 时返回 true；规则内所有 matchers 都必须匹配。
    fn matches(&self, signed_transaction: &SignedTransaction) -> bool {
        let transaction_matchers = match self {
            TransactionRule::Allow(matchers) => matchers,
            TransactionRule::Deny(matchers) => matchers,
        };
        transaction_matchers
            .iter()
            .all(|matcher| matcher.matches(signed_transaction))
    }
}

/// 定义 transaction 匹配条件的 matcher；仅用于本地筛选判断。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionMatcher {
    All,                                           // 匹配任意 transaction。
    TransactionId(HashValue),                      // 按 transaction ID 匹配指定 transaction。
    Sender(AccountAddress), // 匹配由指定 account address 发送的任意 transaction。
    ModuleAddress(AccountAddress), // 匹配调用指定地址下 module 的任意 transaction。
    EntryFunction(AccountAddress, String, String), // 匹配调用指定 module entry function 的任意 transaction。
    AccountAddress(AccountAddress), // 匹配涉及指定 account address 的任意 transaction。
    PublicKey(AnyPublicKey),        // 匹配涉及指定 public key 的任意 transaction。
    EncryptedTransaction,           // 匹配任意 encrypted transaction。
}

impl TransactionMatcher {
    /// 当 matcher 匹配给定 transaction 时返回 true。
    pub(crate) fn matches(&self, signed_transaction: &SignedTransaction) -> bool {
        match self {
            TransactionMatcher::All => true,
            TransactionMatcher::TransactionId(id) => signed_transaction.committed_hash() == *id,
            TransactionMatcher::Sender(sender) => {
                matches_sender_address(signed_transaction, sender)
            },
            TransactionMatcher::ModuleAddress(address) => {
                matches_entry_function_module_address(signed_transaction, address)
            },
            TransactionMatcher::EntryFunction(address, module_name, function) => {
                matches_entry_function(signed_transaction, address, module_name, function)
            },
            TransactionMatcher::AccountAddress(address) => {
                matches_sender_address(signed_transaction, address)
                    || matches_entry_function_module_address(signed_transaction, address)
                    || matches_multisig_address(signed_transaction, address)
                    || matches_script_argument_address(signed_transaction, address)
                    || matches_transaction_authenticator_address(signed_transaction, address)
            },
            TransactionMatcher::PublicKey(public_key) => {
                matches_transaction_authenticator_public_key(signed_transaction, public_key)
            },
            TransactionMatcher::EncryptedTransaction => {
                matches_encrypted_transaction(signed_transaction)
            },
        }
    }
}

/// 当 Ed25519 public key 匹配给定 AnyPublicKey 时返回 true。
fn compare_ed25519_public_key(
    ed25519_public_key: &Ed25519PublicKey,
    any_public_key: &AnyPublicKey,
) -> bool {
    if let AnyPublicKey::Ed25519 { public_key } = any_public_key {
        ed25519_public_key == public_key
    } else {
        false
    }
}

/// 当 entry function 的 module address、module name 和 function name 匹配给定值时返回 true。
fn compare_entry_function(
    entry_function: &EntryFunction,
    address: &AccountAddress,
    module_name: &String,
    function_name: &String,
) -> bool {
    entry_function.module().address() == address
        && entry_function.module().name().to_string() == *module_name
        && entry_function.function().to_string() == *function_name
}

/// 当 entry function 的 module address 匹配给定 account address 时返回 true。
fn compare_entry_function_module_address(
    entry_function: &EntryFunction,
    address: &AccountAddress,
) -> bool {
    entry_function.module().address() == address
}

/// 当 script arguments 包含给定 account address 时返回 true。
fn compare_script_argument_address(script: &Script, address: &AccountAddress) -> bool {
    script.args().iter().any(|transaction_argument| {
        if let TransactionArgument::Address(argument_address) = transaction_argument {
            argument_address == address
        } else {
            false
        }
    })
}

/// 当 account authenticator 包含给定 account address 时返回 true。
fn matches_account_authenticator_address(
    account_authenticator: &AccountAuthenticator,
    address: &AccountAddress,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match account_authenticator {
        AccountAuthenticator::Ed25519 { .. }
        | AccountAuthenticator::MultiEd25519 { .. }
        | AccountAuthenticator::NoAccountAuthenticator => false,
        AccountAuthenticator::SingleKey { authenticator } => {
            matches_any_public_key_address(authenticator.public_key(), address)
        },
        AccountAuthenticator::MultiKey { authenticator } => authenticator
            .public_keys()
            .public_keys()
            .iter()
            .any(|any_public_key| matches_any_public_key_address(any_public_key, address)),
        AccountAuthenticator::Abstract { authenticator } => {
            authenticator.function_info().module_address == *address
        },
    }
}

/// 当 account authenticator 包含给定 public key 时返回 true。
fn matches_account_authenticator_public_key(
    account_authenticator: &AccountAuthenticator,
    any_public_key: &AnyPublicKey,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match account_authenticator {
        AccountAuthenticator::NoAccountAuthenticator | AccountAuthenticator::Abstract { .. } => {
            false
        },
        AccountAuthenticator::Ed25519 { public_key, .. } => {
            compare_ed25519_public_key(public_key, any_public_key)
        },
        AccountAuthenticator::MultiEd25519 { public_key, .. } => {
            public_key.public_keys().iter().any(|ed25519_public_key| {
                compare_ed25519_public_key(ed25519_public_key, any_public_key)
            })
        },
        AccountAuthenticator::SingleKey { authenticator } => {
            authenticator.public_key() == any_public_key
        },
        AccountAuthenticator::MultiKey { authenticator } => authenticator
            .public_keys()
            .public_keys()
            .iter()
            .any(|key| key == any_public_key),
    }
}

/// 当 public key 包含给定 account address 时返回 true。
fn matches_any_public_key_address(any_public_key: &AnyPublicKey, address: &AccountAddress) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match any_public_key {
        AnyPublicKey::Ed25519 { .. }
        | AnyPublicKey::Secp256k1Ecdsa { .. }
        | AnyPublicKey::Secp256r1Ecdsa { .. }
        | AnyPublicKey::SlhDsa_Sha2_128s { .. }
        | AnyPublicKey::Keyless { .. } => false,
        AnyPublicKey::FederatedKeyless { public_key } => {
            // 检查 public key 的 JWK address 是否匹配给定地址。
            public_key.jwk_addr == *address
        },
    }
}

/// 当 transaction 是 encrypted transaction 时返回 true。
fn matches_encrypted_transaction(signed_transaction: &SignedTransaction) -> bool {
    signed_transaction.payload().is_encrypted_variant()
}

/// 当 transaction 的 entry function 匹配给定 account address、module name 和 function name 时返回 true。
fn matches_entry_function(
    signed_transaction: &SignedTransaction,
    address: &AccountAddress,
    module_name: &String,
    function: &String,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.payload() {
        TransactionPayload::Script(_) | TransactionPayload::ModuleBundle(_) => false,
        TransactionPayload::Multisig(multisig) => multisig
            .transaction_payload
            .as_ref()
            .map(|payload| match payload {
                MultisigTransactionPayload::EntryFunction(entry_function) => {
                    compare_entry_function(entry_function, address, module_name, function)
                },
                MultisigTransactionPayload::Script(_) => false,
            })
            .unwrap_or(false),
        TransactionPayload::EntryFunction(entry_function) => {
            compare_entry_function(entry_function, address, module_name, function)
        },
        TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
            match executable.as_ref() {
                TransactionExecutableRef::Script(_)
                | TransactionExecutableRef::Empty
                | TransactionExecutableRef::Encrypted => false,
                TransactionExecutableRef::EntryFunction(entry_function) => {
                    compare_entry_function(entry_function, address, module_name, function)
                },
            }
        },
        TransactionPayload::EncryptedPayload(payload) => {
            if let Ok(executable) = payload.executable_ref() {
                match executable {
                    TransactionExecutableRef::Script(_)
                    | TransactionExecutableRef::Empty
                    | TransactionExecutableRef::Encrypted => false,
                    TransactionExecutableRef::EntryFunction(entry_function) => {
                        compare_entry_function(entry_function, address, module_name, function)
                    },
                }
            } else {
                false
            }
        },
    }
}

/// 当 transaction 的 module address 匹配给定 account address 时返回 true。
fn matches_entry_function_module_address(
    signed_transaction: &SignedTransaction,
    module_address: &AccountAddress,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.payload() {
        TransactionPayload::Script(_) | TransactionPayload::ModuleBundle(_) => false,
        TransactionPayload::Multisig(multisig) => multisig
            .transaction_payload
            .as_ref()
            .map(|payload| match payload {
                MultisigTransactionPayload::EntryFunction(entry_function) => {
                    compare_entry_function_module_address(entry_function, module_address)
                },
                MultisigTransactionPayload::Script(_) => false,
            })
            .unwrap_or(false),
        TransactionPayload::EntryFunction(entry_function) => {
            compare_entry_function_module_address(entry_function, module_address)
        },
        TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
            match executable.as_ref() {
                TransactionExecutableRef::Script(_)
                | TransactionExecutableRef::Empty
                | TransactionExecutableRef::Encrypted => false,
                TransactionExecutableRef::EntryFunction(entry_function) => {
                    compare_entry_function_module_address(entry_function, module_address)
                },
            }
        },
        TransactionPayload::EncryptedPayload(payload) => {
            if let Ok(executable) = payload.executable_ref() {
                match executable {
                    TransactionExecutableRef::Script(_)
                    | TransactionExecutableRef::Empty
                    | TransactionExecutableRef::Encrypted => false,
                    TransactionExecutableRef::EntryFunction(entry_function) => {
                        compare_entry_function_module_address(entry_function, module_address)
                    },
                }
            } else {
                false
            }
        },
    }
}

/// 当 transaction 的 multisig address 匹配给定 account address 时返回 true。
fn matches_multisig_address(
    signed_transaction: &SignedTransaction,
    address: &AccountAddress,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.payload() {
        TransactionPayload::EntryFunction(_)
        | TransactionPayload::Script(_)
        | TransactionPayload::ModuleBundle(_) => false,
        TransactionPayload::Multisig(multisig) => multisig.multisig_address == *address,
        TransactionPayload::Payload(TransactionPayloadInner::V1 { extra_config, .. }) => {
            extra_config
                .multisig_address()
                .map(|multisig_address| multisig_address == *address)
                .unwrap_or(false)
        },
        TransactionPayload::EncryptedPayload(payload) => payload
            .extra_config()
            .multisig_address()
            .map(|multisig_address| multisig_address == *address)
            .unwrap_or(false),
    }
}

/// 当任一 script argument 匹配给定 account address 时返回 true。
fn matches_script_argument_address(
    signed_transaction: &SignedTransaction,
    address: &AccountAddress,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.payload() {
        TransactionPayload::EntryFunction(_)
        | TransactionPayload::Multisig(_)
        | TransactionPayload::ModuleBundle(_) => false,
        TransactionPayload::Script(script) => compare_script_argument_address(script, address),
        TransactionPayload::Payload(TransactionPayloadInner::V1 { executable, .. }) => {
            match executable.as_ref() {
                TransactionExecutableRef::EntryFunction(_)
                | TransactionExecutableRef::Empty
                | TransactionExecutableRef::Encrypted => false,
                TransactionExecutableRef::Script(script) => {
                    compare_script_argument_address(script, address)
                },
            }
        },
        TransactionPayload::EncryptedPayload(payload) => {
            if let Ok(executable) = payload.executable_ref() {
                match executable {
                    TransactionExecutableRef::EntryFunction(_)
                    | TransactionExecutableRef::Empty
                    | TransactionExecutableRef::Encrypted => false,
                    TransactionExecutableRef::Script(script) => {
                        compare_script_argument_address(script, address)
                    },
                }
            } else {
                false
            }
        },
    }
}

/// 当 transaction sender 匹配给定 account address 时返回 true。
fn matches_sender_address(signed_transaction: &SignedTransaction, sender: &AccountAddress) -> bool {
    signed_transaction.sender() == *sender
}

/// 当 transaction authenticator 包含给定 account address 时返回 true。
fn matches_transaction_authenticator_address(
    signed_transaction: &SignedTransaction,
    address: &AccountAddress,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.authenticator_ref() {
        TransactionAuthenticator::Ed25519 { .. }
        | TransactionAuthenticator::MultiEd25519 { .. } => false,
        TransactionAuthenticator::MultiAgent {
            sender,
            secondary_signer_addresses,
            secondary_signers,
        } => {
            matches_account_authenticator_address(sender, address)
                || secondary_signer_addresses.contains(address)
                || secondary_signers
                    .iter()
                    .any(|signer| matches_account_authenticator_address(signer, address))
        },
        TransactionAuthenticator::FeePayer {
            sender,
            secondary_signer_addresses,
            secondary_signers,
            fee_payer_address,
            fee_payer_signer,
        } => {
            matches_account_authenticator_address(sender, address)
                || secondary_signer_addresses.contains(address)
                || secondary_signers
                    .iter()
                    .any(|signer| matches_account_authenticator_address(signer, address))
                || fee_payer_address == address
                || matches_account_authenticator_address(fee_payer_signer, address)
        },
        TransactionAuthenticator::SingleSender { sender } => {
            matches_account_authenticator_address(sender, address)
        },
    }
}

/// 当 transaction authenticator 包含给定 public key 时返回 true。
fn matches_transaction_authenticator_public_key(
    signed_transaction: &SignedTransaction,
    any_public_key: &AnyPublicKey,
) -> bool {
    // 显式匹配所有变体，确保未来 enum 变更能在编译期暴露。
    match signed_transaction.authenticator_ref() {
        TransactionAuthenticator::Ed25519 { public_key, .. } => {
            compare_ed25519_public_key(public_key, any_public_key)
        },
        TransactionAuthenticator::MultiEd25519 { public_key, .. } => {
            public_key.public_keys().iter().any(|ed25519_public_key| {
                compare_ed25519_public_key(ed25519_public_key, any_public_key)
            })
        },
        TransactionAuthenticator::MultiAgent {
            sender,
            secondary_signers,
            ..
        } => {
            matches_account_authenticator_public_key(sender, any_public_key)
                || secondary_signers
                    .iter()
                    .any(|signer| matches_account_authenticator_public_key(signer, any_public_key))
        },
        TransactionAuthenticator::FeePayer {
            sender,
            secondary_signers,
            fee_payer_signer,
            ..
        } => {
            matches_account_authenticator_public_key(sender, any_public_key)
                || secondary_signers
                    .iter()
                    .any(|signer| matches_account_authenticator_public_key(signer, any_public_key))
                || matches_account_authenticator_public_key(fee_payer_signer, any_public_key)
        },
        TransactionAuthenticator::SingleSender { sender } => {
            matches_account_authenticator_public_key(sender, any_public_key)
        },
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_crypto::{
        ed25519::Ed25519PrivateKey,
        multi_ed25519::{MultiEd25519PublicKey, MultiEd25519Signature},
        secp256k1_ecdsa, secp256r1_ecdsa, PrivateKey, SigningKey, Uniform,
    };
    use aptos_types::{
        chain_id::ChainId,
        function_info::FunctionInfo,
        keyless::test_utils::get_sample_groth16_sig_and_pk,
        transaction::{
            authenticator::{AnySignature, SingleKeyAuthenticator},
            RawTransaction,
        },
    };
    use rand::thread_rng;

    #[test]
    fn test_matches_account_authenticator_address() {
        // 创建空 account authenticator。
        let account_authenticator = AccountAuthenticator::NoAccountAuthenticator;

        // 验证 authenticator 不匹配目标 address。
        let target_address = AccountAddress::random();
        verify_matches_account_auth_address(&account_authenticator, &target_address, false);

        // 创建 Ed25519 account authenticator。
        let raw_transaction = create_raw_transaction();
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = private_key.public_key();
        let signature = private_key.sign(&raw_transaction).unwrap();
        let account_authenticator = AccountAuthenticator::Ed25519 {
            public_key: public_key.clone(),
            signature: signature.clone(),
        };

        // 验证 authenticator 不匹配目标 address。
        verify_matches_account_auth_address(&account_authenticator, &target_address, false);

        // 创建 MultiEd25519 account authenticator。
        let multi_public_key = MultiEd25519PublicKey::new(vec![public_key], 1).unwrap();
        let multi_signature = MultiEd25519Signature::from(signature);
        let account_authenticator = AccountAuthenticator::MultiEd25519 {
            public_key: multi_public_key,
            signature: multi_signature,
        };

        // 验证 authenticator 不匹配目标 address。
        verify_matches_account_auth_address(&account_authenticator, &target_address, false);

        // 创建 Abstraction account authenticator，其中目标 address 作为 module address。
        let function_info = FunctionInfo::new(target_address, "".into(), "".into());
        let account_authenticator =
            AccountAuthenticator::abstraction(function_info, vec![], vec![]);

        // 验证 authenticator 匹配目标 address。
        verify_matches_account_auth_address(&account_authenticator, &target_address, true);
    }

    #[test]
    fn test_matches_any_public_key_address() {
        // 创建 Ed25519 public key。
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = AnyPublicKey::ed25519(private_key.public_key());

        // 验证 public key 不匹配目标 address。
        let target_address = AccountAddress::random();
        verify_matches_public_key_address(&public_key, &target_address, false);

        // 创建 Secp256k1Ecdsa public key。
        let private_key = secp256k1_ecdsa::PrivateKey::generate_for_testing();
        let public_key = AnyPublicKey::secp256k1_ecdsa(private_key.public_key());

        // 验证 public key 不匹配目标 address。
        verify_matches_public_key_address(&public_key, &target_address, false);

        // 创建 Secp256r1Ecdsa public key。
        let private_key = secp256r1_ecdsa::PrivateKey::generate_for_testing();
        let public_key = AnyPublicKey::secp256r1_ecdsa(private_key.public_key());

        // 验证 public key 不匹配目标 address。
        verify_matches_public_key_address(&public_key, &target_address, false);

        // 创建 Keyless public key。
        let (_, keyless_public_key) = get_sample_groth16_sig_and_pk();
        let public_key = AnyPublicKey::keyless(keyless_public_key.clone());

        // 验证 public key 不匹配目标 address。
        verify_matches_public_key_address(&public_key, &target_address, false);

        // 创建 FederatedKeyless public key，并将目标 address 作为 JWK address。
        let federated_keyless_public_key = aptos_types::keyless::FederatedKeylessPublicKey {
            jwk_addr: target_address,
            pk: keyless_public_key,
        };
        let public_key = AnyPublicKey::federated_keyless(federated_keyless_public_key);

        // 验证 public key 匹配目标 address。
        verify_matches_public_key_address(&public_key, &target_address, true);
    }

    #[test]
    fn test_matches_transaction_authenticator_address() {
        // 创建 Ed25519 transaction authenticator。
        let raw_transaction = create_raw_transaction();
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let signature = private_key.sign(&raw_transaction).unwrap();
        let signed_transaction = SignedTransaction::new(
            raw_transaction.clone(),
            private_key.public_key(),
            signature.clone(),
        );

        // 验证 authenticator 不匹配目标 address。
        let target_address = AccountAddress::random();
        verify_matches_transaction_auth_address(&signed_transaction, &target_address, false);

        // 创建 MultiEd25519 transaction authenticator。
        let multi_public_key =
            MultiEd25519PublicKey::new(vec![private_key.public_key()], 1).unwrap();
        let multi_signature = MultiEd25519Signature::from(signature);
        let signed_transaction = SignedTransaction::new_multisig(
            raw_transaction.clone(),
            multi_public_key,
            multi_signature,
        );

        // 验证 authenticator 不匹配目标 address。
        verify_matches_transaction_auth_address(&signed_transaction, &target_address, false);

        // 创建包含目标 secondary signer 的 multi-agent transaction authenticator。
        let signed_transaction = SignedTransaction::new_multi_agent(
            raw_transaction.clone(),
            AccountAuthenticator::NoAccountAuthenticator,
            vec![
                AccountAddress::random(),
                target_address,
                AccountAddress::random(),
            ],
            vec![AccountAuthenticator::NoAccountAuthenticator],
        );

        // 验证 authenticator 匹配目标 address。
        verify_matches_transaction_auth_address(&signed_transaction, &target_address, true);

        // 创建 fee payer transaction authenticator。
        let fee_payer_address = AccountAddress::random();
        let secondary_signer_address = AccountAddress::random();
        let signed_transaction = SignedTransaction::new_fee_payer(
            raw_transaction.clone(),
            AccountAuthenticator::NoAccountAuthenticator,
            vec![secondary_signer_address],
            vec![AccountAuthenticator::NoAccountAuthenticator],
            fee_payer_address,
            AccountAuthenticator::NoAccountAuthenticator,
        );

        // 验证 authenticator 匹配 fee payer 和 secondary signer addresses。
        for address in [&fee_payer_address, &secondary_signer_address] {
            verify_matches_transaction_auth_address(&signed_transaction, address, true);
        }

        // 验证 authenticator 不匹配目标 address。
        verify_matches_transaction_auth_address(&signed_transaction, &target_address, false);
    }

    #[test]
    fn test_matches_account_authenticator_public_key() {
        // 创建空 account authenticator。
        let account_authenticator = AccountAuthenticator::NoAccountAuthenticator;

        // 验证 authenticator 不匹配 public key。
        let private_key_1 = get_random_private_key();
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            false,
        );

        // 创建 abstraction account authenticator。
        let function_info = FunctionInfo::new(
            AccountAddress::random(),
            "test_module".to_string(),
            "test_function".to_string(),
        );
        let account_authenticator =
            AccountAuthenticator::abstraction(function_info, vec![], vec![]);

        // 验证 authenticator 不匹配 public key。
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            false,
        );

        // 使用 private key 创建 Ed25519 account authenticator。
        let account_authenticator = AccountAuthenticator::Ed25519 {
            public_key: private_key_1.public_key(),
            signature: private_key_1.sign(&create_raw_transaction()).unwrap(),
        };

        // 验证 authenticator 匹配预期 public key。
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(get_random_private_key().public_key()),
            false,
        );

        // 创建 MultiEd25519 account authenticator。
        let private_key_2 = get_random_private_key();
        let multi_public_key = MultiEd25519PublicKey::new(
            vec![private_key_1.public_key(), private_key_2.public_key()],
            1,
        )
        .unwrap();
        let multi_signature =
            MultiEd25519Signature::from(private_key_1.sign(&create_raw_transaction()).unwrap());
        let account_authenticator = AccountAuthenticator::MultiEd25519 {
            public_key: multi_public_key,
            signature: multi_signature,
        };

        // 验证 authenticator 匹配预期 public key。
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_2.public_key()),
            true,
        );
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(get_random_private_key().public_key()),
            false,
        );

        // 创建 SingleKey account authenticator。
        let account_authenticator = AccountAuthenticator::SingleKey {
            authenticator: SingleKeyAuthenticator::new(
                AnyPublicKey::Ed25519 {
                    public_key: private_key_1.public_key(),
                },
                AnySignature::Ed25519 {
                    signature: private_key_1.sign(&create_raw_transaction()).unwrap(),
                },
            ),
        };

        // 验证 authenticator 匹配预期 public key。
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_account_auth_public_key(
            &account_authenticator,
            &AnyPublicKey::ed25519(private_key_2.public_key()),
            false,
        );
    }

    #[test]
    fn test_matches_transaction_authenticator_public_key() {
        // 创建 Ed25519 transaction authenticator。
        let raw_transaction = create_raw_transaction();
        let private_key_1 = Ed25519PrivateKey::generate_for_testing();
        let signature = private_key_1.sign(&raw_transaction).unwrap();
        let signed_transaction = SignedTransaction::new(
            raw_transaction.clone(),
            private_key_1.public_key(),
            signature.clone(),
        );

        // 验证 authenticator 匹配预期 public key。
        let private_key_2 = get_random_private_key();
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_2.public_key()),
            false,
        );

        // 创建 MultiEd25519 transaction authenticator。
        let multi_public_key = MultiEd25519PublicKey::new(
            vec![private_key_1.public_key(), private_key_2.public_key()],
            1,
        )
        .unwrap();
        let multi_signature = MultiEd25519Signature::from(signature.clone());
        let signed_transaction = SignedTransaction::new_multisig(
            raw_transaction.clone(),
            multi_public_key,
            multi_signature,
        );

        // 验证 authenticator 匹配预期 public key。
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_2.public_key()),
            true,
        );
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(get_random_private_key().public_key()),
            false,
        );

        // 创建 multi-agent transaction authenticator。
        let signed_transaction = SignedTransaction::new_multi_agent(
            raw_transaction.clone(),
            AccountAuthenticator::Ed25519 {
                public_key: private_key_1.public_key(),
                signature: signature.clone(),
            },
            vec![],
            vec![AccountAuthenticator::Ed25519 {
                public_key: private_key_2.public_key(),
                signature: signature.clone(),
            }],
        );

        // 验证 authenticator 匹配预期 public key。
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_1.public_key()),
            true,
        );
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(private_key_2.public_key()),
            true,
        );
        verify_matches_transaction_auth_public_key(
            &signed_transaction,
            &AnyPublicKey::ed25519(get_random_private_key().public_key()),
            false,
        );
    }

    /// 创建并返回 raw transaction。
    fn create_raw_transaction() -> RawTransaction {
        RawTransaction::new(
            AccountAddress::random(),
            0,
            TransactionPayload::Script(Script::new(vec![], vec![], vec![])),
            0,
            0,
            0,
            ChainId::new(10),
        )
    }

    /// 生成并返回随机 Ed25519 private key。
    fn get_random_private_key() -> Ed25519PrivateKey {
        Ed25519PrivateKey::generate(&mut thread_rng())
    }

    /// 验证给定 account authenticator 是否包含预期 address。
    fn verify_matches_account_auth_address(
        account_authenticator: &AccountAuthenticator,
        address: &AccountAddress,
        matches: bool,
    ) {
        let result = matches_account_authenticator_address(account_authenticator, address);
        assert_eq!(matches, result);
    }

    /// 验证给定 account authenticator 是否包含预期 public key。
    fn verify_matches_account_auth_public_key(
        account_authenticator: &AccountAuthenticator,
        any_public_key: &AnyPublicKey,
        matches: bool,
    ) {
        let result =
            matches_account_authenticator_public_key(account_authenticator, any_public_key);
        assert_eq!(matches, result);
    }

    /// 验证给定 public key 是否包含目标 address。
    fn verify_matches_public_key_address(
        any_public_key: &AnyPublicKey,
        address: &AccountAddress,
        matches: bool,
    ) {
        let result = matches_any_public_key_address(any_public_key, address);
        assert_eq!(matches, result);
    }

    /// 验证给定 transaction authenticator 是否包含预期 address。
    fn verify_matches_transaction_auth_address(
        signed_transaction: &SignedTransaction,
        address: &AccountAddress,
        matches: bool,
    ) {
        let result = matches_transaction_authenticator_address(signed_transaction, address);
        assert_eq!(matches, result);
    }

    /// 验证给定 transaction authenticator 是否包含预期 public key。
    fn verify_matches_transaction_auth_public_key(
        signed_transaction: &SignedTransaction,
        any_public_key: &AnyPublicKey,
        matches: bool,
    ) {
        let result =
            matches_transaction_authenticator_public_key(signed_transaction, any_public_key);
        assert_eq!(matches, result);
    }
}
