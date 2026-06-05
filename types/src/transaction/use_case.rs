// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction::{
    signature_verified_transaction::SignatureVerifiedTransaction, SignedTransaction, Transaction,
    TransactionExecutableRef, TransactionPayload,
};
use move_core_types::account_address::AccountAddress;

#[derive(Clone, Eq, Hash, PartialEq)]
/// 交易按用途分类后的 key。
///
/// 平台地址下的入口函数归为 `Platform`，普通合约入口函数按合约地址聚合，无法解析为入口函数的
/// 载荷归为 `Others`。
pub enum UseCaseKey {
    Platform,
    ContractAddress(AccountAddress),
    // ModuleBundle（已废弃）、脚本、多签以及无法解析为入口函数的载荷。
    Others,
}

impl std::fmt::Debug for UseCaseKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        use UseCaseKey::*;

        match self {
            Platform => write!(f, "PP"),
            ContractAddress(addr) => write!(f, "c{}", hex::encode_upper(&addr[29..])),
            Others => write!(f, "OO"),
        }
    }
}

fn parse_use_case(payload: &TransactionPayload) -> UseCaseKey {
    use TransactionPayload::*;
    use UseCaseKey::*;

    let maybe_entry_func = match payload {
        Script(_) | ModuleBundle(_) | Multisig(_) => None,
        EntryFunction(entry_fun) => Some(entry_fun),
        v2 @ Payload(_) => {
            if let Ok(TransactionExecutableRef::EntryFunction(entry_fun)) = v2.executable_ref() {
                Some(entry_fun)
            } else {
                None
            }
        },
        EncryptedPayload(encrypted_payload) => {
            if let Ok(TransactionExecutableRef::EntryFunction(entry_fun)) =
                encrypted_payload.executable_ref()
            {
                Some(entry_fun)
            } else {
                None
            }
        },
    };

    match maybe_entry_func {
        Some(entry_func) => {
            let module_id = entry_func.module();
            if module_id.address().is_special() {
                Platform
            } else {
                ContractAddress(*module_id.address())
            }
        },
        None => Others,
    }
}

/// 可解析发送方和用途分类的交易抽象。
pub trait UseCaseAwareTransaction {
    fn parse_sender(&self) -> AccountAddress;

    fn parse_use_case(&self) -> UseCaseKey;
}

impl UseCaseAwareTransaction for SignedTransaction {
    fn parse_sender(&self) -> AccountAddress {
        self.sender()
    }

    fn parse_use_case(&self) -> UseCaseKey {
        parse_use_case(self.payload())
    }
}

impl UseCaseAwareTransaction for SignatureVerifiedTransaction {
    fn parse_sender(&self) -> AccountAddress {
        self.sender()
            .expect("Expected a sender on SignatureVerifiedTransaction but received None")
    }

    fn parse_use_case(&self) -> UseCaseKey {
        let payload: Option<&TransactionPayload> = match self {
            SignatureVerifiedTransaction::Valid(txn) => match txn {
                Transaction::UserTransaction(signed_txn) => Some(signed_txn.payload()),
                Transaction::GenesisTransaction(_)
                | Transaction::BlockMetadata(_)
                | Transaction::StateCheckpoint(_)
                | Transaction::ValidatorTransaction(_)
                | Transaction::BlockMetadataExt(_)
                | Transaction::BlockEpilogue(_) => None,
            },
            // TODO: shuffle 阶段理论上不希望包含无效交易，但仍需复核这里的逻辑。
            SignatureVerifiedTransaction::Invalid(_) => None,
        };

        let payload =
            payload.expect("No payload found for SignatureVerifiedTransaction in parse_use_case");

        parse_use_case(payload)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        block_metadata::BlockMetadata,
        transaction::{
            ChainId, EntryFunction, Multisig, MultisigTransactionPayload, RawTransaction, Script,
            TransactionExecutable, TransactionExtraConfig, TransactionPayloadInner,
        },
    };
    use aptos_crypto::{
        ed25519::{Ed25519PrivateKey, Ed25519PublicKey},
        HashValue, PrivateKey, SigningKey, Uniform,
    };
    use move_core_types::{identifier::Identifier, language_storage::ModuleId};
    use std::str::FromStr;

    fn create_test_keys() -> (Ed25519PrivateKey, Ed25519PublicKey) {
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = private_key.public_key();
        (private_key, public_key)
    }

    #[test]
    fn test_entry_function_use_case() {
        let (private_key, public_key) = create_test_keys();
        let sender = AccountAddress::from_str("0x1").unwrap();

        // 测试平台入口函数。
        let platform_module = ModuleId::new(
            AccountAddress::from_str("0x1").unwrap(),
            Identifier::new("test").unwrap(),
        );
        let entry_function = EntryFunction::new(
            platform_module,
            Identifier::new("test_function").unwrap(),
            vec![],
            vec![],
        );
        let raw_txn = RawTransaction::new(
            sender,
            1,
            TransactionPayload::EntryFunction(entry_function),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key.clone(), signature);
        assert!(matches!(signed_txn.parse_use_case(), UseCaseKey::Platform));

        // 测试合约入口函数。
        let contract_module = ModuleId::new(
            AccountAddress::from_str("0x123").unwrap(),
            Identifier::new("test").unwrap(),
        );
        let entry_function = EntryFunction::new(
            contract_module,
            Identifier::new("test_function").unwrap(),
            vec![],
            vec![],
        );
        let raw_txn = RawTransaction::new(
            sender,
            2,
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable: TransactionExecutable::EntryFunction(entry_function),
                extra_config: TransactionExtraConfig::V1 {
                    replay_protection_nonce: Some(2),
                    multisig_address: None,
                },
            }),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key, signature);
        match signed_txn.parse_use_case() {
            UseCaseKey::ContractAddress(addr) => {
                assert_eq!(addr, AccountAddress::from_str("0x123").unwrap())
            },
            _ => panic!("Expected ContractAddress use case"),
        }
    }

    #[test]
    fn test_script_use_case() {
        let (private_key, public_key) = create_test_keys();
        let sender = AccountAddress::from_str("0x1").unwrap();

        let script = Script::new(vec![1, 2, 3], vec![], vec![]);
        let raw_txn = RawTransaction::new(
            sender,
            1,
            TransactionPayload::Script(script),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key, signature);
        assert!(matches!(signed_txn.parse_use_case(), UseCaseKey::Others));
    }

    #[test]
    fn test_multisig_use_case() {
        let (private_key, public_key) = create_test_keys();
        let sender = AccountAddress::from_str("0x1").unwrap();

        let multisig_payload = TransactionPayload::Multisig(Multisig {
            multisig_address: AccountAddress::from_str("0x4").unwrap(),
            transaction_payload: Some(MultisigTransactionPayload::EntryFunction(
                EntryFunction::new(
                    ModuleId::new(
                        AccountAddress::from_str("0x1").unwrap(),
                        Identifier::new("test").unwrap(),
                    ),
                    Identifier::new("multisig_function").unwrap(),
                    vec![],
                    vec![],
                ),
            )),
        });
        let raw_txn = RawTransaction::new(
            sender,
            1,
            multisig_payload,
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key.clone(), signature);
        assert!(matches!(signed_txn.parse_use_case(), UseCaseKey::Others));

        // 测试合约入口函数。
        let contract_module = ModuleId::new(
            AccountAddress::from_str("0x123").unwrap(),
            Identifier::new("test").unwrap(),
        );
        let entry_function = EntryFunction::new(
            contract_module,
            Identifier::new("test_function").unwrap(),
            vec![],
            vec![],
        );
        let raw_txn = RawTransaction::new(
            sender,
            2,
            TransactionPayload::Payload(TransactionPayloadInner::V1 {
                executable: TransactionExecutable::EntryFunction(entry_function),
                extra_config: TransactionExtraConfig::V1 {
                    replay_protection_nonce: Some(2),
                    multisig_address: Some(AccountAddress::from_str("0x4").unwrap()),
                },
            }),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key, signature);
        match signed_txn.parse_use_case() {
            UseCaseKey::ContractAddress(addr) => {
                assert_eq!(addr, AccountAddress::from_str("0x123").unwrap())
            },
            _ => panic!("Expected ContractAddress use case"),
        }
    }

    #[test]
    fn test_signature_verified_transaction_use_case() {
        let (private_key, public_key) = create_test_keys();
        let sender = AccountAddress::from_str("0x1").unwrap();

        // 测试平台入口函数。
        let platform_module = ModuleId::new(
            AccountAddress::from_str("0x1").unwrap(),
            Identifier::new("test").unwrap(),
        );
        let entry_function = EntryFunction::new(
            platform_module,
            Identifier::new("test_function").unwrap(),
            vec![],
            vec![],
        );
        let raw_txn = RawTransaction::new(
            sender,
            1,
            TransactionPayload::EntryFunction(entry_function),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key.clone(), signature);
        let verified_txn =
            SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(signed_txn));
        assert!(matches!(
            verified_txn.parse_use_case(),
            UseCaseKey::Platform
        ));

        // 测试脚本交易。
        let script = Script::new(vec![1, 2, 3], vec![], vec![]);
        let raw_txn = RawTransaction::new(
            sender,
            2,
            TransactionPayload::Script(script),
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn.clone(), public_key.clone(), signature);
        let verified_txn =
            SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(signed_txn));
        assert!(matches!(verified_txn.parse_use_case(), UseCaseKey::Others));

        // 测试多签交易。
        let multisig_payload = TransactionPayload::Multisig(Multisig {
            multisig_address: AccountAddress::from_str("0x4").unwrap(),
            transaction_payload: Some(MultisigTransactionPayload::EntryFunction(
                EntryFunction::new(
                    ModuleId::new(
                        AccountAddress::from_str("0x1").unwrap(),
                        Identifier::new("test").unwrap(),
                    ),
                    Identifier::new("multisig_function").unwrap(),
                    vec![],
                    vec![],
                ),
            )),
        });
        let raw_txn = RawTransaction::new(
            sender,
            3,
            multisig_payload,
            1000,
            0,
            u64::MAX,
            ChainId::test(),
        );
        let signature = private_key.sign(&raw_txn).unwrap();
        let signed_txn = SignedTransaction::new(raw_txn, public_key, signature);
        let verified_txn =
            SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(signed_txn));
        assert!(matches!(verified_txn.parse_use_case(), UseCaseKey::Others));
    }

    #[test]
    #[should_panic(
        expected = "No payload found for SignatureVerifiedTransaction in parse_use_case"
    )]
    fn test_invalid_signature_verified_transaction() {
        let verified_txn =
            SignatureVerifiedTransaction::Invalid(Transaction::BlockMetadata(BlockMetadata::new(
                HashValue::zero(),
                1,
                1,
                AccountAddress::from_str("0x1").unwrap(),
                vec![],
                vec![],
                u64::MAX,
            )));
        verified_txn.parse_use_case();
    }
}
