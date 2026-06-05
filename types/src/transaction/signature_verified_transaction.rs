// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    contract_event::ContractEvent,
    state_store::state_key::StateKey,
    timestamp::TimestampResource,
    transaction::{
        BlockEndInfo, BlockExecutableTransaction, FeeDistribution, SignedTransaction,
        TBlockEndInfoExt, Transaction,
    },
    write_set::WriteOp,
};
use aptos_crypto::HashValue;
use move_core_types::{account_address::AccountAddress, language_storage::StructTag};
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

/// 标记交易签名静态检查结果的执行输入包装。
///
/// `Valid` 表示用户交易已经通过 `SignedTransaction::verify_signature`，系统交易
/// （如区块元数据、状态检查点和区块尾声）在进入此包装时也被视为有效。`Invalid`
/// 只保留签名验证失败的用户交易，用于让上层流水线携带原始交易并在后续阶段按无效输入处理。
/// 这个类型本身不重新证明交易可执行，调用方仍需遵守 VM prologue、replay protection
/// 和链上认证规则。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum SignatureVerifiedTransaction {
    Valid(Transaction),
    Invalid(Transaction),
}

impl PartialEq for SignatureVerifiedTransaction {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (
                SignatureVerifiedTransaction::Invalid(a),
                SignatureVerifiedTransaction::Invalid(b),
            ) => a.eq(b),
            (SignatureVerifiedTransaction::Valid(a), SignatureVerifiedTransaction::Valid(b)) => {
                a.eq(b)
            },
            _ => {
                panic!("Unexpected equality check on {:?} and {:?}", self, other)
            },
        }
    }
}

impl Eq for SignatureVerifiedTransaction {}

impl SignatureVerifiedTransaction {
    /// 取出内部交易，不区分签名验证结果。
    ///
    /// 调用方若需要只处理有效交易，应先使用 `is_valid` 或 `expect_valid`，否则可能把
    /// `Invalid` 用户交易继续传给不接受未验证输入的路径。
    pub fn into_inner(self) -> Transaction {
        match self {
            SignatureVerifiedTransaction::Valid(txn) => txn,
            SignatureVerifiedTransaction::Invalid(txn) => txn,
        }
    }

    /// 借用内部交易，不区分签名验证结果。
    pub fn borrow_into_inner(&self) -> &Transaction {
        match self {
            SignatureVerifiedTransaction::Valid(txn) => txn,
            SignatureVerifiedTransaction::Invalid(txn) => txn,
        }
    }

    /// 返回该包装是否代表签名检查已通过的交易。
    pub fn is_valid(&self) -> bool {
        match self {
            SignatureVerifiedTransaction::Valid(_) => true,
            SignatureVerifiedTransaction::Invalid(_) => false,
        }
    }

    /// 仅在有效用户交易上返回 sender。
    ///
    /// 系统交易没有用户 sender；无效用户交易也返回 `None`，避免未验证 sender 被误用于
    /// 调度、计费或权限判断。
    pub fn sender(&self) -> Option<AccountAddress> {
        match self {
            SignatureVerifiedTransaction::Valid(txn) => match txn {
                Transaction::UserTransaction(txn) => Some(txn.sender()),
                _ => None,
            },
            SignatureVerifiedTransaction::Invalid(_) => None,
        }
    }

    /// 返回提交哈希，哈希计算不因为 `Valid`/`Invalid` 包装而变化。
    pub fn hash(&self) -> HashValue {
        match self {
            SignatureVerifiedTransaction::Valid(txn) => txn.committed_hash(),
            SignatureVerifiedTransaction::Invalid(txn) => txn.committed_hash(),
        }
    }

    /// 取得有效交易引用；若包装为 `Invalid` 则 panic。
    ///
    /// 这个方法适用于已经由调用方建立“只可能是有效交易”的内部不变量的路径。
    pub fn expect_valid(&self) -> &Transaction {
        match self {
            SignatureVerifiedTransaction::Valid(txn) => txn,
            SignatureVerifiedTransaction::Invalid(_) => panic!("Expected valid transaction"),
        }
    }
}

impl BlockExecutableTransaction for SignatureVerifiedTransaction {
    type Event = ContractEvent;
    type Key = StateKey;
    type Tag = StructTag;
    type Value = WriteOp;

    fn user_txn_bytes_len(&self) -> usize {
        match self {
            SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(txn)) => {
                txn.txn_bytes_len()
            },
            _ => 0,
        }
    }

    fn try_as_signed_user_txn(&self) -> Option<&SignedTransaction> {
        match self {
            SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(txn)) => Some(txn),
            _ => None,
        }
    }

    fn state_checkpoint(block_id: HashValue) -> Self {
        Transaction::StateCheckpoint(block_id).into()
    }

    fn block_epilogue_v0(block_id: HashValue, block_end_info: BlockEndInfo) -> Self {
        Transaction::block_epilogue_v0(block_id, block_end_info).into()
    }

    fn block_epilogue_v1(
        block_id: HashValue,
        block_end_info: TBlockEndInfoExt<Self::Key>,
        fee_distribution: FeeDistribution,
    ) -> Self {
        Transaction::block_epilogue_v1(block_id, block_end_info, fee_distribution).into()
    }

    fn pre_write_values(&self) -> Vec<(Self::Key, Self::Value)> {
        let timestamp = match self {
            SignatureVerifiedTransaction::Valid(Transaction::BlockMetadataExt(metadata_txn)) => {
                Some(metadata_txn.timestamp_usecs())
            },
            SignatureVerifiedTransaction::Valid(Transaction::BlockMetadata(metadata_txn)) => {
                Some(metadata_txn.timestamp_usecs())
            },
            _ => None,
        };

        match timestamp {
            Some(ts) => {
                // 使用强类型 `StateKey` 构造，避免通过字符串解析状态路径。
                // 这里的 unwrap 是安全的：`TimestampResource` 是合法的 `MoveResource`，
                // 且 `u64` 的 BCS 序列化不会失败。
                let state_key = StateKey::resource_typed::<TimestampResource>(&AccountAddress::ONE)
                    .expect("TimestampResource is a valid MoveResource");
                let value = WriteOp::legacy_modification(
                    bcs::to_bytes(&ts)
                        .expect("u64 BCS serialization cannot fail")
                        .into(),
                );
                vec![(state_key, value)]
            },
            None => vec![],
        }
    }
}

impl From<Transaction> for SignatureVerifiedTransaction {
    fn from(txn: Transaction) -> Self {
        match txn {
            Transaction::UserTransaction(txn) => match txn.verify_signature() {
                Ok(_) => SignatureVerifiedTransaction::Valid(Transaction::UserTransaction(txn)),
                Err(_) => SignatureVerifiedTransaction::Invalid(Transaction::UserTransaction(txn)),
            },
            _ => SignatureVerifiedTransaction::Valid(txn),
        }
    }
}

/// 将一个区块内的交易转换为签名验证结果包装。
///
/// 用户交易会在转换时执行签名检查；非用户交易按系统交易处理并标记为 `Valid`。
pub fn into_signature_verified_block(txns: Vec<Transaction>) -> Vec<SignatureVerifiedTransaction> {
    txns.into_iter().map(|t| t.into()).collect()
}

/// 为执行器抽象“可提供原始交易引用”的输入来源。
///
/// 对 `SignatureVerifiedTransaction`，无效交易不会暴露内部引用，防止调用方绕过 verified
/// wrapper 的信任边界。
pub trait TransactionProvider: Debug {
    fn get_transaction(&self) -> Option<&Transaction>;
}

impl TransactionProvider for SignatureVerifiedTransaction {
    fn get_transaction(&self) -> Option<&Transaction> {
        if self.is_valid() {
            Some(self.expect_valid())
        } else {
            None
        }
    }
}

impl TransactionProvider for Transaction {
    fn get_transaction(&self) -> Option<&Transaction> {
        Some(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::block_metadata::BlockMetadata;
    use aptos_crypto::HashValue;

    #[test]
    fn test_pre_write_values_for_block_metadata() {
        let timestamp_usecs = 1234567890u64;
        let block_metadata = BlockMetadata::new(
            HashValue::zero(),
            1, // epoch
            1, // round
            AccountAddress::ONE,
            vec![], // previous_block_votes_bitvec
            vec![], // failed_proposer_indices
            timestamp_usecs,
        );

        let txn = SignatureVerifiedTransaction::Valid(Transaction::BlockMetadata(block_metadata));
        let pre_write_values = txn.pre_write_values();

        // 区块元数据交易应产生且只产生一个 timestamp 预写入项。
        assert_eq!(pre_write_values.len(), 1);

        let (state_key, write_op) = &pre_write_values[0];

        // 预写入的状态键必须指向 timestamp 资源。
        let expected_state_key =
            StateKey::resource_typed::<TimestampResource>(&AccountAddress::ONE)
                .expect("TimestampResource is a valid MoveResource");
        assert_eq!(state_key, &expected_state_key);

        // 预写入的值必须是 timestamp 的 BCS 序列化结果。
        let expected_value = bcs::to_bytes(&timestamp_usecs).unwrap();
        assert_eq!(write_op.bytes(), Some(&expected_value.into()));
    }

    #[test]
    fn test_pre_write_values_for_user_transaction_returns_empty() {
        // 非区块元数据交易不需要 timestamp 预写入。
        let state_checkpoint_txn =
            SignatureVerifiedTransaction::Valid(Transaction::StateCheckpoint(HashValue::zero()));
        assert!(state_checkpoint_txn.pre_write_values().is_empty());
    }
}
