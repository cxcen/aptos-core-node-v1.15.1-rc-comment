// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_metadata::TransactionMetadata;
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use aptos_types::{
    block_metadata::BlockMetadata, block_metadata_ext::BlockMetadataExt,
    transaction::ReplayProtector, validator_txn::ValidatorTransaction,
};
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

#[derive(BCSCryptoHash, Clone, CryptoHasher, Deserialize, Serialize)]
pub enum SessionId {
    Txn {
        sender: AccountAddress,
        sequence_number: u64,
        script_hash: Vec<u8>,
    },
    BlockMeta {
        // 区块 id。
        id: HashValue,
    },
    Genesis {
        // 标识本次 genesis 构建的 id。
        id: HashValue,
    },
    Prologue {
        sender: AccountAddress,
        sequence_number: u64,
        script_hash: Vec<u8>,
    },
    Epilogue {
        sender: AccountAddress,
        sequence_number: u64,
        script_hash: Vec<u8>,
    },
    // 非交易执行使用的占位 id，其输出不会提交。
    Void,
    RunOnAbort {
        sender: AccountAddress,
        sequence_number: u64,
        script_hash: Vec<u8>,
    },
    BlockMetaExt {
        // 区块 id。
        id: HashValue,
    },
    ValidatorTxn {
        script_hash: Vec<u8>,
    },
    OrderlessTxn {
        sender: AccountAddress,
        nonce: u64,
        expiration_time: u64,
        script_hash: Vec<u8>,
    },
    OrderlessTxnProlouge {
        sender: AccountAddress,
        nonce: u64,
        expiration_time: u64,
        script_hash: Vec<u8>,
    },
    OrderlessTxnEpilogue {
        sender: AccountAddress,
        nonce: u64,
        expiration_time: u64,
        script_hash: Vec<u8>,
    },
    OrderlessRunOnAbort {
        sender: AccountAddress,
        nonce: u64,
        expiration_time: u64,
        script_hash: Vec<u8>,
    },
    BlockEpilogue {
        // 区块 id。
        id: HashValue,
    },
}

impl SessionId {
    pub fn txn_hash(&self) -> [u8; 32] {
        self.as_uuid()
            .to_vec()
            .try_into()
            .expect("HashValue should convert to [u8; 32]")
    }

    pub fn txn_meta(txn_metadata: &TransactionMetadata) -> Self {
        match txn_metadata.replay_protector() {
            ReplayProtector::SequenceNumber(sequence_number) => Self::Txn {
                sender: txn_metadata.sender,
                sequence_number,
                script_hash: txn_metadata.script_hash.clone(),
            },
            ReplayProtector::Nonce(nonce) => Self::OrderlessTxn {
                sender: txn_metadata.sender,
                nonce,
                expiration_time: txn_metadata.expiration_timestamp_secs,
                script_hash: txn_metadata.script_hash.clone(),
            },
        }
    }

    pub fn genesis(id: HashValue) -> Self {
        Self::Genesis { id }
    }

    pub fn block_meta(block_meta: &BlockMetadata) -> Self {
        Self::BlockMeta {
            id: block_meta.id(),
        }
    }

    pub fn block_meta_ext(block_meta_ext: &BlockMetadataExt) -> Self {
        Self::BlockMetaExt {
            id: block_meta_ext.id(),
        }
    }

    pub fn block_epilogue(id: HashValue) -> Self {
        Self::BlockEpilogue { id }
    }

    pub fn prologue_meta(txn_metadata: &TransactionMetadata) -> Self {
        match txn_metadata.replay_protector() {
            ReplayProtector::SequenceNumber(sequence_number) => Self::Prologue {
                sender: txn_metadata.sender,
                sequence_number,
                script_hash: txn_metadata.script_hash.clone(),
            },
            ReplayProtector::Nonce(nonce) => Self::OrderlessTxnProlouge {
                sender: txn_metadata.sender,
                nonce,
                expiration_time: txn_metadata.expiration_timestamp_secs,
                script_hash: txn_metadata.script_hash.clone(),
            },
        }
    }

    pub fn run_on_abort(txn_metadata: &TransactionMetadata) -> Self {
        match txn_metadata.replay_protector() {
            ReplayProtector::SequenceNumber(sequence_number) => Self::RunOnAbort {
                sender: txn_metadata.sender,
                sequence_number,
                script_hash: txn_metadata.script_hash.clone(),
            },
            ReplayProtector::Nonce(nonce) => Self::OrderlessRunOnAbort {
                sender: txn_metadata.sender,
                nonce,
                expiration_time: txn_metadata.expiration_timestamp_secs,
                script_hash: txn_metadata.script_hash.clone(),
            },
        }
    }

    pub fn epilogue_meta(txn_metadata: &TransactionMetadata) -> Self {
        match txn_metadata.replay_protector() {
            ReplayProtector::SequenceNumber(sequence_number) => Self::Epilogue {
                sender: txn_metadata.sender,
                sequence_number,
                script_hash: txn_metadata.script_hash.clone(),
            },
            ReplayProtector::Nonce(nonce) => Self::OrderlessTxnEpilogue {
                sender: txn_metadata.sender,
                nonce,
                expiration_time: txn_metadata.expiration_timestamp_secs,
                script_hash: txn_metadata.script_hash.clone(),
            },
        }
    }

    pub fn void() -> Self {
        Self::Void
    }

    pub fn validator_txn(txn: &ValidatorTransaction) -> Self {
        Self::ValidatorTxn {
            script_hash: txn.hash().to_vec(),
        }
    }

    pub fn as_uuid(&self) -> HashValue {
        self.hash()
    }

    pub(crate) fn into_script_hash(self) -> Vec<u8> {
        match self {
            Self::Txn { script_hash, .. }
            | Self::Prologue { script_hash, .. }
            | Self::Epilogue { script_hash, .. }
            | Self::RunOnAbort { script_hash, .. }
            | Self::ValidatorTxn { script_hash }
            | Self::OrderlessTxn { script_hash, .. }
            | Self::OrderlessTxnProlouge { script_hash, .. }
            | Self::OrderlessTxnEpilogue { script_hash, .. }
            | Self::OrderlessRunOnAbort { script_hash, .. } => script_hash,
            Self::BlockMeta { id: _ }
            | Self::Genesis { id: _ }
            | Self::Void
            | Self::BlockEpilogue { id: _ }
            | Self::BlockMetaExt { id: _ } => vec![],
        }
    }

    // 供 `monotonically_increasing_number` native function 使用；每次调用都会生成递增值。
    // monotonically_increasing_number（128 bits）= 0（8 bits，预留）||
    // timestamp（64 bits）|| transaction_index_inside_block（32 bits）||
    // session_counter_inside_transaction（8 bits）|| local_counter_inside_session（16 bits）。
    // 本函数提供 `session_counter_inside_transaction`。这些 session 按交易执行时创建顺序递增，
    // 例如 Prologue < Txn < RunOnAbort < Epilogue；新增 session 类型时必须按实际创建顺序分配编号。
    pub(crate) fn session_counter(&self) -> u8 {
        match self {
            Self::Genesis { .. } => 0,

            // 仅模拟使用，输出不会提交，因此编号只需保持不冲突。
            Self::Void => 5,

            // BlockMetadata 和 BlockMetaData transaction 没有子 session，编号只需保持不冲突。
            Self::BlockMeta { .. } => 10,
            Self::BlockMetaExt { .. } => 15,

            // Validator transaction 没有子 session，编号只需保持不冲突。
            Self::ValidatorTxn { .. } => 20,

            // 必须保持顺序：Prologue < Txn < RunOnAbort < Epilogue。
            Self::Prologue { .. } => 25,
            Self::OrderlessTxnProlouge { .. } => 30,

            Self::Txn { .. } => 35,
            Self::OrderlessTxn { .. } => 40,

            // RunOnAbort 在 epilogue 之前运行，因此编号必须小于 epilogue。
            Self::RunOnAbort { .. } => 45,
            Self::OrderlessRunOnAbort { .. } => 50,

            Self::Epilogue { .. } => 55,
            Self::OrderlessTxnEpilogue { .. } => 60,

            Self::BlockEpilogue { .. } => 65,
        }
    }
}
