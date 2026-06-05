// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_core_types::account_address::AccountAddress;

/// 表示单调递增计数器使用的交易索引上下文。
#[derive(Debug, Clone, Copy)]
pub enum TransactionIndexKind {
    /// 实际区块或 chunk 执行（PersistedAuxiliaryInfo::V1）。
    /// 计数器中的保留字节为 0。
    BlockExecution { transaction_index: u32 },
    /// 验证或模拟执行（PersistedAuxiliaryInfo::TimestampNotYetAssignedV1）。
    /// 计数器中的保留字节为 1。
    ValidationOrSimulation { transaction_index: u32 },
    /// 不可用（PersistedAuxiliaryInfo::None）。
    /// 调用单调递增计数器 native 函数会以 ETRANSACTION_INDEX_NOT_AVAILABLE 中止。
    NotAvailable,
}

#[derive(Debug)]
/// 传给用户交易执行上下文 native/API 的交易元数据。
pub struct UserTransactionContext {
    sender: AccountAddress,
    secondary_signers: Vec<AccountAddress>,
    gas_payer: AccountAddress,
    max_gas_amount: u64,
    gas_unit_price: u64,
    chain_id: u8,
    entry_function_payload: Option<EntryFunctionPayload>,
    multisig_payload: Option<MultisigPayload>,
    /// 单调递增计数器使用的交易索引上下文。
    transaction_index_kind: TransactionIndexKind,
    is_encrypted_txn: bool,
}

impl UserTransactionContext {
    pub fn new(
        sender: AccountAddress,
        secondary_signers: Vec<AccountAddress>,
        gas_payer: AccountAddress,
        max_gas_amount: u64,
        gas_unit_price: u64,
        chain_id: u8,
        entry_function_payload: Option<EntryFunctionPayload>,
        multisig_payload: Option<MultisigPayload>,
        transaction_index_kind: TransactionIndexKind,
        is_encrypted_txn: bool,
    ) -> Self {
        Self {
            sender,
            secondary_signers,
            gas_payer,
            max_gas_amount,
            gas_unit_price,
            chain_id,
            entry_function_payload,
            multisig_payload,
            transaction_index_kind,
            is_encrypted_txn,
        }
    }

    pub fn sender(&self) -> AccountAddress {
        self.sender
    }

    pub fn secondary_signers(&self) -> Vec<AccountAddress> {
        self.secondary_signers.clone()
    }

    pub fn gas_payer(&self) -> AccountAddress {
        self.gas_payer
    }

    pub fn max_gas_amount(&self) -> u64 {
        self.max_gas_amount
    }

    pub fn gas_unit_price(&self) -> u64 {
        self.gas_unit_price
    }

    pub fn chain_id(&self) -> u8 {
        self.chain_id
    }

    pub fn entry_function_payload(&self) -> Option<EntryFunctionPayload> {
        self.entry_function_payload.clone()
    }

    pub fn multisig_payload(&self) -> Option<MultisigPayload> {
        self.multisig_payload.clone()
    }

    pub fn transaction_index_kind(&self) -> TransactionIndexKind {
        self.transaction_index_kind
    }

    pub fn is_encrypted_txn(&self) -> bool {
        self.is_encrypted_txn
    }
}

#[derive(Debug, Clone)]
/// 用户交易入口函数载荷的轻量上下文表示。
pub struct EntryFunctionPayload {
    pub account_address: AccountAddress,
    pub module_name: String,
    pub function_name: String,
    pub ty_arg_names: Vec<String>,
    pub args: Vec<Vec<u8>>,
}
impl EntryFunctionPayload {
    pub fn new(
        account_address: AccountAddress,
        module_name: String,
        function_name: String,
        ty_arg_names: Vec<String>,
        args: Vec<Vec<u8>>,
    ) -> Self {
        Self {
            account_address,
            module_name,
            function_name,
            ty_arg_names,
            args,
        }
    }
}

#[derive(Debug, Clone)]
/// 多签载荷的轻量上下文表示。
pub struct MultisigPayload {
    pub multisig_address: AccountAddress,
    pub entry_function_payload: Option<EntryFunctionPayload>,
}
impl MultisigPayload {
    pub fn new(
        multisig_address: AccountAddress,
        entry_function_payload: Option<EntryFunctionPayload>,
    ) -> Self {
        Self {
            multisig_address,
            entry_function_payload,
        }
    }
}
