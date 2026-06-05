// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{TransactionExecutable, TransactionExecutableRef};
use crate::transaction::{user_transaction_context::MultisigPayload, EntryFunction, Script};
use move_core_types::{account_address::AccountAddress, vm_status::VMStatus};
use serde::{Deserialize, Serialize};

/// 多签交易，允许多签账户所有者以该多签账户身份执行已预先批准的交易。
///
/// `transaction_payload` 可以为空，表示要执行的载荷已存放在链上；这里仅携带多签账户地址。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct Multisig {
    pub multisig_address: AccountAddress,

    // 若交易载荷已存储在链上，则这里可以不携带。
    pub transaction_payload: Option<MultisigTransactionPayload>,
}

/// 多签交易载荷类型，支持入口函数和脚本。
///
/// 验证已批准载荷、签名阈值以及链上多签状态不是此类型的职责；这里仅描述要执行的载荷。
#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub enum MultisigTransactionPayload {
    EntryFunction(EntryFunction),
    Script(Script),
}

impl Multisig {
    pub fn as_multisig_payload(&self) -> MultisigPayload {
        MultisigPayload {
            multisig_address: self.multisig_address,
            entry_function_payload: self.transaction_payload.as_ref().and_then(|inner_payload| {
                match inner_payload {
                    MultisigTransactionPayload::EntryFunction(entry) => {
                        Some(entry.as_entry_function_payload())
                    },
                    MultisigTransactionPayload::Script(_) => None,
                }
            }),
        }
    }

    pub fn as_transaction_executable(&self) -> TransactionExecutable {
        match &self.transaction_payload {
            Some(MultisigTransactionPayload::EntryFunction(entry)) => {
                TransactionExecutable::EntryFunction(entry.clone())
            },
            Some(MultisigTransactionPayload::Script(script)) => {
                TransactionExecutable::Script(script.clone())
            },
            None => TransactionExecutable::Empty,
        }
    }

    pub fn as_transaction_executable_ref(&self) -> TransactionExecutableRef<'_> {
        match &self.transaction_payload {
            Some(MultisigTransactionPayload::EntryFunction(entry)) => {
                TransactionExecutableRef::EntryFunction(entry)
            },
            Some(MultisigTransactionPayload::Script(script)) => {
                TransactionExecutableRef::Script(script)
            },
            None => TransactionExecutableRef::Empty,
        }
    }
}

/// 多签执行失败信息。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExecutionError {
    // 发生错误的模块位置。
    pub abort_location: String,
    pub error_type: String,
    // 用于说明具体错误的详细错误码。
    pub error_code: u64,
}

impl TryFrom<VMStatus> for ExecutionError {
    type Error = anyhow::Error;

    fn try_from(status: VMStatus) -> anyhow::Result<ExecutionError> {
        match status {
            VMStatus::Error {
                status_code: error, ..
            } => Ok(ExecutionError {
                error_type: String::from("VMError"),
                abort_location: String::from(""),
                error_code: error as u64,
            }),
            VMStatus::MoveAbort {
                location: abort_location,
                code: error_code,
                // 这里忽略 message，因为 ExecutionError 需要被序列化到多签交易中，
                // 该序列化路径不应失败。
                message: _,
            } => Ok(ExecutionError {
                error_type: String::from("MoveAbort"),
                abort_location: format!("{:?}", abort_location),
                error_code,
            }),
            VMStatus::ExecutionFailure {
                status_code,
                location,
                function: _,
                code_offset: _,
                message: _,
                sub_status: _,
            } => Ok(ExecutionError {
                error_type: String::from("MoveExecutionFailure"),
                abort_location: format!("{:?}", location),
                error_code: status_code as u64,
            }),
            _ => Err(anyhow::anyhow!(
                "Unknown error from vm status cannot be converted into `ExecutionError`: {:?}",
                status
            )),
        }
    }
}
