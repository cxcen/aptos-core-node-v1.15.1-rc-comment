// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::transaction_validation::APTOS_TRANSACTION_VALIDATION;
use aptos_logger::{enabled, Level};
use aptos_types::transaction::TransactionStatus;
use aptos_vm_logging::{log_schema::AdapterLogSchema, prelude::*};
use aptos_vm_types::output::VMOutput;
use move_binary_format::errors::VMError;
use move_core_types::vm_status::{StatusCode, VMStatus};

/// prologue 允许抛出的错误码。
///
/// 这些错误码在 VM 中有特殊含义，只应由系统注册的 account module 在 prologue 阶段抛出。
/// prologue 如果抛出其他错误码或以其他方式失败，VM 会把它视为已知 Move 函数违反不变量，
/// 并转换为 invariant violation，而不是继续生成正常交易输出。
// 交易里的认证 key 无效。
pub const EBAD_ACCOUNT_AUTHENTICATION_KEY: u64 = 1001;
// 交易序列号过旧。
pub const ESEQUENCE_NUMBER_TOO_OLD: u64 = 1002;
// 交易序列号过新。
pub const ESEQUENCE_NUMBER_TOO_NEW: u64 = 1003;
// 交易发送方账户不存在。
pub const EACCOUNT_DOES_NOT_EXIST: u64 = 1004;
// 余额不足，无法支付 gas 押金。
pub const ECANT_PAY_GAS_DEPOSIT: u64 = 1005;
// 交易过期时间早于或等于区块时间。
pub const ETRANSACTION_EXPIRED: u64 = 1006;
// 交易中的 chain_id 与链上 chain_id 不匹配。
pub const EBAD_CHAIN_ID: u64 = 1007;
// 交易序列号超过 u64 上限。
pub const ESEQUENCE_NUMBER_TOO_BIG: u64 = 1008;
// secondary key 数量与地址数量不匹配。
pub const ESECONDARY_KEYS_ADDRESSES_COUNT_MISMATCH: u64 = 1009;
// gas payer 交易缺少 gas payer 账户。
pub const EGAS_PAYER_ACCOUNT_MISSING: u64 = 1010;
// 余额不足，无法覆盖必需押金。
pub const EINSUFFICIENT_BALANCE_FOR_REQUIRED_DEPOSIT: u64 = 1011;
// nonce 已存在于 nonce history。
pub const ENONCE_ALREADY_USED: u64 = 1012;
// 交易过期时间距离当前区块时间过远。
pub const ETRANSACTION_EXPIRATION_TOO_FAR_IN_FUTURE: u64 = 1013;

// 指定账户不是 multisig 账户。
const EACCOUNT_NOT_MULTISIG: u64 = 2002;
// 执行该操作的账户不是 multisig 账户 owner。
const ENOT_MULTISIG_OWNER: u64 = 2003;
// 找不到指定 id 的 multisig transaction。
const EMULTISIG_TRANSACTION_NOT_FOUND: u64 = 2006;
// 提供的目标函数与链上 multisig transaction 存储的 hash 不匹配。
const EMULTISIG_PAYLOAD_DOES_NOT_MATCH_HASH: u64 = 2008;
// multisig transaction 尚未获得足够 approval。
const EMULTISIG_NOT_ENOUGH_APPROVALS: u64 = 2009;
// 提供的目标函数与链上 transaction 存储的 payload 不匹配。
const EPAYLOAD_DOES_NOT_MATCH: u64 = 2010;

// `transaction_limits.move` 的模块错误码，必须与 Move 常量保持一致。

// 指定地址不存在 stake pool。
const ESTAKE_POOL_NOT_FOUND: u64 = 1;
// 发送方不是指定 stake pool 的 owner。
const ENOT_STAKE_POOL_OWNER: u64 = 2;
// 发送方不是指定 stake pool 的 delegated voter。
const ENOT_DELEGATED_VOTER: u64 = 3;
// 指定地址不存在 delegation pool。
const EDELEGATION_POOL_NOT_FOUND: u64 = 4;
// 发送方已锁定 stake 不足以满足请求的 multiplier tier。
const EINSUFFICIENT_STAKE: u64 = 5;
// multiplier 必须大于 100，即大于 1x。
const EINVALID_MULTIPLIER: u64 = 7;
// 请求的 multiplier 不存在于任何已配置 tier。
const EMULTIPLIER_NOT_AVAILABLE: u64 = 8;
// stake pool 不在当前 epoch 的 validator set 中。
const EPOOL_NOT_IN_VALIDATOR_SET: u64 = 9;

const INVALID_ARGUMENT: u8 = 0x1;
const LIMIT_EXCEEDED: u8 = 0x2;
const INVALID_STATE: u8 = 0x3;
const PERMISSION_DENIED: u8 = 0x5;
const NOT_FOUND: u8 = 0x6;

fn error_split(code: u64) -> (u8, u64) {
    let reason = code & 0xFFFF;
    let category = ((code >> 16) & 0xFF) as u8;
    (category, reason)
}

/// 将 prologue 中的特定 Move abort code 转换成交易校验状态码。
///
/// 非 abort 且非正常执行的状态都被视为已知 Move 函数违反不变量，并映射为
/// `UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION`。这里仅做错误归类，不会提交或修改状态。
pub fn convert_prologue_error(
    error: VMError,
    log_context: &AdapterLogSchema,
) -> Result<(), VMStatus> {
    let status = error.into_vm_status();
    Err(match status {
        VMStatus::Executed => VMStatus::Executed,
        VMStatus::MoveAbort {
            location,
            code,
            message,
        } if APTOS_TRANSACTION_VALIDATION.is_transaction_limits_module_abort(&location) => {
            let new_major_status = match error_split(code) {
                (PERMISSION_DENIED, ENOT_STAKE_POOL_OWNER) => StatusCode::NOT_STAKE_POOL_OWNER,
                (PERMISSION_DENIED, ENOT_DELEGATED_VOTER) => StatusCode::NOT_DELEGATED_VOTER,
                (PERMISSION_DENIED, EINSUFFICIENT_STAKE) => StatusCode::INSUFFICIENT_STAKE,
                (PERMISSION_DENIED, EPOOL_NOT_IN_VALIDATOR_SET) => {
                    StatusCode::STAKE_POOL_NOT_IN_VALIDATOR_SET
                },
                (NOT_FOUND, ESTAKE_POOL_NOT_FOUND) => StatusCode::STAKE_POOL_NOT_FOUND,
                (NOT_FOUND, EDELEGATION_POOL_NOT_FOUND) => StatusCode::DELEGATION_POOL_NOT_FOUND,
                (INVALID_ARGUMENT, EINVALID_MULTIPLIER) => {
                    StatusCode::INVALID_HIGH_TXN_LIMITS_MULTIPLIER
                },
                (INVALID_ARGUMENT, EMULTIPLIER_NOT_AVAILABLE) => {
                    StatusCode::MULTIPLIER_NOT_AVAILABLE
                },
                (category, reason) => {
                    let mut err_msg = format!(
                        "[aptos_vm] Unexpected prologue Move abort: {:?}::{:?} (Category: {:?} Reason: {:?})",
                        location, code, category, reason
                    );
                    if let Some(abort_msg) = message {
                        err_msg.push_str(" Message: ");
                        err_msg.push_str(&abort_msg);
                    }
                    speculative_error!(log_context, err_msg.clone());
                    return Err(VMStatus::error(
                        StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                        Some(err_msg),
                    ));
                },
            };
            VMStatus::error(new_major_status, None)
        },
        VMStatus::MoveAbort {
            location,
            code,
            message,
        } if !APTOS_TRANSACTION_VALIDATION.is_account_module_abort(&location) => {
            let new_major_status = match error_split(code) {
                // TODO：Move repo 增加对应 `StatusCode` 后更新这些映射。
                (INVALID_STATE, EACCOUNT_NOT_MULTISIG) => StatusCode::ACCOUNT_NOT_MULTISIG,
                (PERMISSION_DENIED, ENOT_MULTISIG_OWNER) => StatusCode::NOT_MULTISIG_OWNER,
                (NOT_FOUND, EMULTISIG_TRANSACTION_NOT_FOUND) => {
                    StatusCode::MULTISIG_TRANSACTION_NOT_FOUND
                },
                (INVALID_ARGUMENT, EMULTISIG_NOT_ENOUGH_APPROVALS) => {
                    StatusCode::MULTISIG_TRANSACTION_INSUFFICIENT_APPROVALS
                },
                (INVALID_ARGUMENT, EMULTISIG_PAYLOAD_DOES_NOT_MATCH_HASH) => {
                    StatusCode::MULTISIG_TRANSACTION_PAYLOAD_DOES_NOT_MATCH_HASH
                },
                (INVALID_ARGUMENT, EPAYLOAD_DOES_NOT_MATCH) => {
                    StatusCode::MULTISIG_TRANSACTION_PAYLOAD_DOES_NOT_MATCH
                },
                (category, reason) => {
                    let mut err_msg = format!(
                        "[aptos_vm] Unexpected prologue Move abort: {:?}::{:?} (Category: {:?} Reason: {:?})",
                        location, code, category, reason
                    );
                    if let Some(abort_msg) = message {
                        err_msg.push_str(" Message: ");
                        err_msg.push_str(&abort_msg);
                    }
                    speculative_error!(log_context, err_msg.clone());
                    return Err(VMStatus::error(
                        StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                        Some(err_msg),
                    ));
                },
            };
            VMStatus::error(new_major_status, None)
        },
        VMStatus::MoveAbort {
            location,
            code,
            message,
        } => {
            let new_major_status = match error_split(code) {
                // 认证 key 无效。
                (INVALID_ARGUMENT, EBAD_ACCOUNT_AUTHENTICATION_KEY) => StatusCode::INVALID_AUTH_KEY,
                // 序列号过旧。
                (INVALID_ARGUMENT, ESEQUENCE_NUMBER_TOO_OLD) => StatusCode::SEQUENCE_NUMBER_TOO_OLD,
                // 序列号过新。
                (INVALID_ARGUMENT, ESEQUENCE_NUMBER_TOO_NEW) => StatusCode::SEQUENCE_NUMBER_TOO_NEW,
                // 发送方账户不存在。
                (INVALID_ARGUMENT, EACCOUNT_DOES_NOT_EXIST) => {
                    StatusCode::SENDING_ACCOUNT_DOES_NOT_EXIST
                },
                // 无法支付交易 gas 押金或费用。
                (INVALID_ARGUMENT, ECANT_PAY_GAS_DEPOSIT) => {
                    StatusCode::INSUFFICIENT_BALANCE_FOR_TRANSACTION_FEE
                },
                (INVALID_ARGUMENT, ETRANSACTION_EXPIRED) => StatusCode::TRANSACTION_EXPIRED,
                (INVALID_ARGUMENT, EBAD_CHAIN_ID) => StatusCode::BAD_CHAIN_ID,
                // 序列号递增会溢出。
                (LIMIT_EXCEEDED, ESEQUENCE_NUMBER_TOO_BIG) => StatusCode::SEQUENCE_NUMBER_TOO_BIG,
                (INVALID_ARGUMENT, ESECONDARY_KEYS_ADDRESSES_COUNT_MISMATCH) => {
                    StatusCode::SECONDARY_KEYS_ADDRESSES_COUNT_MISMATCH
                },
                (INVALID_ARGUMENT, EGAS_PAYER_ACCOUNT_MISSING) => {
                    StatusCode::GAS_PAYER_ACCOUNT_MISSING
                },
                (INVALID_STATE, EINSUFFICIENT_BALANCE_FOR_REQUIRED_DEPOSIT) => {
                    StatusCode::INSUFFICIENT_BALANCE_FOR_REQUIRED_DEPOSIT
                },
                (INVALID_ARGUMENT, ETRANSACTION_EXPIRATION_TOO_FAR_IN_FUTURE) => {
                    StatusCode::TRANSACTION_EXPIRATION_TOO_FAR_IN_FUTURE
                },
                (INVALID_ARGUMENT, ENONCE_ALREADY_USED) => StatusCode::NONCE_ALREADY_USED,
                (category, reason) => {
                    let mut err_msg = format!(
                        "[aptos_vm] Unexpected prologue Move abort: {:?}::{:?} (Category: {:?} Reason: {:?})",
                        location, code, category, reason
                    );
                    if let Some(abort_msg) = message {
                        err_msg.push_str(" Message: ");
                        err_msg.push_str(&abort_msg);
                    }
                    speculative_error!(log_context, err_msg.clone());
                    return Err(VMStatus::Error {
                        status_code: StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                        sub_status: None,
                        message: Some(err_msg),
                    });
                },
            };
            VMStatus::error(new_major_status, None)
        },
        // 推测执行错误返回给调用方处理；这里不能把它误归类为普通 prologue 失败。
        e @ VMStatus::Error {
            status_code:
                StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR
                | StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
            ..
        } => e,
        status @ VMStatus::ExecutionFailure { .. } | status @ VMStatus::Error { .. } => {
            let err_msg = format!("[aptos_vm] Unexpected prologue error: {:?}", status);
            speculative_error!(log_context, err_msg.clone());
            VMStatus::Error {
                status_code: StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                sub_status: status.sub_status(),
                message: Some(err_msg),
            }
        },
    })
}

/// 只接受 epilogue 的 Move abort 或成功执行。
///
/// 其他错误都会映射成 `UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION`，因为 epilogue 是 VM
/// 已知入口，异常失败说明 Move/VM 边界不变量被破坏。转换结果仍只是交易输出状态。
pub fn convert_epilogue_error(
    error: VMError,
    log_context: &AdapterLogSchema,
) -> Result<(), VMStatus> {
    let status = error.into_vm_status();
    Err(match status {
        VMStatus::Executed => VMStatus::Executed,
        VMStatus::MoveAbort {
            location,
            code,
            message,
        } if !APTOS_TRANSACTION_VALIDATION.is_account_module_abort(&location) => {
            let (category, reason) = error_split(code);
            let mut err_msg = format!(
                "[aptos_vm] Unexpected success epilogue Move abort: {:?}::{:?} (Category: {:?} Reason: {:?})",
                location, code, category, reason
            );
            if let Some(abort_msg) = message {
                err_msg.push_str(" Message: ");
                err_msg.push_str(&abort_msg);
            }
            speculative_error!(log_context, err_msg.clone());
            VMStatus::error(
                StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                Some(err_msg),
            )
        },

        VMStatus::MoveAbort {
            location,
            code,
            message,
        } => match error_split(code) {
            (LIMIT_EXCEEDED, ECANT_PAY_GAS_DEPOSIT) => VMStatus::MoveAbort {
                location,
                code,
                message,
            },
            (category, reason) => {
                let mut err_msg = format!(
                    "[aptos_vm] Unexpected success epilogue Move abort: {:?}::{:?} (Category: {:?} Reason: {:?})",
                    location, code, category, reason
                );
                if let Some(abort_msg) = message {
                    err_msg.push_str(" Message: ");
                    err_msg.push_str(&abort_msg);
                }
                speculative_error!(log_context, err_msg.clone());
                VMStatus::error(
                    StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                    Some(err_msg),
                )
            },
        },
        // 推测执行错误返回给调用方处理。
        e @ VMStatus::Error {
            status_code:
                StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR
                | StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
            ..
        } => e,
        status => {
            let err_msg = format!("[aptos_vm] Unexpected success epilogue error: {:?}", status);
            speculative_error!(log_context, err_msg.clone());
            VMStatus::Error {
                status_code: StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                sub_status: status.sub_status(),
                message: Some(err_msg),
            }
        },
    })
}

/// 只接受成功执行。
///
/// 任何错误都会映射成 `UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION` 这类不变量错误；
/// 推测执行错误例外，会返回给调用方等待重试或最终输出处理。
pub fn expect_only_successful_execution(
    error: VMError,
    function_name: &str,
    log_context: &AdapterLogSchema,
) -> Result<(), VMStatus> {
    let status = error.into_vm_status();
    Err(match status {
        VMStatus::Executed => VMStatus::Executed,
        // 推测执行错误返回给调用方处理。
        e @ VMStatus::Error {
            status_code:
                StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR
                | StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
            ..
        } => e,
        status => {
            // 这里只发 warning，因为部分错误可能来自推测并行执行。
            // 获取最终交易输出后，`update_counters_for_processed_chunk` 会再上报错误。
            let err_msg = format!(
                "[aptos_vm] Unexpected error from known Move function, '{}'. Error: {:?}",
                function_name, status
            );
            speculative_warn!(log_context, err_msg.clone());
            VMStatus::Error {
                status_code: StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION,
                sub_status: status.sub_status(),
                message: Some(err_msg),
            }
        },
    })
}

pub(crate) fn discarded_output(status_code: StatusCode) -> VMOutput {
    VMOutput::empty_with_status(TransactionStatus::Discard(status_code))
}
