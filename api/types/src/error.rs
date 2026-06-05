// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::vm_status::StatusCode;
use poem_openapi::{Enum, Object};
use serde::{Deserialize, Serialize};
use std::fmt::Formatter;

/// 所有 API 错误共享的响应结构。
///
/// `message` 保留面向客户端的错误文本，`error_code` 提供 Aptos API 自身的分类；
/// 提交交易进入 VM 校验后，`vm_error_code` 可进一步携带 VM 状态码。这里的分类用于 REST
/// 响应边界，不替代 HTTP status code。
#[derive(Debug, Clone, Serialize, Deserialize, Object)]
pub struct AptosError {
    /// 描述错误的消息文本。
    pub message: String,
    pub error_code: AptosErrorCode,
    /// 向 VM 提交交易时提供 VM 错误细节的状态码。
    pub vm_error_code: Option<u64>,
}

impl std::fmt::Display for AptosError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "Error({:?}): {:#}", self.error_code, self.message)
    }
}

impl std::error::Error for AptosError {}

impl AptosError {
    pub fn new_with_error_code<ErrorType: std::fmt::Display>(
        error: ErrorType,
        error_code: AptosErrorCode,
    ) -> AptosError {
        Self {
            message: format!("{:#}", error),
            error_code,
            vm_error_code: None,
        }
    }

    pub fn new_with_vm_status<ErrorType: std::fmt::Display>(
        error: ErrorType,
        error_code: AptosErrorCode,
        vm_error_code: StatusCode,
    ) -> AptosError {
        Self {
            message: format!("{:#}", error),
            error_code,
            vm_error_code: Some(vm_error_code as u64),
        }
    }
}

/// Aptos API 错误分类。
///
/// 这些 code 在 HTTP status code 之外提供更细粒度的失败原因，便于客户端区分找不到资源、
/// 输入无效、mempool/VM 拒绝和服务端内部错误。
#[derive(Copy, Clone, Debug, PartialEq, Serialize, Deserialize, Enum)]
#[oai(rename_all = "snake_case")]
#[serde(rename_all = "snake_case")]
#[repr(u32)]
pub enum AptosErrorCode {
    /// 请求版本下未找到账户。
    AccountNotFound = 101,
    /// 请求版本下未找到资源。
    ResourceNotFound = 102,
    /// 请求版本下未找到模块。
    ModuleNotFound = 103,
    /// 请求版本下未找到 struct 字段。
    StructFieldNotFound = 104,
    /// 未找到请求的 ledger version。
    ///
    /// 通常表示请求版本高于最新版本。
    VersionNotFound = 105,
    /// 请求版本或请求 hash 对应的交易不存在。
    TransactionNotFound = 106,
    /// 请求版本下未找到 table item。
    TableItemNotFound = 107,
    /// 请求版本或高度对应的区块不存在。
    ///
    /// 通常表示区块已全部或部分裁剪，或高度 / version 高于最新值。
    BlockNotFound = 108,
    /// 请求版本下未找到 StateValue。
    StateValueNotFound = 109,

    /// ledger version 已被裁剪。
    VersionPruned = 200,
    /// 区块已全部或部分裁剪。
    BlockPruned = 201,

    /// API 输入无效。
    InvalidInput = 300,

    /// 交易是对已提交交易的无效更新。
    InvalidTransactionUpdate = 401,
    /// 交易 sequence number 落后于最新 sequence number。
    SequenceNumberTooOld = 402,
    /// 已提交交易未通过 VM 检查。
    VmError = 403,
    /// 交易因 transaction filter 被拒绝。
    RejectedByFilter = 404,

    /// 健康检查失败。
    HealthCheckFailed = 500,
    /// mempool 已满，无法提交新交易。
    MempoolIsFull = 501,
    /// 由于超过入站交易速率限制，交易被丢弃。
    RateLimited = 502,

    /// 内部服务错误。
    InternalError = 600,
    /// web framework 返回的错误。
    WebFrameworkError = 601,
    /// 此 API 不支持 BCS 格式。
    BcsNotSupported = 602,
    /// API 已禁用。
    ApiDisabled = 603,
}

impl AptosErrorCode {
    pub fn as_u32(&self) -> u32 {
        *self as u32
    }
}

#[test]
fn test_serialize_deserialize() {
    let with_code = AptosError::new_with_vm_status(
        "Invalid transaction",
        AptosErrorCode::VmError,
        aptos_types::vm_status::StatusCode::UNKNOWN_MODULE,
    );
    let _: AptosError = bcs::from_bytes(&bcs::to_bytes(&with_code).unwrap()).unwrap();
    let _: AptosError = serde_json::from_str(&serde_json::to_string(&with_code).unwrap()).unwrap();

    let without_code =
        AptosError::new_with_error_code("some message", AptosErrorCode::MempoolIsFull);
    let _: AptosError = bcs::from_bytes(&bcs::to_bytes(&without_code).unwrap()).unwrap();
    let _: AptosError =
        serde_json::from_str(&serde_json::to_string(&without_code).unwrap()).unwrap();
}
