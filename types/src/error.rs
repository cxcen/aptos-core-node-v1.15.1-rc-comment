// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_binary_format::errors::{Location, PartialVMError, VMError};
use move_core_types::vm_status::StatusCode;
use std::fmt::Display;
use tracing::error;

/// 包装其他错误，并额外表示“理论上不应发生”的分支。
///
/// 这类错误代表代码不变量被破坏；在普通代码中通常可以直接 panic，但这里处于 VM 内部，
/// 因此必须转成 VM error map 能携带的错误状态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanicError {
    CodeInvariantError(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PanicOr<T: std::fmt::Debug> {
    CodeInvariantError(String),
    Or(T),
}

// code_invariant_error 也在 third-party/move-vm 中为 delayed fields 错误重新定义。
pub fn code_invariant_error<M: std::fmt::Debug>(message: M) -> PanicError {
    let msg = format!(
        "Code invariant broken (there is a bug in the code), {:?}",
        message
    );
    error!("{}", msg);
    PanicError::CodeInvariantError(msg)
}

pub fn expect_ok<V, E: std::fmt::Debug>(value: Result<V, E>) -> Result<V, PanicError> {
    value.map_err(|e| code_invariant_error(format!("Expected Ok, got Err({:?})", e)))
}

impl Display for PanicError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PanicError::CodeInvariantError(e) => write!(f, "{}", e),
        }
    }
}

impl From<PanicError> for PartialVMError {
    fn from(err: PanicError) -> Self {
        match err {
            PanicError::CodeInvariantError(msg) => {
                PartialVMError::new(StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR)
                    .with_message(msg)
            },
        }
    }
}

impl From<PanicError> for VMError {
    fn from(err: PanicError) -> Self {
        PartialVMError::from(err).finish(Location::Undefined)
    }
}

impl<T: std::fmt::Debug> PanicOr<T> {
    pub fn map_non_panic<E: std::fmt::Debug>(self, f: impl FnOnce(T) -> E) -> PanicOr<E> {
        match self {
            PanicOr::CodeInvariantError(msg) => PanicOr::CodeInvariantError(msg),
            PanicOr::Or(value) => PanicOr::Or(f(value)),
        }
    }
}

impl<T: std::fmt::Debug> From<PanicError> for PanicOr<T> {
    fn from(err: PanicError) -> Self {
        match err {
            PanicError::CodeInvariantError(e) => PanicOr::CodeInvariantError(e),
        }
    }
}

impl<T: std::fmt::Debug> From<&PanicOr<T>> for StatusCode {
    fn from(err: &PanicOr<T>) -> Self {
        match err {
            PanicOr::CodeInvariantError(_) => {
                StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR
            },
            PanicOr::Or(_) => StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR,
        }
    }
}

impl<T: std::fmt::Debug> From<PanicOr<T>> for PartialVMError {
    fn from(err: PanicOr<T>) -> Self {
        match err {
            PanicOr::CodeInvariantError(msg) => {
                PartialVMError::new(StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR)
                    .with_message(msg)
            },
            PanicOr::Or(err) => PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR)
                .with_message(format!("{:?}", err)),
        }
    }
}

pub trait NonPanic {}

impl<T: std::fmt::Debug + NonPanic> From<T> for PanicOr<T> {
    fn from(err: T) -> Self {
        PanicOr::Or(err)
    }
}

///
/// 遵循 Aptos Framework 的 Move error 约定的错误码。
///

/// 调用方指定了无效参数 (http: 400)。
pub const INVALID_ARGUMENT: u64 = 0x1;

/// 计算的输入或结果越界 (http: 400)。
pub const OUT_OF_RANGE: u64 = 0x2;

/// 系统当前状态不允许执行该操作 (http: 400)。
pub const INVALID_STATE: u64 = 0x3;

/// 请求因认证令牌缺失、无效或过期而未通过认证 (http: 401)。
pub const UNAUTHENTICATED: u64 = 0x4;

/// 客户端权限不足 (http: 403)。
pub const PERMISSION_DENIED: u64 = 0x5;

/// 指定资源不存在 (http: 404)。
pub const NOT_FOUND: u64 = 0x6;

/// 并发冲突，例如读改写冲突 (http: 409)。
pub const ABORTED: u64 = 0x7;

/// 客户端尝试创建的资源已存在 (http: 409)。
pub const ALREADY_EXISTS: u64 = 0x8;

/// gas 或其他配额耗尽 (http: 429)。
pub const RESOURCE_EXHAUSTED: u64 = 0x9;

/// 请求被客户端取消 (http: 499)。
pub const CANCELLED: u64 = 0xA;

/// 内部错误 (http: 500)。
pub const INTERNAL: u64 = 0xB;

/// 功能尚未实现 (http: 501)。
pub const NOT_IMPLEMENTED: u64 = 0xC;

/// 服务当前不可用，通常表示重试可能解决问题 (http: 503)。
pub const UNAVAILABLE: u64 = 0xD;

/// 由 category 和 reason 构造规范错误码。
pub fn canonical(category: u64, reason: u64) -> u64 {
    (category << 16) + reason
}

/// 为给定 category 构造规范错误码的便捷函数。
pub fn invalid_argument(r: u64) -> u64 {
    canonical(INVALID_ARGUMENT, r)
}
pub fn out_of_range(r: u64) -> u64 {
    canonical(OUT_OF_RANGE, r)
}
pub fn invalid_state(r: u64) -> u64 {
    canonical(INVALID_STATE, r)
}
pub fn unauthenticated(r: u64) -> u64 {
    canonical(UNAUTHENTICATED, r)
}
pub fn permission_denied(r: u64) -> u64 {
    canonical(PERMISSION_DENIED, r)
}
pub fn not_found(r: u64) -> u64 {
    canonical(NOT_FOUND, r)
}
pub fn aborted(r: u64) -> u64 {
    canonical(ABORTED, r)
}
pub fn already_exists(r: u64) -> u64 {
    canonical(ALREADY_EXISTS, r)
}
pub fn resource_exhausted(r: u64) -> u64 {
    canonical(RESOURCE_EXHAUSTED, r)
}
pub fn internal(r: u64) -> u64 {
    canonical(INTERNAL, r)
}
pub fn not_implemented(r: u64) -> u64 {
    canonical(NOT_IMPLEMENTED, r)
}
pub fn unavailable(r: u64) -> u64 {
    canonical(UNAVAILABLE, r)
}
