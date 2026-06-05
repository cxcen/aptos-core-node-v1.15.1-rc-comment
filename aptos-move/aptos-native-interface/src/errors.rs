// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_binary_format::errors::PartialVMError;
use move_core_types::{identifier::Identifier, language_storage::ModuleId, vm_status::StatusCode};
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::SmallVec;

/// 包装 [PartialVMError]，避免外部通过 public constructor 随意构造 [LimitExceededError]。
///
/// limit exceeded 只能由 metering 路径产生，防止 native 把普通 invariant violation 或 user abort
/// 伪装成 gas/资源限制错误。
pub struct MeteringError(PartialVMError);

impl MeteringError {
    pub fn unpack(self) -> PartialVMError {
        self.0
    }
}

/// native 执行超过资源限制的分类。
pub enum LimitExceededError {
    /// legacy native context 下的 out-of-gas 状态，会映射为 [StatusCode::OUT_OF_GAS]。
    ///
    /// 该变体只表示余额耗尽，不表示 memory limit、dependency limit 等其他资源限制。
    LegacyOutOfGas,
    /// metering 产生的资源限制错误。
    ///
    /// 内部 VM error 会直接返回给 interpreter，例如 `EXECUTION_LIMIT_REACHED`、
    /// `DEPENDENCY_LIMIT_REACHED` 或 `MEMORY_LIMIT_EXCEEDED`。
    LimitExceeded(MeteringError),
}

impl LimitExceededError {
    pub fn from_err(err: PartialVMError) -> SafeNativeError {
        match err.major_status() {
            StatusCode::OUT_OF_GAS
            | StatusCode::EXECUTION_LIMIT_REACHED
            | StatusCode::DEPENDENCY_LIMIT_REACHED
            | StatusCode::MEMORY_LIMIT_EXCEEDED
            | StatusCode::TOO_MANY_TYPE_NODES
            | StatusCode::VM_MAX_VALUE_DEPTH_REACHED => SafeNativeError::LimitExceeded(
                LimitExceededError::LimitExceeded(MeteringError(err)),
            ),
            // 其他状态码按 invariant violation 处理，由 VM 继续传播。这里不能重映射错误；例如
            // speculative error 用于通知 Block-STM 停止执行当前 transaction，错误码必须原样保留。
            // TODO(Gas): 提供单一方法把 partial VM error 转为 safe native error。
            _ => SafeNativeError::InvariantViolation(err),
        }
    }
}

/// safe native function 使用的错误表示。
///
/// 该枚举把用户可触发的 Move abort、gas/资源 limit exceeded、VM invariant violation 和 native
/// dynamic dispatch 分开，避免 native 错误被误读为 storage commit 失败。
#[allow(unused)]
pub enum SafeNativeError {
    /// native 因用户输入或 Move 语义主动 abort。
    ///
    /// 这等价于普通 Move function 中的 `abort`，应遵循相同 abort code/message 约定。
    Abort {
        abort_code: u64,
        abort_message: Option<String>,
    },

    /// native 执行超过 gas、memory 或 dependency 等限制。
    ///
    /// 如果 native context 还不能直接访问 gas meter，该错误会让 VM 扣掉剩余余额并 abort transaction；
    /// 通常只能由 `SafeNativeContext::charge()` 触发，不应由 native 手工返回。
    ///
    /// 如果 native context 已能直接访问 gas meter，则直接返回具体 limit exceeded 错误码。
    LimitExceeded(LimitExceededError),

    /// native 遇到用户输入通常无法触发的内部不变量错误。
    InvariantViolation(PartialVMError),

    /// 表示 native 将触发控制流切换到另一个 Move function。
    ///
    /// 参考 `aptos_framework::natives::dispatchable_fungible_asset::native_dispatch` 的实现；
    /// 不应另起一套不兼容的 dispatch 实现。
    ///
    /// `args` 必须保持与 native 输入参数完全相同的顺序，因为 MoveVM paranoid mode 依赖该顺序做
    /// stack transition 检查。
    FunctionDispatch {
        module_name: ModuleId,
        func_name: Identifier,
        ty_args: Vec<Type>,
        args: SmallVec<[Value; 1]>,
    },

    /// 加载 module 并对该 module 的 dependency gas 做相应计费。
    ///
    /// 调用 `FunctionDispatch` 前必须先触发该路径，确保 module loading 已被正确计费，否则会造成
    /// dependency gas 漏收。
    ///
    /// 注意：native context 直接启用 metering 后不再使用该变体。
    LoadModule { module_name: ModuleId },
}

impl SafeNativeError {
    pub fn abort(abort_code: u64) -> Self {
        SafeNativeError::Abort {
            abort_code,
            abort_message: None,
        }
    }

    pub fn abort_with_message(abort_code: u64, abort_message: impl ToString) -> Self {
        SafeNativeError::Abort {
            abort_code,
            abort_message: Some(abort_message.to_string()),
        }
    }
}

// 允许 safe native 内部对返回 `PartialVMResult` 的调用继续使用 `?`。
//
// TODO(Gas): 该自动转换风险很高，因为它很容易意外传播非 invariant violation，违反 safe native
//            错误分类契约。
//
//            后续目标是移除该实现；新增 native 不应依赖这个隐式转换。
impl From<PartialVMError> for SafeNativeError {
    fn from(e: PartialVMError) -> Self {
        SafeNativeError::InvariantViolation(e)
    }
}

pub type SafeNativeResult<T> = Result<T, SafeNativeError>;
