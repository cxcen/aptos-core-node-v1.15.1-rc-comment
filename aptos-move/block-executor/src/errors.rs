// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::error::PanicError;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ParallelBlockExecutionError {
    /// VM 返回了并行执行无法恢复的错误，Block-STM 需要停止当前并行轮次。
    FatalVMError,
    // 并行执行中观察到某个交易的 incarnation 超过阈值。该信号通常表示反复 abort/
    // re-execute 造成潜在 livelock，或至少说明当前调度效率异常；调用方可以回退到顺序执行，
    // 同时把根因留给后续排查。
    IncarnationTooHigh,
}

// 单独建模资源组序列化错误，是为了让 fallback 逻辑能精确匹配该分支，而不是把它混入普通
// Block-STM 或 VM 不可恢复错误。
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ResourceGroupSerializationError;

#[derive(Clone, Debug, PartialEq, Eq)]
/// 顺序执行阶段使用的错误封装；日志通常在构造错误的位置完成，避免传播路径重复打点。
pub(crate) enum SequentialBlockExecutionError<E> {
    // 资源组序列化失败需要专门的 fallback 分支，因此保留为可匹配的独立枚举项。
    ResourceGroupSerializationError,
    ErrorToReturn(BlockExecutionError<E>),
}

/// 块执行对外暴露的不可恢复错误。
///
/// 如果这类错误出现在顺序执行阶段（例如并行失败后的 fallback），错误会直接返回给上层，
/// 当前 block 执行被中止；并行阶段内部可恢复的 abort/retry 不会通过该类型传播。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BlockExecutionError<E> {
    /// Block-STM 自身的不变量或调度状态出现不可恢复错误。
    FatalBlockExecutorError(PanicError),
    /// VM 返回了调用方无法通过重新执行修复的错误。
    FatalVMError(E),
}

pub type BlockExecutionResult<T, E> = Result<T, BlockExecutionError<E>>;

impl<E> From<PanicError> for BlockExecutionError<E> {
    fn from(err: PanicError) -> Self {
        BlockExecutionError::FatalBlockExecutorError(err)
    }
}

impl<E> From<PanicError> for SequentialBlockExecutionError<E> {
    fn from(err: PanicError) -> Self {
        SequentialBlockExecutionError::ErrorToReturn(BlockExecutionError::FatalBlockExecutorError(
            err,
        ))
    }
}
