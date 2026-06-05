// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 定义 `AptosDB` 对外接口共享的错误类型。
//!
//! 这些错误会穿过 reader、writer、state view 和 storage service 边界。注释只解释
//! 语义，不改变现有错误字符串，因为上层日志、指标或客户端可能已经依赖这些文本。
use aptos_types::state_store::errors::StateViewError;
use std::sync::mpsc::RecvError;
use thiserror::Error;

/// `AptosDB` API 间复用的错误枚举。
///
/// 读取旧版本时，`NotFound` 可能表示数据本来不存在，也可能表示已经被 pruner 清理；
/// 调用方需要结合请求版本、pruner 进度和具体接口说明判断能否重试或降级。
#[derive(Clone, Debug, Error)]
pub enum AptosDbError {
    /// 请求项不存在，或请求的历史版本已越过可读窗口。
    #[error("{0} not found.")]
    NotFound(String),
    /// 单次请求数量超过接口允许的上限，通常用于保护 range scan。
    #[error("Too many items requested: at least {0} requested, max is {1}")]
    TooManyRequested(u64, u64),
    /// 指定版本缺失状态根节点，常见原因是 state merkle pruner 已清理该历史根。
    #[error("Missing state root node at version {0}, probably pruned.")]
    MissingRootError(u64),
    /// 未分类错误；保留原始上下文给调用方或日志。
    #[error("AptosDB Other Error: {0}")]
    Other(String),
    #[error("AptosDB RocksDb Error: {0}")]
    RocksDbIncompleteResult(String),
    #[error("AptosDB RocksDB Error: {0}")]
    OtherRocksDbError(String),
    #[error("AptosDB bcs Error: {0}")]
    BcsError(String),
    #[error("AptosDB IO Error: {0}")]
    IoError(String),
    #[error("AptosDB Recv Error: {0}")]
    RecvError(String),
    #[error("AptosDB ParseInt Error: {0}")]
    ParseIntError(String),
    #[error("Hot state not configured properly")]
    HotStateError,
}

impl From<anyhow::Error> for AptosDbError {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(format!("{}", error))
    }
}

impl From<bcs::Error> for AptosDbError {
    fn from(error: bcs::Error) -> Self {
        Self::BcsError(format!("{}", error))
    }
}

impl From<RecvError> for AptosDbError {
    fn from(error: RecvError) -> Self {
        Self::RecvError(format!("{}", error))
    }
}

impl From<std::io::Error> for AptosDbError {
    fn from(error: std::io::Error) -> Self {
        Self::IoError(format!("{}", error))
    }
}

impl From<std::num::ParseIntError> for AptosDbError {
    fn from(error: std::num::ParseIntError) -> Self {
        Self::Other(format!("{}", error))
    }
}

impl From<AptosDbError> for StateViewError {
    fn from(error: AptosDbError) -> Self {
        match error {
            AptosDbError::NotFound(msg) => StateViewError::NotFound(msg),
            AptosDbError::Other(msg) => StateViewError::Other(msg),
            _ => StateViewError::Other(format!("{}", error)),
        }
    }
}

impl From<StateViewError> for AptosDbError {
    fn from(error: StateViewError) -> Self {
        match error {
            StateViewError::NotFound(msg) => AptosDbError::NotFound(msg),
            StateViewError::Other(msg) => AptosDbError::Other(msg),
            StateViewError::BcsError(err) => AptosDbError::BcsError(err.to_string()),
        }
    }
}
