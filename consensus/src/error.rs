// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline;
use thiserror::Error;

/// 包装共识 DB 读写错误。
///
/// 该类型只用于错误分类和上层日志归因，不改变底层错误内容。调用方通过
/// `error_kind()` 将它和执行、state sync、mempool、quorum store 等错误区分开。
#[derive(Debug, Error)]
#[error(transparent)]
pub struct DbError {
    #[from]
    inner: anyhow::Error,
}

impl From<aptos_storage_interface::AptosDbError> for DbError {
    fn from(e: aptos_storage_interface::AptosDbError) -> Self {
        DbError { inner: e.into() }
    }
}

/// 包装 state sync 或执行管线在共识路径中返回的错误。
///
/// 共识观察者 fallback 到 state sync、以及正常 pipeline 提交失败时，都会使用该
/// 类型保持边界清晰：错误来自同步/执行恢复路径，而不是投票安全规则本身。
#[derive(Debug, Error)]
#[error(transparent)]
pub struct StateSyncError {
    #[from]
    inner: anyhow::Error,
}

impl From<pipeline::errors::Error> for StateSyncError {
    fn from(e: pipeline::errors::Error) -> Self {
        StateSyncError { inner: e.into() }
    }
}

impl From<aptos_executor_types::ExecutorError> for StateSyncError {
    fn from(e: aptos_executor_types::ExecutorError) -> Self {
        StateSyncError { inner: e.into() }
    }
}

/// 包装 mempool 交互错误。
///
/// 该错误通常表示 proposal 取交易或提交反馈阶段和 mempool 的边界失败，不代表
/// 已形成的 block 或 quorum certificate 无效。
#[derive(Debug, Error)]
#[error(transparent)]
pub struct MempoolError {
    #[from]
    inner: anyhow::Error,
}

/// 包装 Quorum Store 交互错误。
///
/// payload 拉取、批次证明或 QS 客户端路径失败时使用该分类，方便和本地执行、
/// DB、SafetyRules 的错误分开统计。
#[derive(Debug, Error)]
#[error(transparent)]
pub struct QuorumStoreError {
    #[from]
    inner: anyhow::Error,
}

/// 包装共识数据校验错误。
///
/// 这类错误代表收到的数据未通过本地验证，例如 observer 消息、payload proof 或
/// ordered proof 不满足预期。它和网络发送失败不同，属于输入可信度边界。
#[derive(Debug, Error)]
#[error(transparent)]
pub struct VerifyError {
    #[from]
    inner: anyhow::Error,
}

/// 返回用于日志和指标聚合的粗粒度错误类别。
///
/// 这里只做类型下钻，不修改错误链。`StateSyncError` 内部如果包着
/// `ExecutorError`，仍归类为 `Execution`，因为根因在执行器而不是同步调度。
pub fn error_kind(e: &anyhow::Error) -> &'static str {
    if e.downcast_ref::<aptos_executor_types::ExecutorError>()
        .is_some()
    {
        return "Execution";
    }
    if let Some(e) = e.downcast_ref::<StateSyncError>() {
        if e.inner
            .downcast_ref::<aptos_executor_types::ExecutorError>()
            .is_some()
        {
            return "Execution";
        }
        return "StateSync";
    }
    if e.downcast_ref::<MempoolError>().is_some() {
        return "Mempool";
    }
    if e.downcast_ref::<QuorumStoreError>().is_some() {
        return "QuorumStore";
    }
    if e.downcast_ref::<DbError>().is_some() {
        return "ConsensusDb";
    }
    if e.downcast_ref::<aptos_safety_rules::Error>().is_some() {
        return "SafetyRules";
    }
    if e.downcast_ref::<VerifyError>().is_some() {
        return "VerifyError";
    }
    "InternalError"
}

#[cfg(test)]
mod tests {
    use crate::error::{error_kind, StateSyncError};
    use anyhow::Context;

    #[test]
    fn conversion_and_downcast() {
        let error = aptos_executor_types::ExecutorError::InternalError {
            error: "lalala".to_string(),
        };
        let typed_error: StateSyncError = error.into();
        let upper: anyhow::Result<()> = Err(typed_error).context("Context!");
        assert_eq!(error_kind(&upper.unwrap_err()), "Execution");
    }
}
