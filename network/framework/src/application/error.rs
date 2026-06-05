// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{error::NetworkError, protocols::network::RpcError};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// 应用层网络接口对外暴露的统一错误类型。
///
/// 这里刻意把 framework 内部的 `NetworkError` 和 wire/RPC 层的 `RpcError` 压成字符串，
/// 使上层应用可以通过稳定的 serde 形态跨任务或跨组件传递错误，而不需要依赖底层错误
/// 枚举的完整结构。错误转换不改变发送、重试或断连语义，只负责把边界错误映射到应用层。
#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum Error {
    #[error("Network error encountered: {0}")]
    NetworkError(String),
    #[error("Rpc error encountered: {0}")]
    RpcError(String),
    #[error("Unexpected error encountered: {0}")]
    UnexpectedError(String),
}

impl From<anyhow::Error> for Error {
    fn from(error: anyhow::Error) -> Self {
        Error::UnexpectedError(error.to_string())
    }
}

impl From<NetworkError> for Error {
    fn from(error: NetworkError) -> Self {
        Error::NetworkError(error.to_string())
    }
}

impl From<RpcError> for Error {
    fn from(error: RpcError) -> Self {
        Error::RpcError(error.to_string())
    }
}
