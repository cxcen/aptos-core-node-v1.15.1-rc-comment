// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use thiserror::Error;

#[derive(Debug, Error)]
/// 读取 state view 时可能返回的错误。
pub enum StateViewError {
    #[error("{0} not found.")]
    NotFound(String),
    /// 其他未分类错误。
    #[error("{0}")]
    Other(String),
    #[error(transparent)]
    BcsError(#[from] bcs::Error),
}

impl From<anyhow::Error> for StateViewError {
    fn from(error: anyhow::Error) -> Self {
        Self::Other(format!("{}", error))
    }
}
