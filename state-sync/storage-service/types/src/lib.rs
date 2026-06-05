// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use requests::StorageServiceRequest;
use responses::StorageServiceResponse;
use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod requests;
pub mod responses;

#[cfg(test)]
mod tests;

/// 请求或响应启用压缩时追加到指标标签上的后缀。
const COMPRESSION_SUFFIX_LABEL: &str = "_compressed";

/// epoch 编号类型别名。
pub type Epoch = u64;

/// storage service 类型层的标准 Result。
pub type Result<T, E = StorageServiceError> = ::std::result::Result<T, E>;

/// storage service 处理请求失败时返回给 client 的错误。
#[derive(Clone, Debug, Deserialize, Error, PartialEq, Eq, Serialize)]
pub enum StorageServiceError {
    #[error("Internal service error: {0}")]
    InternalError(String),
    #[error("Invalid storage request: {0}")]
    InvalidRequest(String),
    #[error("Too many invalid requests! Back off required: {0}")]
    TooManyInvalidRequests(String),
    #[error("Too many requests! Back off required: {0}")]
    TooManyRequests(String),
}

/// 通过 AptosNet 发送或接收的一条 storage service 消息。
#[derive(Clone, Debug, Deserialize, Serialize)]
#[allow(clippy::large_enum_variant)]
pub enum StorageServiceMessage {
    /// 发往 storage service 的请求。
    Request(StorageServiceRequest),
    /// storage service 响应；请求处理失败时携带 `StorageServiceError`。
    Response(Result<StorageServiceResponse>),
}
