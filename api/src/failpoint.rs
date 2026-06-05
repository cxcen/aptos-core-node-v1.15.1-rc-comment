// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(unused_imports)]

use crate::response::InternalError;
use anyhow::{format_err, Result};
use aptos_api_types::AptosErrorCode;
use poem_openapi::payload::Json;

/// 构造测试用 failpoint，让指定 API 入口可被注入内部错误。
///
/// failpoint 只在请求接入后的 handler 边界触发，用于验证错误映射和日志路径；
/// 它不模拟 mempool、VM 或 storage 的真实执行结果。
#[allow(unused_variables)]
#[inline]
pub fn fail_point_poem<E: InternalError>(name: &str) -> Result<(), E> {
    fail::fail_point!(format!("api::{}", name).as_str(), |_| {
        Err(E::internal_with_code_no_info(
            format!("Failpoint unexpected internal error for {}", name),
            AptosErrorCode::InternalError,
        ))
    });

    Ok(())
}
