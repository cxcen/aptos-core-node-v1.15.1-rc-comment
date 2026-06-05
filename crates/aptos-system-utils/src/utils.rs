// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(unused)]

use anyhow::{Error, Result};
use http::header::{HeaderName, HeaderValue};
use hyper::{Body, Response, StatusCode};
use std::{convert::Into, iter::IntoIterator};
use tracing::debug;

pub const UNEXPECTED_ERROR_MESSAGE: &str = "An unexpected error was encountered!";

/// 在 Tokio blocking pool 中运行同步闭包，并把 join error 转成 `anyhow::Error`。
///
/// 该 helper 不会自动重试，也不会取消已经开始执行的阻塞闭包；调用方取消返回的 future 时，
/// blocking 任务仍可能继续运行到闭包结束。
pub async fn spawn_blocking<F, T>(func: F) -> Result<T>
where
    F: FnOnce() -> Result<T> + Send + 'static,
    T: Send + 'static,
{
    tokio::task::spawn_blocking(func)
        .await
        .map_err(Error::msg)?
}

/// 返回带指定状态码和 body 的 HTTP response。
pub fn reply_with_status<T>(status_code: StatusCode, message: T) -> Response<Body>
where
    T: Into<Body>,
{
    reply_with_internal(status_code, [], message)
}

/// 返回 `200 OK` response，并附加调用方传入的 header。
pub fn reply_with<H, T>(headers: H, body: T) -> Response<Body>
where
    H: IntoIterator<Item = (HeaderName, HeaderValue)>,
    T: Into<Body>,
{
    reply_with_internal(StatusCode::OK, headers, body)
}

fn reply_with_internal<T, H>(status_code: StatusCode, headers: H, body: T) -> Response<Body>
where
    H: IntoIterator<Item = (HeaderName, HeaderValue)>,
    T: Into<Body>,
{
    let mut builder = Response::builder().status(status_code);
    for (header_name, header_value) in headers {
        builder = builder.header(header_name, header_value);
    }

    // 如果 header/body 组合无法构造 response，降级为固定 500 文本，避免诊断接口 panic。
    builder.body(body.into()).unwrap_or_else(|e| {
        debug!("Error encountered when generating response: {:?}", e);
        let mut response = Response::new(Body::from(UNEXPECTED_ERROR_MESSAGE));
        *response.status_mut() = StatusCode::INTERNAL_SERVER_ERROR;
        response
    })
}
