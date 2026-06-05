// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use poem::{
    error::SizedLimitError,
    http::Method,
    web::headers::{self, HeaderMapExt},
    Endpoint, Middleware, Request, Result,
};

/// 校验 POST 请求的 `Content-Length` 是否存在且不超过配置上限。
///
/// 这层限制发生在 JSON/BCS 解析之前，用来保护交易提交、模拟执行、view
/// function 和 table item 等 POST 入口不接收无限大的请求体。它只根据 HTTP
/// 头做接入层拒绝，不检查请求体语义，也不代表交易会被 mempool 接受。
pub struct PostSizeLimit {
    max_size: u64,
}

impl PostSizeLimit {
    pub fn new(max_size: u64) -> Self {
        Self { max_size }
    }
}

impl<E: Endpoint> Middleware<E> for PostSizeLimit {
    type Output = PostSizeLimitEndpoint<E>;

    fn transform(&self, ep: E) -> Self::Output {
        PostSizeLimitEndpoint {
            inner: ep,
            max_size: self.max_size,
        }
    }
}

/// `PostSizeLimit` middleware 包装后的 endpoint。
pub struct PostSizeLimitEndpoint<E> {
    inner: E,
    max_size: u64,
}

impl<E: Endpoint> Endpoint for PostSizeLimitEndpoint<E> {
    type Output = E::Output;

    async fn call(&self, req: Request) -> Result<Self::Output> {
        if req.method() != Method::POST {
            return self.inner.call(req).await;
        }

        let content_length = req
            .headers()
            .typed_get::<headers::ContentLength>()
            .ok_or(SizedLimitError::MissingContentLength)?;

        if content_length.0 > self.max_size {
            return Err(SizedLimitError::PayloadTooLarge.into());
        }

        self.inner.call(req).await
    }
}
