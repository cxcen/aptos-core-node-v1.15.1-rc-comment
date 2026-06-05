// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为 Poem 定义 BCS 请求/响应 payload 类型。
//!
//! JSON 已由 Poem 原生支持；这里的包装类型用于让 OpenAPI spec 能准确表达
//! `application/x.aptos.*+bcs` 这类二进制请求体和响应体。API 层只负责接收、
//! 透传或序列化这些字节，具体交易是否执行、状态是否存在仍由 mempool、VM
//! 和 storage 后续路径决定。

// 旧实现曾让 Bcs payload 持有泛型 T，而不是统一的 Vec<u8>。改为字节容器后，
// endpoint 可以先完成大小限制和 Content-Type 匹配，再由具体逻辑决定反序列化
// 成交易、view request 或原始状态 key。背景见：
// https://github.com/aptos-labs/aptos-core/issues/2277。

use aptos_api_types::mime_types::BCS;
use poem::{http::header, FromRequest, IntoResponse, Request, RequestBody, Response, Result};
use poem_openapi::{
    impl_apirequest_for_payload,
    payload::{ParsePayload, Payload},
    registry::{MetaMediaType, MetaResponse, MetaResponses, MetaSchemaRef, Registry},
    types::Type,
    ApiResponse,
};
use std::ops::{Deref, DerefMut};

/// 包含 BCS 编码字节的 payload 包装类型。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct Bcs(pub Vec<u8>);

impl Deref for Bcs {
    type Target = Vec<u8>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for Bcs {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Payload for Bcs {
    const CONTENT_TYPE: &'static str = BCS;

    fn schema_ref() -> MetaSchemaRef {
        Vec::<u8>::schema_ref()
    }

    #[allow(unused_variables)]
    fn register(registry: &mut Registry) {
        Vec::<u8>::register(registry);
    }
}

impl ParsePayload for Bcs {
    const IS_REQUIRED: bool = true;

    async fn from_request(request: &Request, body: &mut RequestBody) -> Result<Self> {
        let data = Vec::<u8>::from_request(request, body).await?;
        Ok(Self(data))
    }
}

impl IntoResponse for Bcs {
    fn into_response(self) -> Response {
        Response::builder()
            .header(header::CONTENT_TYPE, Self::CONTENT_TYPE)
            .body(self.0)
    }
}

impl ApiResponse for Bcs {
    fn meta() -> MetaResponses {
        MetaResponses {
            responses: vec![MetaResponse {
                description: "BCS: Binary Canonical Serialization",
                status: Some(200),
                content: vec![MetaMediaType {
                    content_type: Self::CONTENT_TYPE,
                    schema: Self::schema_ref(),
                }],
                headers: vec![],
            }],
        }
    }

    fn register(registry: &mut Registry) {
        Vec::<u8>::register(registry);
    }
}

impl_apirequest_for_payload!(Bcs);
