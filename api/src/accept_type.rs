// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_api_types::mime_types::{BCS, JSON};
use poem::{web::Accept, FromRequest, Request, RequestBody, Result};

/// 从请求 `Accept` 头解析出的响应格式。
///
/// REST API 在进入具体 handler 前完成内容协商。这里的选择只影响响应如何呈现：
/// JSON 会把链上字节进一步解析成面向客户端的结构，BCS 则尽量保留存储或内部
/// 类型序列化后的字节，避免额外转换。
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum AcceptType {
    /// 将链上或内部类型转换、解析为 JSON。
    Json,
    /// 尽量直接返回 BCS 字节，减少从数据库读出后的二次解释。
    Bcs,
}

/// 让 endpoint handler 可以把 `AcceptType` 作为普通参数接收。
///
/// 这一步发生在业务逻辑之前，只解析 HTTP 头，不访问存储，也不对交易或状态
/// 查询结果作任何保证。
impl<'a> FromRequest<'a> for AcceptType {
    async fn from_request(request: &'a Request, _body: &mut RequestBody) -> Result<Self> {
        let accept = Accept::from_request_without_body(request).await?;
        parse_accept(&accept)
    }
}

/// 检查 `Accept` 头是否请求了 API 支持的格式。
///
/// 没有显式请求 JSON 或 BCS 时默认返回 JSON；不在这里拒绝未知媒体类型，是为了
/// 保持现有兼容性，由具体 API 的启用开关继续决定是否允许该输出格式。
fn parse_accept(accept: &Accept) -> Result<AcceptType> {
    for mime in &accept.0 {
        if matches!(mime.as_ref(), JSON) {
            return Ok(AcceptType::Json);
        }
        if matches!(mime.as_ref(), BCS) {
            return Ok(AcceptType::Bcs);
        }
    }

    // 未指定可识别格式时保持 REST API 的默认 JSON 响应。
    Ok(AcceptType::Json)
}
