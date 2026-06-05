// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use poem::{
    endpoint::{make_sync, Endpoint},
    Response,
};
use poem_openapi::{OpenApi, OpenApiService, Webhook};

/// 获取 OpenAPI spec 字符串。
///
/// 这里保留自定义实现，是因为 poem-openapi 2.0.11 之后会在 content type 中追加
/// `charset`，这会影响当前 `Accept` 解析逻辑、部分代码生成器和 spec 页面。
/// 因此在返回前去掉 `; charset=utf-8`。
pub fn get_spec<T, W>(service: &OpenApiService<T, W>, yaml: bool) -> String
where
    T: OpenApi,
    W: Webhook,
{
    let spec = if yaml {
        service.spec_yaml()
    } else {
        service.spec()
    };
    spec.replace("; charset=utf-8", "")
}

/// 创建返回 JSON OpenAPI spec 的 endpoint。
///
/// 使用自定义 `get_spec`，确保 content type 中不会出现当前客户端不兼容的 charset。
pub fn spec_endpoint_json<T, W>(service: &OpenApiService<T, W>) -> impl Endpoint + use<T, W>
where
    T: OpenApi,
    W: Webhook,
{
    let spec = get_spec(service, false);
    make_sync(move |_| {
        Response::builder()
            .content_type("application/json")
            .body(spec.clone())
    })
}

/// 创建返回 YAML OpenAPI spec 的 endpoint。
///
/// 使用自定义 `get_spec`，确保 content type 中不会出现当前客户端不兼容的 charset。
pub fn spec_endpoint_yaml<T, W>(service: &OpenApiService<T, W>) -> impl Endpoint + use<T, W>
where
    T: OpenApi,
    W: Webhook,
{
    let spec = get_spec(service, true);
    make_sync(move |_| {
        Response::builder()
            .content_type("application/x-yaml")
            .header("Content-Disposition", "inline; filename=\"spec.yaml\"")
            .body(spec.clone())
    })
}
