// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::Result;
use aptos_types::jwks::jwk::JWK;
use http::header::COOKIE;
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize)]
struct OpenIDConfiguration {
    /// OpenID configuration 中的 issuer 字段；当前工具只解析但不做外部身份判断。
    issuer: String,
    /// OpenID configuration 暴露的 `jwks_uri` 字段。
    jwks_uri: String,
}

#[derive(Serialize, Deserialize)]
struct JWKsResponse {
    /// JWKS response 的 `keys` 数组，元素保持 JSON 形态后交给 `JWK::from` 转换。
    keys: Vec<serde_json::Value>,
}

/// 给定 JWK URL，抓取并解析其中的 JWK 集合。
///
/// 如果传入 validator 地址，会把它作为 cookie payload 发送；该可选逻辑只用于
/// `jwk_consensus_basic` 等 smoke test，方便测试 provider 返回按 validator 区分的 key。
pub async fn fetch_jwks_from_jwks_uri(
    my_addr: Option<AccountAddress>,
    jwks_uri: &str,
) -> Result<Vec<JWK>> {
    let client = reqwest::Client::new();
    let mut request_builder = client.get(jwks_uri);
    if let Some(addr) = my_addr {
        request_builder = request_builder.header(COOKIE, addr.to_hex());
    }
    let JWKsResponse { keys } = request_builder.send().await?.json().await?;
    let jwks = keys.into_iter().map(JWK::from).collect();
    Ok(jwks)
}

/// 给定 OpenID configuration URL，抓取其中的 `jwks_uri`。
///
/// 该函数只做 HTTP/JSON 获取，不校验 issuer 真实性或 TLS 之外的信任策略；调用方需要在
/// JWK consensus 和链上配置层处理这些边界。
pub async fn fetch_jwks_uri_from_openid_config(config_url: &str) -> Result<String> {
    let client = reqwest::Client::new();
    let OpenIDConfiguration { jwks_uri, .. } = client.get(config_url).send().await?.json().await?;
    Ok(jwks_uri)
}

#[ignore]
#[tokio::test]
async fn test_fetch_real_jwks() {
    let jwks_uri = fetch_jwks_uri_from_openid_config(
        "https://www.facebook.com/.well-known/openid-configuration/",
    )
    .await
    .unwrap();
    let jwks = fetch_jwks_from_jwks_uri(None, jwks_uri.as_str())
        .await
        .unwrap();
    println!("{:?}", jwks);
}
