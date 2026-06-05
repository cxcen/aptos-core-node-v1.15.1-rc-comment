// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::endpoints::{AptosTapError, AptosTapErrorCode};
use anyhow::Result;
use firebase_token::JwkAuth;
use poem::http::{header::AUTHORIZATION, HeaderMap};
use serde::{Deserialize, Serialize};
use std::sync::Arc;

pub const X_IS_JWT_HEADER: &str = "x-is-jwt";

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct FirebaseJwtVerifierConfig {
    pub identity_platform_gcp_project: String,
}

/// Firebase JWT 校验器，验证 `Authorization` header 中的 bearer token。
/// 因为同一个 header 也会被 auth token checker 使用，请求必须额外带上
/// `x-is-jwt`，才能明确选择 JWT 语义。
pub struct FirebaseJwtVerifier {
    pub jwt_verifier: JwkAuth,
}

impl FirebaseJwtVerifier {
    pub async fn new(config: FirebaseJwtVerifierConfig) -> Result<Self> {
        let jwt_verifier = JwkAuth::new(config.identity_platform_gcp_project).await;
        Ok(Self { jwt_verifier })
    }

    /// 先要求请求显式携带 `x-is-jwt`，否则立即拒绝，避免把普通 auth token
    /// 误当成 Firebase JWT。header 存在且 `Authorization` 格式正确后，
    /// 再交给 Firebase 校验；校验成功返回 `sub` 字段，也就是 Firebase UID。
    pub async fn validate_jwt(&self, headers: Arc<HeaderMap>) -> Result<String, AptosTapError> {
        let auth_token = jwt_sub(headers)?;

        let verify = self.jwt_verifier.verify::<JwtClaims>(&auth_token);
        let token_data = match verify.await {
            Some(token_data) => token_data,
            None => {
                return Err(AptosTapError::new(
                    "Failed to verify JWT token".to_string(),
                    AptosTapErrorCode::AuthTokenInvalid,
                ));
            },
        };
        let claims = token_data.claims;

        if !claims.email_verified {
            return Err(AptosTapError::new(
                "The JWT token is not verified".to_string(),
                AptosTapErrorCode::AuthTokenInvalid,
            ));
        }

        Ok(claims.sub)
    }
}

/// 从请求头中取出 JWT 字符串；调用方随后会解析并读取 `sub` 作为 Firebase
/// UID。`x-is-jwt` 必须存在且值为 `"true"`。
pub fn jwt_sub(headers: Arc<HeaderMap>) -> Result<String, AptosTapError> {
    let is_jwt = headers
        .get(X_IS_JWT_HEADER)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .ok_or_else(|| {
            AptosTapError::new(
                format!(
                    "The {} header must be present and set to 'true'",
                    X_IS_JWT_HEADER
                ),
                AptosTapErrorCode::AuthTokenInvalid,
            )
        })?;

    if !is_jwt {
        return Err(AptosTapError::new(
            format!("The {} header must be set to 'true'", X_IS_JWT_HEADER),
            AptosTapErrorCode::AuthTokenInvalid,
        ));
    }

    match headers
        .get(AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split_whitespace().nth(1))
    {
        Some(auth_token) => Ok(auth_token.to_string()),
        None => Err(AptosTapError::new(
            "Either the Authorization header is missing or it is not in the form of 'Bearer <token>'".to_string(),
            AptosTapErrorCode::AuthTokenInvalid,
        )),
    }
}

#[derive(Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct JwtClaims {
    pub aud: String,
    pub exp: i64,
    pub iss: String,
    pub sub: String,
    pub iat: i64,
    pub email: String,
    pub email_verified: bool,
}
