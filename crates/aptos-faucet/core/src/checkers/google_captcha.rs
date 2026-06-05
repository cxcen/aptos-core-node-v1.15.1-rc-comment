// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{CheckerData, CheckerTrait};
use crate::endpoints::{AptosTapError, AptosTapErrorCode, RejectionReason, RejectionReasonCode};
use anyhow::Result;
use aptos_logger::debug;
use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use std::{env, str::FromStr};

const GOOGLE_CAPTCHA_ENDPOINT: &str = "https://www.google.com/recaptcha/api/siteverify";
pub const COMPLETED_CAPTCHA_TOKEN: &str = "COMPLETED_CAPTCHA_TOKEN";

#[derive(Clone, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct KeyString(pub String);

impl std::fmt::Debug for KeyString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "<key hidden>")
    }
}

impl FromStr for KeyString {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(Self(s.to_string()))
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct GoogleCaptchaCheckerConfig {
    pub google_captcha_api_key: KeyString,
}

pub struct CaptchaChecker {
    config: GoogleCaptchaCheckerConfig,
}

impl CaptchaChecker {
    pub fn new(config: GoogleCaptchaCheckerConfig) -> Result<Self> {
        Ok(Self { config })
    }
}

/// Google captcha verify API 的请求体；字段名保持 Google API 约定。
/// 参考：https://developers.google.com/recaptcha/docs/verify#api_request
#[derive(Serialize)]
struct VerifyRequest {
    // tap 与 reCAPTCHA 之间共享的服务端密钥。
    secret: String,
    // reCAPTCHA 客户端返回给用户请求的响应 token。
    response: String,
    // 用户请求的源 IP 地址。
    remoteip: String,
}

#[async_trait]
impl CheckerTrait for CaptchaChecker {
    async fn check(
        &self,
        data: CheckerData,
        _dry_run: bool,
    ) -> Result<Vec<RejectionReason>, AptosTapError> {
        let captcha_token = match data.headers.get(COMPLETED_CAPTCHA_TOKEN) {
            Some(header_value) => header_value.to_str().map_err(|e| {
                AptosTapError::new_with_error_code(e, AptosTapErrorCode::InvalidRequest)
            })?,
            None => {
                return Ok(vec![RejectionReason::new(
                    format!("Captcha header {} not found", COMPLETED_CAPTCHA_TOKEN),
                    RejectionReasonCode::CaptchaInvalid,
                )])
            },
        };

        let verify_result = reqwest::Client::new()
            .post(GOOGLE_CAPTCHA_ENDPOINT)
            // Google captcha API 只接受 form encoded payload。
            .form::<VerifyRequest>(&VerifyRequest {
                secret: self.config.google_captcha_api_key.0.clone(),
                response: captcha_token.to_string(),
                remoteip: data.source_ip.to_string(),
            })
            .send()
            .await
            .map_err(|e| AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError))?;

        let status_code = verify_result.status();
        let resp = verify_result
            .text()
            .await
            .map_err(|e| AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError))?;
        if !status_code.is_success() {
            debug!(
                message = "Google captcha API returned error status code",
                status = status_code.as_str(),
                resp = resp
            );
        } else {
            // 直接用 serde_json 解析响应，便于容忍 Google 返回体里的额外字段。
            let resp: serde_json::Value = serde_json::from_str(resp.as_str()).map_err(|e| {
                AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError)
            })?;

            if resp["success"].as_bool().unwrap_or(false) {
                return Ok(vec![]);
            } else {
                debug!(
                    message = "Invalid captcha token",
                    source_ip = data.source_ip,
                    resp = resp
                );
            }
        };

        Ok(vec![RejectionReason::new(
            "Failed to pass captcha check".to_string(),
            RejectionReasonCode::CaptchaInvalid,
        )])
    }

    fn cost(&self) -> u8 {
        10
    }
}
