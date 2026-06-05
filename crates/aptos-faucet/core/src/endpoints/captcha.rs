// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 该 API 只服务 faucet 自带的 TapCaptchaChecker；GoogleCaptchaChecker 使用
//! Google verify API，不依赖这里的 `/request_captcha`。

use super::{errors::AptosTapErrorResponse, ApiTags, AptosTapError, AptosTapErrorCode};
use crate::checkers::CaptchaManager;
use futures::lock::Mutex;
use poem::Result;
use poem_openapi::{
    payload::{Binary, Response},
    OpenApi,
};
use std::sync::Arc;

pub struct CaptchaApi {
    pub enabled: bool,
    pub captcha_manager: Arc<Mutex<CaptchaManager>>,
}

pub const CAPTCHA_KEY: &str = "CAPTCHA_KEY";
pub const CAPTCHA_VALUE: &str = "CAPTCHA_VALUE";

#[OpenApi]
impl CaptchaApi {
    /// 发起 captcha 流程。
    ///
    /// 响应体包含需要识别的 captcha 图片，响应 header 中的 `CAPTCHA_KEY`
    /// 必须在后续 `/fund` 请求中连同 `CAPTCHA_VALUE` 一起提交。仅当
    /// TapCaptchaChecker 启用时该端点有意义。
    #[oai(
        path = "/request_captcha",
        method = "get",
        operation_id = "request_captcha",
        response_header(name = "CAPTCHA_KEY", ty = "u32", description = "Captcha key"),
        tag = "ApiTags::Captcha"
    )]
    async fn request_captcha(&self) -> Result<Response<Binary<Vec<u8>>>, AptosTapErrorResponse> {
        if !self.enabled {
            return Err(AptosTapError::new(
                "The CaptchaChecker is not enabled".to_string(),
                AptosTapErrorCode::EndpointNotEnabled,
            )
            .into());
        }
        let mut captcha_manager = self.captcha_manager.lock().await;
        let (key, image) = match captcha_manager.create_challenge() {
            Ok((key, image)) => (key, image),
            Err(e) => {
                return Err(
                    AptosTapError::new_with_error_code(e, AptosTapErrorCode::CheckerError).into(),
                );
            },
        };
        Ok(Response::new(Binary(image)).header(CAPTCHA_KEY, key))
    }
}
