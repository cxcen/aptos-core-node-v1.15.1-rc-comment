// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

mod api;
mod basic;
mod captcha;
mod error_converter;
mod errors;
mod fund;

pub use self::captcha::{CaptchaApi, CAPTCHA_KEY, CAPTCHA_VALUE};
pub use api::build_openapi_service;
pub use basic::BasicApi;
pub use error_converter::convert_error;
pub use errors::{
    AptosTapError, AptosTapErrorCode, RejectionReason, RejectionReasonCode, USE_HELPFUL_ERRORS,
};
pub use fund::{mint, FundApi, FundApiComponents, FundRequest, FundResponse};
use poem_openapi::Tags;

/// OpenAPI spec 中使用的 API 分类。
#[derive(Tags)]
pub enum ApiTags {
    /// 账户注资相关 API。
    Fund,

    /// 通用信息与健康检查。
    General,

    /// Captcha 相关 API。
    Captcha,
}
