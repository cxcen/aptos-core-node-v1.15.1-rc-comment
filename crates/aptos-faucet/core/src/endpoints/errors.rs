// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::middleware::bump_rejection_reason_counters;
use once_cell::sync::OnceCell;
use poem::http::StatusCode;
use poem_openapi::{payload::Json, ApiResponse, Enum, Object};
use std::fmt::Formatter;

pub static USE_HELPFUL_ERRORS: OnceCell<bool> = OnceCell::new();

/// faucet API 的统一错误对象，会作为 JSON 返回给 `/fund` 等 OpenAPI 端点。
/// `message` 是展示文本，`error_code` 是服务内错误分类，`rejection_reasons`
/// 只在业务拒绝场景下携带更细粒度原因。
#[derive(Debug, Clone, Object)]
pub struct AptosTapError {
    /// 错误描述文本。
    pub message: String,
    /// 供程序判断的 faucet 错误码。
    pub error_code: AptosTapErrorCode,
    /// 当请求因 checker 业务规则被拒绝时，记录具体拒绝原因。
    pub rejection_reasons: Vec<RejectionReason>,
    /// 如果已经构造或提交过交易，这里保留相关交易哈希。
    pub txn_hashes: Vec<String>,
}

impl AptosTapError {
    pub fn new(message: String, error_code: AptosTapErrorCode) -> Self {
        if *USE_HELPFUL_ERRORS.get().unwrap_or(&true) {
            Self {
                message,
                error_code,
                rejection_reasons: vec![],
                txn_hashes: vec![],
            }
        } else {
            Self {
                message: "hah hah hah".to_string(),
                error_code: AptosTapErrorCode::YeahNahYeahYeahYeahNahYeahNah,
                rejection_reasons: vec![],
                txn_hashes: vec![],
            }
        }
    }

    pub fn new_with_error_code<ErrorType: std::fmt::Display>(
        error: ErrorType,
        error_code: AptosTapErrorCode,
    ) -> AptosTapError {
        Self::new(format!("{:#}", error), error_code)
    }

    pub fn rejection_reasons(mut self, rejection_reasons: Vec<RejectionReason>) -> Self {
        self.rejection_reasons = rejection_reasons;
        self
    }

    pub fn txn_hashes(mut self, txn_hashes: Vec<String>) -> Self {
        self.txn_hashes = txn_hashes;
        self
    }

    // 业务拒绝中含有 UsageLimitExhausted 时返回 429，并设置 Retry-After。
    pub fn status_and_retry_after(&self) -> (StatusCode, Option<u64>) {
        let (mut status_code, mut retry_after) = (self.error_code.status(), None);
        for rejection_reason in &self.rejection_reasons {
            if rejection_reason.code == RejectionReasonCode::UsageLimitExhausted {
                status_code = StatusCode::TOO_MANY_REQUESTS;
                retry_after = rejection_reason.retry_after;
                break;
            }
        }
        (status_code, retry_after)
    }
}

impl std::fmt::Display for AptosTapError {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Error({}): {}: {:?}",
            self.error_code as u32, self.message, self.rejection_reasons
        )
    }
}

impl std::error::Error for AptosTapError {}

// 该响应类型主要用于 endpoint handler 的 Result 错误分支。
#[derive(Debug, ApiResponse)]
pub enum AptosTapErrorResponse {
    Default(
        StatusCode,
        Json<AptosTapError>,
        #[oai(header = "Retry-After")] Option<u64>,
    ),
}

impl From<AptosTapError> for AptosTapErrorResponse {
    fn from(error: AptosTapError) -> Self {
        // 错误即将返回给客户端时按拒绝原因更新 metrics。
        bump_rejection_reason_counters(&error.rejection_reasons);
        let (status, retry_after) = error.status_and_retry_after();
        Self::Default(status, Json(error), retry_after)
    }
}

/// faucet 内部错误分类，比 HTTP status 更细。Checker 返回的业务拒绝通常是
/// `Rejected`，checker/bypasser 自身异常会分别归入 `CheckerError` 或
/// `BypasserError`。
#[derive(Copy, Clone, Debug, Enum, Eq, PartialEq)]
#[repr(u32)]
pub enum AptosTapErrorCode {
    /// 故意不提供细节的错误码。
    YeahNahYeahYeahYeahNahYeahNah = 1,

    /// 请求本身无效。
    InvalidRequest = 40,

    /// 请求中的待注资账户不存在。
    AccountDoesNotExist = 41,

    /// 请求被业务规则拒绝，详见 `rejection_reasons`。
    Rejected = 42,

    /// 请求中无法解析源 IP。
    SourceIpMissing = 43,

    /// 交易失败，通常是链上前置条件不满足。
    TransactionFailed = 44,

    /// 调用了未启用的端点。
    EndpointNotEnabled = 45,

    /// 请求提供的 auth token 无效。
    AuthTokenInvalid = 46,

    /// 调用 Aptos API 失败。
    AptosApiError = 50,

    /// 某个 Bypasser 自身执行失败。
    BypasserError = 51,

    /// 某个 Checker 自身执行失败。
    CheckerError = 52,

    /// 读取或写入后端存储失败。
    StorageError = 53,

    /// Funder 账户存在余额或可用性问题。
    FunderAccountProblem = 54,

    /// 注资交易等待超时。
    TransactionTimedOut = 55,

    /// 序列化响应失败。
    SerializationError = 56,

    /// 服务已达到最大并发请求上限。
    ServerOverloaded = 57,

    /// 未预期的内部错误。
    InternalError = 58,

    /// 请求的 asset 被禁用，不能 mint。
    AssetDisabled = 59,

    /// Web 框架产生的错误。
    WebFrameworkError = 60,
}

impl AptosTapErrorCode {
    pub fn status(&self) -> StatusCode {
        match self {
            AptosTapErrorCode::InvalidRequest
            | AptosTapErrorCode::AccountDoesNotExist
            | AptosTapErrorCode::EndpointNotEnabled => StatusCode::BAD_REQUEST,
            AptosTapErrorCode::AssetDisabled => StatusCode::GONE,
            AptosTapErrorCode::Rejected
            | AptosTapErrorCode::SourceIpMissing
            | AptosTapErrorCode::TransactionFailed
            | AptosTapErrorCode::AuthTokenInvalid => StatusCode::FORBIDDEN,
            AptosTapErrorCode::AptosApiError
            | AptosTapErrorCode::TransactionTimedOut
            | AptosTapErrorCode::SerializationError
            | AptosTapErrorCode::BypasserError
            | AptosTapErrorCode::CheckerError
            | AptosTapErrorCode::StorageError
            | AptosTapErrorCode::InternalError => StatusCode::INTERNAL_SERVER_ERROR,
            AptosTapErrorCode::ServerOverloaded | AptosTapErrorCode::FunderAccountProblem => {
                StatusCode::SERVICE_UNAVAILABLE
            },
            AptosTapErrorCode::YeahNahYeahYeahYeahNahYeahNah => StatusCode::IM_A_TEAPOT,
            // 该错误码只由 error_converter.rs 使用，正常不会走到这里。
            AptosTapErrorCode::WebFrameworkError => StatusCode::INTERNAL_SERVER_ERROR,
        }
    }
}

#[derive(Debug, Clone, Object)]
pub struct RejectionReason {
    reason: String,
    code: RejectionReasonCode,
    #[oai(skip)]
    pub retry_after: Option<u64>,
}

impl RejectionReason {
    pub fn new(reason: String, code: RejectionReasonCode) -> Self {
        if *USE_HELPFUL_ERRORS.get().unwrap() {
            Self {
                reason,
                code,
                retry_after: None,
            }
        } else {
            Self {
                reason: "keep dreaming mate".to_string(),
                code: RejectionReasonCode::Hehe,
                retry_after: None,
            }
        }
    }

    pub fn retry_after(mut self, retry_after: u64) -> Self {
        self.retry_after = Some(retry_after);
        self
    }

    pub fn get_code(&self) -> RejectionReasonCode {
        self.code
    }
}

// RejectionReasonCode 面向 checker/filter 的分类；前端不一定要逐字展示具体
// reason，但可用这些 code 做本地化、归因和指标聚合。
#[derive(Copy, Clone, Debug, Enum, Eq, Hash, PartialEq)]
#[repr(u32)]
pub enum RejectionReasonCode {
    /// 故意不提供细节的拒绝原因。
    Hehe = 1,

    /// 账户已经存在或已有资金，不符合注资条件。
    AccountAlreadyExists = 100,

    /// 限流 key（IP 或 Firebase UID）已耗尽当日额度。
    UsageLimitExhausted = 101,

    /// 源 IP 命中 blocklist。
    IpInBlocklist = 102,

    /// 请求来源被判定为 VPN。
    RequestFromVpn = 103,

    /// 请求来源被判定为云服务出口。
    RequestFromCloud = 104,

    /// 请求未包含必需的 magic header 或值不匹配。
    MagicHeaderIncorrect = 105,

    /// captcha 缺失或答案不正确。
    CaptchaInvalid = 106,

    /// auth token 缺失、格式无效，或不在服务端 allowlist 中。
    AuthTokenInvalid = 107,

    /// `Referer` 命中 blocklist。
    RefererBlocklisted = 108,
}
