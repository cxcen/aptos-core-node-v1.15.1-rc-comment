// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos API 响应和错误处理约定。
//!
//! 每个 endpoint 的返回类型都应是 `poem::Result<MyResponse<T>, MyError>`。
//! 其中 `MyResponse` 是 `ApiResponse`，只列出该 endpoint 实际可能返回的成功
//! 状态码；错误类型也同样只描述该 endpoint 实际可能返回的错误状态码。这样
//! OpenAPI spec 能准确表达 API 行为。
//!
//! 每个 endpoint 都应根据客户端 `Accept` header 返回 JSON 或 BCS；未提供时默认
//! JSON。JSON 路径通常会把链上字节解析成 API 类型，BCS 路径则尽量保留已编码字节。
//!
//! POST endpoint 可根据 `Content-Type` 接收 JSON 或 BCS 请求体。API 层只负责解析、
//! 大小限制、输入校验和错误映射；交易 submit/simulate 的最终执行、排序和上链由
//! mempool、consensus、VM 与 storage 后续链路决定。
//!
//! 如果返回 BCS，能直接从 DB 取出字节时应尽量避免额外处理，以减少解析成本并保留
//! 存储中的规范编码。
//!
//! API 内部很多函数都会返回错误。如果统一返回 `anyhow::Error` 这类不透明类型，
//! 调用方会丢失“应该映射到哪个 HTTP 状态码”的上下文。本模块用 trait 和宏把
//! 可返回状态码编码进类型边界，让内部函数和 endpoint 在编译期保持一致。
//! 更多细节见 `generate_error_traits` 及其调用点。

// TODO: https://github.com/aptos-labs/aptos-core/issues/2279

use super::{accept_type::AcceptType, bcs_payload::Bcs};
use aptos_api_types::{Address, AptosError, AptosErrorCode, HashValue, LedgerInfo};
use move_core_types::{
    identifier::{IdentStr, Identifier},
    language_storage::StructTag,
};
use poem_openapi::{payload::Json, types::ToJSON, ResponseContent};
use serde_json::Value;
use std::fmt::Display;

/// API 响应内容的两种输出形态。
#[derive(ResponseContent)]
pub enum AptosResponseContent<T: ToJSON + Send + Sync> {
    /// JSON 响应持有结构化值 `T`，在 Poem 响应阶段序列化为 JSON。
    Json(Json<T>),

    /// BCS 响应持有字节。字节可能来自内部 Rust 类型序列化，也可能直接来自 storage。
    Bcs(Bcs),
}

/// 所有 API error response 都需要实现的公共接口。
///
/// 通常由 `generate_error_response` 自动实现。调用方主要通过它访问内部
/// `AptosError`，以便补充 VM 状态或 ledger header 相关信息。
pub trait AptosErrorResponse {
    fn inner_mut(&mut self) -> &mut AptosError;
}

/// 为给定状态码定义错误构造 trait。
///
/// 每个 trait 都提供若干 helper，用指定 HTTP 状态码和 `AptosErrorCode` 构造错误。
/// 内部函数通过这些 trait bound 表达“我可能返回哪些状态码”。例如 failpoint
/// 只能返回内部错误，其签名可以写成：
/// fn fail_point_poem<E: InternalError>(name: &str) -> anyhow::Result<(), E>
/// 该宏应在全 API 范围内调用一次并包含所有使用到的状态。每个生成 trait 都要求
/// 实现者同时实现 `AptosErrorResponse`，避免每个函数重复写额外 bound。
#[macro_export]
macro_rules! generate_error_traits {
    ($($trait_name:ident),*) => {
        paste::paste! {
        $(
        pub trait [<$trait_name Error>]: AptosErrorResponse {
            // 构造带 ledger header 和 AptosErrorCode 的错误。
            #[allow(unused)]
            fn [<$trait_name:snake _with_code>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                ledger_info: &aptos_api_types::LedgerInfo,
            ) -> Self where Self: Sized;

            // 构造不带 ledger header 的错误，主要用于请求还没读到 ledger info 的特殊场景。
            #[allow(unused)]
            fn [<$trait_name:snake _with_code_no_info>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
            ) -> Self where Self: Sized;

            #[allow(unused)]
            fn [<$trait_name:snake _with_optional_vm_status_and_ledger_info>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                vm_status: Option<aptos_types::vm_status::StatusCode>,
                ledger_info: Option<&aptos_api_types::LedgerInfo>
            ) -> Self where Self: Sized;

            #[allow(unused)]
            fn [<$trait_name:snake _with_vm_status>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                vm_status: aptos_types::vm_status::StatusCode,
                ledger_info: &aptos_api_types::LedgerInfo
            ) -> Self where Self: Sized;

            #[allow(unused)]
            fn [<$trait_name:snake _from_aptos_error>](
                aptos_error: aptos_api_types::AptosError,
                ledger_info: &aptos_api_types::LedgerInfo
            ) -> Self where Self: Sized;
        }
        )*
        }
    };
}

/// 为 Poem endpoint 生成错误响应 enum、`From` 实现和状态码 trait 实现。
///
/// 生成的响应类型只包含调用点列出的状态码，OpenAPI spec 因此能展示精确的错误
/// 集合。每个状态码还会实现 `generate_error_traits` 中对应的 trait，供内部
/// 函数用类型边界表达错误映射能力。
#[macro_export]
macro_rules! generate_error_response {
    ($enum_name:ident, $(($status:literal, $name:ident)),*) => {
        // 使用 paste 生成与响应 enum 配套的标识符。
        paste::paste! {

        // 生成名为 `enum_name` 的错误响应 enum；每个传入状态码对应一个 variant。
        #[derive(Debug, poem_openapi::ApiResponse)]
        pub enum $enum_name {
            $(
            #[oai(status = $status)]
            $name(poem_openapi::payload::Json<Box<aptos_api_types::AptosError>>,
                // header 最终都会序列化为字符串，因此这里使用普通 u64 而不是 U64 包装。
                /// 当前链的 chain ID。
                #[oai(header = "X-Aptos-Chain-Id")] Option<u8>,
                /// 当前链的 latest ledger version。
                #[oai(header = "X-Aptos-Ledger-Version")] Option<u64>,
                /// 当前节点仍保留的最老 ledger version。
                #[oai(header = "X-Aptos-Ledger-Oldest-Version")] Option<u64>,
                /// 当前 ledger timestamp，单位 microseconds。
                #[oai(header = "X-Aptos-Ledger-TimestampUsec")] Option<u64>,
                /// 当前 epoch。
                #[oai(header = "X-Aptos-Epoch")] Option<u64>,
                /// 当前 block height。
                #[oai(header = "X-Aptos-Block-Height")] Option<u64>,
                /// 当前节点仍保留的最老 block height。
                #[oai(header = "X-Aptos-Oldest-Block-Height")] Option<u64>,
                /// 本次调用消耗的 gas，主要用于 view function 或模拟类接口。
                #[oai(header = "X-Aptos-Gas-Used")] Option<u64>,
                /// 当前 epoch 的交易加密 key，十六进制编码。
                #[oai(header = "X-Aptos-Txn-Encryption-Key")] Option<String>,
            ),
            )*
        }

        // 为每个状态码实现对应 error trait。例如宏调用包含 Internal 和 BadRequest 时，
        // 会生成 internal_with_code、bad_request_with_code 等 helper。
        $(
        impl $crate::response::[<$name Error>] for $enum_name {
            fn [<$name:snake _with_code>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                ledger_info: &aptos_api_types::LedgerInfo
            )-> Self where Self: Sized {
                let error = aptos_api_types::AptosError::new_with_error_code(err, error_code);
                let payload = poem_openapi::payload::Json(Box::new(error));

                Self::from($enum_name::$name(
                    payload,
                    Some(ledger_info.chain_id),
                    Some(ledger_info.ledger_version.into()),
                    Some(ledger_info.oldest_ledger_version.into()),
                    Some(ledger_info.ledger_timestamp.into()),
                    Some(ledger_info.epoch.into()),
                    Some(ledger_info.block_height.into()),
                    Some(ledger_info.oldest_block_height.into()),
                    None,
                    ledger_info.txn_encryption_key.clone(),
                ))
            }

            fn [<$name:snake _with_code_no_info>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
            )-> Self where Self: Sized {
                let error = aptos_api_types::AptosError::new_with_error_code(err, error_code);
                let payload = poem_openapi::payload::Json(Box::new(error));

                Self::from($enum_name::$name(
                    payload,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                    None,
                ))
            }
            fn [<$name:snake _with_optional_vm_status_and_ledger_info>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                vm_status: Option<aptos_types::vm_status::StatusCode>,
                ledger_info: Option<&aptos_api_types::LedgerInfo>
            ) -> Self where Self: Sized {
                let error = if let Some(vm_status) = vm_status {
                    aptos_api_types::AptosError::new_with_vm_status(err, error_code, vm_status)
                } else {
                    aptos_api_types::AptosError::new_with_error_code(err, error_code)
                };
                let payload = poem_openapi::payload::Json(Box::new(error));
                Self::from($enum_name::$name(
                    payload,
                    ledger_info.map(|info| info.chain_id),
                    ledger_info.map(|info| info.ledger_version.into()),
                    ledger_info.map(|info| info.oldest_ledger_version.into()),
                    ledger_info.map(|info| info.ledger_timestamp.into()),
                    ledger_info.map(|info| info.epoch.into()),
                    ledger_info.map(|info| info.block_height.into()),
                    ledger_info.map(|info| info.oldest_block_height.into()),
                    None,
                    ledger_info.and_then(|info| info.txn_encryption_key.clone()),
                ))
            }

            fn [<$name:snake _with_vm_status>]<Err: std::fmt::Display>(
                err: Err,
                error_code: aptos_api_types::AptosErrorCode,
                vm_status: aptos_types::vm_status::StatusCode,
                ledger_info: &aptos_api_types::LedgerInfo
            ) -> Self where Self: Sized {
                let error = aptos_api_types::AptosError::new_with_vm_status(err, error_code, vm_status);
                let payload = poem_openapi::payload::Json(Box::new(error));
                Self::from($enum_name::$name(
                    payload,
                    Some(ledger_info.chain_id),
                    Some(ledger_info.ledger_version.into()),
                    Some(ledger_info.oldest_ledger_version.into()),
                    Some(ledger_info.ledger_timestamp.into()),
                    Some(ledger_info.epoch.into()),
                    Some(ledger_info.block_height.into()),
                    Some(ledger_info.oldest_block_height.into()),
                    None,
                    ledger_info.txn_encryption_key.clone(),
                ))
            }

            fn [<$name:snake _from_aptos_error>](
                aptos_error: aptos_api_types::AptosError,
                ledger_info: &aptos_api_types::LedgerInfo
            ) -> Self where Self: Sized {
                let payload = poem_openapi::payload::Json(Box::new(aptos_error));
                Self::from($enum_name::$name(
                    payload,
                    Some(ledger_info.chain_id),
                    Some(ledger_info.ledger_version.into()),
                    Some(ledger_info.oldest_ledger_version.into()),
                    Some(ledger_info.ledger_timestamp.into()),
                    Some(ledger_info.epoch.into()),
                    Some(ledger_info.block_height.into()),
                    Some(ledger_info.oldest_block_height.into()),
                    None,
                    ledger_info.txn_encryption_key.clone(),
                ))
            }
        }
        )*
        }

        // 暴露内部 AptosError 的可变引用，供上层补充 VM 状态等字段。
        impl $crate::response::AptosErrorResponse for $enum_name {
            fn inner_mut(&mut self) -> &mut aptos_api_types::AptosError {
                match self {
                    $(
                    $enum_name::$name(poem_openapi::payload::Json(inner),
                        _chain_id,
                        _ledger_version,
                        _oldest_ledger_version,
                        _ledger_timestamp,
                        _epoch,
                        _block_height,
                        _oldest_block_height,
                        _gas_used,
                        _encryption_key,
                    ) => &mut *inner,
                    )*
                }
            }
        }

        impl std::error::Error for $enum_name {}

        impl std::fmt::Display for $enum_name {
            fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                write!(f, "{:?}", self)
            }
        }
    };
}

/// 为 Poem endpoint 生成成功响应 enum 及相关转换实现。
///
/// 生成类型只包含调用点声明的成功状态码，OpenAPI spec 因此能准确展示 endpoint
/// 的成功响应集合。宏同时处理 JSON/BCS 响应内容和 Aptos ledger header。
#[macro_export]
macro_rules! generate_success_response {
    ($enum_name:ident, $(($status:literal, $name:ident)),*) => {
        // 使用 paste 生成与响应 enum 配套的状态 enum 名称。
        paste::paste! {

        // 生成名为 `enum_name` 的成功响应 enum；每个传入状态码对应一个 variant。
        #[derive(poem_openapi::ApiResponse)]
        pub enum $enum_name<T: poem_openapi::types::ToJSON + Send + Sync> {
            $(
            #[oai(status = $status)]
            $name(
                // header 最终都会序列化为字符串，因此这里使用普通 u64 而不是 U64 包装。
                $crate::response::AptosResponseContent<T>,
                /// 当前链的 chain ID。
                #[oai(header = "X-Aptos-Chain-Id")] u8,
                /// 当前链的 latest ledger version。
                #[oai(header = "X-Aptos-Ledger-Version")] u64,
                /// 当前节点仍保留的最老 ledger version。
                #[oai(header = "X-Aptos-Ledger-Oldest-Version")] u64,
                /// 当前 ledger timestamp，单位 microseconds。
                #[oai(header = "X-Aptos-Ledger-TimestampUsec")] u64,
                /// 当前 epoch。
                #[oai(header = "X-Aptos-Epoch")] u64,
                /// 当前 block height。
                #[oai(header = "X-Aptos-Block-Height")] u64,
                /// 当前节点仍保留的最老 block height。
                #[oai(header = "X-Aptos-Oldest-Block-Height")] u64,
                /// 本次调用消耗的 gas，主要用于 view function 或模拟类接口。
                #[oai(header = "X-Aptos-Gas-Used")] Option<u64>,
                /// cursor 分页接口返回的下一页游标。
                ///
                /// 调用方应把它传给后续请求的 `start` 字段来继续读取下一页。
                #[oai(header = "X-Aptos-Cursor")] Option<String>,
                /// 当前 epoch 的交易加密 key，十六进制编码。
                #[oai(header = "X-Aptos-Txn-Encryption-Key")] Option<String>,
            ),
            )*
        }

        // 生成响应类型支持的状态码 enum；例如 MyResponse 会生成 MyResponseStatus。
        pub enum [<$enum_name Status>] {
            $(
            $name,
            )*
        }

        // 从 AptosResponseContent 构造响应，并统一附带 ledger header。
        // 其他 From impl 会复用这里的分发逻辑。
        impl <T: poem_openapi::types::ToJSON + Send + Sync> From<($crate::response::AptosResponseContent<T>, &aptos_api_types::LedgerInfo, [<$enum_name Status>])>
            for $enum_name<T>
        {
            fn from(
                (value, ledger_info, status): (
                    $crate::response::AptosResponseContent<T>,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>]
                ),
            ) -> Self {
                match status {
                    $(
                    [<$enum_name Status>]::$name => {
                        $enum_name::$name(
                            value,
                            ledger_info.chain_id,
                            ledger_info.ledger_version.into(),
                            ledger_info.oldest_ledger_version.into(),
                            ledger_info.ledger_timestamp.into(),
                            ledger_info.epoch.into(),
                            ledger_info.block_height.into(),
                            ledger_info.oldest_block_height.into(),
                            None,
                            None,
                            ledger_info.txn_encryption_key.clone(),
                        )
                    },
                    )*
                }
            }
        }

        // 从 Json<T> 构造响应内容。
        impl<T: poem_openapi::types::ToJSON + Send + Sync> From<(poem_openapi::payload::Json<T>, &aptos_api_types::LedgerInfo, [<$enum_name Status>])>
            for $enum_name<T>
        {
            fn from(
                (value, ledger_info, status): (poem_openapi::payload::Json<T>, &aptos_api_types::LedgerInfo, [<$enum_name Status>]),
            ) -> Self {
                let content = $crate::response::AptosResponseContent::Json(value);
                Self::from((content, ledger_info, status))
            }
        }

        // 从 BCS 字节构造响应内容。
        impl<T: poem_openapi::types::ToJSON + Send + Sync> From<($crate::bcs_payload::Bcs, &aptos_api_types::LedgerInfo, [<$enum_name Status>])>
            for $enum_name<T>
        {
            fn from(
                (value, ledger_info, status): (
                    $crate::bcs_payload::Bcs,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>]
                ),
            ) -> Self {
                let content = $crate::response::AptosResponseContent::Bcs(value);
                Self::from((content, ledger_info, status))
            }
        }

        // 根据 AcceptType 从 Rust 值构造 JSON 或 BCS 响应。BCS 序列化失败时使用
        // 调用方提供的 InternalError 类型映射为 500。
        impl<T: poem_openapi::types::ToJSON + Send + Sync + serde::Serialize> $enum_name<T> {
            pub fn try_from_rust_value<E: $crate::response::InternalError>(
                (value, ledger_info, status, accept_type): (
                    T,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>],
                    &$crate::accept_type::AcceptType
                ),
            ) -> Result<Self, E> {
                match accept_type {
                    AcceptType::Bcs => Ok(Self::from((
                        $crate::bcs_payload::Bcs(
                            bcs::to_bytes(&value)
                                .map_err(|e| E::internal_with_code(
                                    e,
                                    aptos_api_types::AptosErrorCode::InternalError,
                                    ledger_info
                                ))?
                        ),
                        ledger_info,
                        status
                    ))),
                    AcceptType::Json => Ok(Self::from((
                        poem_openapi::payload::Json(value),
                        ledger_info,
                        status
                    ))),
                }
            }

           pub fn try_from_json<E: $crate::response::InternalError>(
                (value, ledger_info, status): (
                    T,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>],
                ),
            ) -> Result<Self, E> {
               Ok(Self::from((
                    poem_openapi::payload::Json(value),
                    ledger_info,
                    status
               )))
            }

            pub fn try_from_bcs<B: serde::Serialize, E: $crate::response::InternalError>(
                (value, ledger_info, status): (
                    B,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>],
                ),
            ) -> Result<Self, E> {
               Ok(Self::from((
                    $crate::bcs_payload::Bcs(
                        bcs::to_bytes(&value)
                            .map_err(|e| E::internal_with_code(
                                e,
                                aptos_api_types::AptosErrorCode::InternalError,
                                ledger_info
                            ))?
                    ),
                    ledger_info,
                    status
               )))
            }

            pub fn try_from_encoded<E: $crate::response::InternalError>(
                (value, ledger_info, status): (
                    Vec<u8>,
                    &aptos_api_types::LedgerInfo,
                    [<$enum_name Status>],
                ),
            ) -> Result<Self, E> {
               Ok(Self::from((
                    $crate::bcs_payload::Bcs(
                        value
                    ),
                    ledger_info,
                    status
               )))
            }

            pub fn with_cursor(mut self, new_cursor: Option<aptos_types::state_store::state_key::StateKey>) -> Self {
                match self {
                    $(
                    [<$enum_name>]::$name(_, _, _, _, _, _, _, _, _, ref mut cursor, _) => {
                        *cursor = new_cursor.map(|c| aptos_api_types::StateKeyWrapper::from(c).to_string());
                    }
                    )*
                }
                self
            }

            pub fn with_gas_used(mut self, new_gas_used: Option<u64>) -> Self {
                match self {
                    $(
                    [<$enum_name>]::$name(_, _, _, _, _, _, _, _, ref mut gas_used, _, _) => {
                        *gas_used = new_gas_used;
                    }
                    )*
                }
                self
            }
        }
        }
    };
}

// 生成只包含 200 的通用成功响应类型。
generate_success_response!(BasicResponse, (200, Ok));

// 为所有 API 使用到的错误状态生成构造 trait；具体错误响应只实现自己声明的状态。
generate_error_traits!(
    BadRequest,
    Gone,
    NotFound,
    Forbidden,
    PayloadTooLarge,
    Internal,
    InsufficientStorage,
    ServiceUnavailable
);

// 把常见查询类错误组合成一个 bound，减少函数签名重复。
pub trait StdApiError: NotFoundError + GoneError + InternalError + ServiceUnavailableError {}
impl<T> StdApiError for T where
    T: NotFoundError + GoneError + InternalError + ServiceUnavailableError
{
}

// 生成通用错误响应类型；用于不需要 404/410 的基础 endpoint。
generate_error_response!(
    BasicError,
    (400, BadRequest),
    (403, Forbidden),
    (500, Internal),
    (503, ServiceUnavailable)
);

// 简化 endpoint 签名：成功用 BasicResponse，错误用 BasicError。
pub type BasicResult<T> = poem::Result<BasicResponse<T>, BasicError>;

// 查询类 endpoint 使用的通用错误响应，额外支持 404 和 410。
generate_error_response!(
    BasicErrorWith404,
    (400, BadRequest),
    (403, Forbidden),
    (404, NotFound),
    (410, Gone),
    (500, Internal),
    (503, ServiceUnavailable)
);
pub type BasicResultWith404<T> = poem::Result<BasicResponse<T>, BasicErrorWith404>;

// 构造资源未找到类 404 的通用 helper；错误字符串保持对外兼容。
pub fn build_not_found<S: Display, E: NotFoundError>(
    resource: &str,
    identifier: S,
    error_code: AptosErrorCode,
    ledger_info: &LedgerInfo,
) -> E {
    E::not_found_with_code(
        format!("{} not found by {}", resource, identifier),
        error_code,
        ledger_info,
    )
}

pub fn json_api_disabled<S: Display, E: ForbiddenError>(identifier: S) -> E {
    E::forbidden_with_code_no_info(
        format!(
            "{} with JSON output is disabled on this endpoint",
            identifier
        ),
        AptosErrorCode::ApiDisabled,
    )
}

pub fn bcs_api_disabled<S: Display, E: ForbiddenError>(identifier: S) -> E {
    E::forbidden_with_code_no_info(
        format!(
            "{} with BCS output is disabled on this endpoint",
            identifier
        ),
        AptosErrorCode::ApiDisabled,
    )
}

pub fn api_disabled<S: Display, E: ForbiddenError>(identifier: S) -> E {
    E::forbidden_with_code_no_info(
        format!("{} is disabled on this endpoint", identifier),
        AptosErrorCode::ApiDisabled,
    )
}

pub fn api_forbidden<S: Display, E: ForbiddenError>(identifier: S, extra_help: S) -> E {
    E::forbidden_with_code_no_info(
        format!("{} is not allowed. {}", identifier, extra_help),
        AptosErrorCode::ApiDisabled,
    )
}

pub fn version_not_found<E: NotFoundError>(ledger_version: u64, ledger_info: &LedgerInfo) -> E {
    build_not_found(
        "Ledger version",
        format!("Ledger version({})", ledger_version),
        AptosErrorCode::VersionNotFound,
        ledger_info,
    )
}

pub fn transaction_not_found_by_version<E: NotFoundError>(
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Transaction",
        format!("Ledger version({})", ledger_version),
        AptosErrorCode::TransactionNotFound,
        ledger_info,
    )
}

pub fn transaction_not_found_by_hash<E: NotFoundError>(
    hash: HashValue,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Transaction",
        format!("Transaction hash({})", hash),
        AptosErrorCode::TransactionNotFound,
        ledger_info,
    )
}

pub fn version_pruned<E: GoneError>(ledger_version: u64, ledger_info: &LedgerInfo) -> E {
    E::gone_with_code(
        format!("Ledger version({}) has been pruned", ledger_version),
        AptosErrorCode::VersionPruned,
        ledger_info,
    )
}

pub fn account_not_found<E: NotFoundError>(
    address: Address,
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Account",
        format!(
            "Address({}) and Ledger version({})",
            address, ledger_version
        ),
        AptosErrorCode::AccountNotFound,
        ledger_info,
    )
}

pub fn resource_not_found<E: NotFoundError>(
    address: Address,
    struct_tag: &StructTag,
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Resource",
        format!(
            "Address({}), Struct tag({}) and Ledger version({})",
            address,
            struct_tag.to_canonical_string(),
            ledger_version
        ),
        AptosErrorCode::ResourceNotFound,
        ledger_info,
    )
}

pub fn module_not_found<E: NotFoundError>(
    address: Address,
    module_name: &IdentStr,
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Module",
        format!(
            "Address({}), Module name({}) and Ledger version({})",
            address, module_name, ledger_version
        ),
        AptosErrorCode::ModuleNotFound,
        ledger_info,
    )
}

pub fn struct_field_not_found<E: NotFoundError>(
    address: Address,
    struct_tag: &StructTag,
    field_name: &Identifier,
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Struct Field",
        format!(
            "Address({}), Struct tag({}), Field name({}) and Ledger version({})",
            address,
            struct_tag.to_canonical_string(),
            field_name,
            ledger_version
        ),
        AptosErrorCode::StructFieldNotFound,
        ledger_info,
    )
}

pub fn table_item_not_found<E: NotFoundError>(
    table_handle: Address,
    table_key: &Value,
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Table Item",
        format!(
            "Table handle({}), Table key({}) and Ledger version({})",
            table_handle, table_key, ledger_version
        ),
        AptosErrorCode::TableItemNotFound,
        ledger_info,
    )
}

pub fn block_not_found_by_height<E: NotFoundError>(
    block_height: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Block",
        format!("Block height({})", block_height,),
        AptosErrorCode::BlockNotFound,
        ledger_info,
    )
}

pub fn block_not_found_by_version<E: NotFoundError>(
    ledger_version: u64,
    ledger_info: &LedgerInfo,
) -> E {
    build_not_found(
        "Block",
        format!("Ledger version({})", ledger_version,),
        AptosErrorCode::BlockNotFound,
        ledger_info,
    )
}

pub fn block_pruned_by_height<E: GoneError>(block_height: u64, ledger_info: &LedgerInfo) -> E {
    E::gone_with_code(
        format!("Block({}) has been pruned", block_height),
        AptosErrorCode::BlockPruned,
        ledger_info,
    )
}
