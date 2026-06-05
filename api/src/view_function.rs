// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    bcs_payload::Bcs,
    context::{api_spawn_blocking, FunctionStats},
    failpoint::fail_point_poem,
    response::{
        BadRequestError, BasicErrorWith404, BasicResponse, BasicResponseStatus, BasicResultWith404,
        ForbiddenError, InternalError,
    },
    ApiTags, Context,
};
use anyhow::Context as anyhowContext;
use aptos_api_types::{
    AptosErrorCode, AsConverter, MoveValue, ViewFunction, ViewRequest, MAX_RECURSIVE_TYPES_ALLOWED,
    U64,
};
use aptos_bcs_utils::serialize_uleb128;
use aptos_types::{state_store::StateView, transaction::ViewFunctionError, vm_status::StatusCode};
use aptos_vm::AptosVM;
use itertools::Itertools;
use move_core_types::language_storage::TypeTag;
use poem_openapi::{param::Query, payload::Json, ApiRequest, OpenApi};
use std::sync::Arc;

/// 执行 Move view function 的 API。
///
/// view function 使用指定 ledger version 的 `StateView` 在本节点本地只读执行。
/// API 层负责解析 JSON/BCS 请求、校验过滤器和 gas 上限、转换 VM 错误与返回值；
/// 它不会提交写集，也不代表任何交易会进入 mempool 或最终上链。
#[derive(Clone)]
pub struct ViewFunctionApi {
    pub context: Arc<Context>,
}

pub fn convert_view_function_error(
    error: &ViewFunctionError,
    state_view: &impl StateView,
    context: &Context,
) -> (String, Option<StatusCode>) {
    match error {
        ViewFunctionError::MoveAbort(status, vm_error_code) => {
            let vm_status = state_view
                .as_converter(context.db.clone(), context.indexer_reader.clone())
                .explain_vm_status(status, None);
            (vm_status, *vm_error_code)
        },
        ViewFunctionError::ErrorMessage(message, vm_error_code) => {
            (message.clone(), *vm_error_code)
        },
    }
}

#[derive(ApiRequest, Debug)]
pub enum ViewFunctionRequest {
    #[oai(content_type = "application/json")]
    Json(Json<ViewRequest>),

    #[oai(content_type = "application/x.aptos.view_function+bcs")]
    Bcs(Bcs),
}

#[OpenApi]
impl ViewFunctionApi {
    /// 执行模块中的 view function。
    ///
    /// 使用给定类型参数和位置参数执行 Move view function，并返回只读执行结果。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/view",
        method = "post",
        operation_id = "view",
        tag = "ApiTags::View"
    )]
    async fn view_function(
        &self,
        accept_type: AcceptType,
        /// 携带函数、类型参数和位置参数的 view function 请求。
        request: ViewFunctionRequest,
        /// 用于构造只读 state view 的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<Vec<MoveValue>> {
        fail_point_poem("endpoint_view_function")?;
        self.context
            .check_api_output_enabled("View function", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || view_request(context, accept_type, request, ledger_version))
            .await
    }
}

fn view_request(
    context: Arc<Context>,
    accept_type: AcceptType,
    request: ViewFunctionRequest,
    ledger_version: Query<Option<U64>>,
) -> BasicResultWith404<Vec<MoveValue>> {
    // 读取 latest ledger info 并校验请求的 lookup version 是否仍可由本节点提供。
    let (ledger_info, requested_version) = context
        .get_latest_ledger_info_and_verify_lookup_version(ledger_version.map(|inner| inner.0))?;

    let state_view = context
        .state_view_at_version(requested_version)
        .map_err(|err| {
            BasicErrorWith404::bad_request_with_code(
                err,
                AptosErrorCode::InternalError,
                &ledger_info,
            )
        })?;

    let view_function: ViewFunction = match request {
        ViewFunctionRequest::Json(data) => state_view
            .as_converter(context.db.clone(), context.indexer_reader.clone())
            .convert_view_function(data.0)
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    &ledger_info,
                )
            })?,
        ViewFunctionRequest::Bcs(data) => {
            bcs::from_bytes_with_limit(data.0.as_slice(), MAX_RECURSIVE_TYPES_ALLOWED as usize)
                .context("Failed to deserialize input into ViewRequest")
                .map_err(|err| {
                    BasicErrorWith404::bad_request_with_code(
                        err,
                        AptosErrorCode::InvalidInput,
                        &ledger_info,
                    )
                })?
        },
    };

    // view filter 是 API 接入层白名单；未通过时不会调用 VM。
    if !context.node_config.api.view_filter.allows(
        view_function.module.address(),
        view_function.module.name().as_str(),
        view_function.function.as_str(),
    ) {
        return Err(BasicErrorWith404::forbidden_with_code_no_info(
            format!(
                "Function {}::{} is not allowed",
                view_function.module, view_function.function
            ),
            AptosErrorCode::InvalidInput,
        ));
    }

    let output = AptosVM::execute_view_function(
        &state_view,
        view_function.module.clone(),
        view_function.function.clone(),
        view_function.ty_args.clone(),
        view_function.args.clone(),
        context.node_config.api.max_gas_view_function,
    );

    let values = output.values.map_err(|status| {
        let (err_string, vm_error_code) =
            convert_view_function_error(&status, &state_view, &context);
        BasicErrorWith404::bad_request_with_optional_vm_status_and_ledger_info(
            anyhow::anyhow!(err_string),
            AptosErrorCode::InvalidInput,
            vm_error_code,
            Some(&ledger_info),
        )
    })?;
    let result = match accept_type {
        AcceptType::Bcs => {
            // VM 返回值本身已经是 BCS 编码；这里仅按 BCS vector 格式补外层长度，
            // 不重新编码内部每个返回值。
            let num_vals = values.len();

            // 写入返回值数量的 ULEB128 长度前缀。
            let mut length = vec![];
            serialize_uleb128(&mut length, num_vals as u64).map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?;

            // 拼接所有已编码返回值，形成外层 vector payload。
            let values = values.into_iter().concat();
            let ret = [length, values].concat();

            BasicResponse::try_from_encoded((ret, &ledger_info, BasicResponseStatus::Ok))
        },
        AcceptType::Json => {
            let return_types = state_view
                .as_converter(context.db.clone(), context.indexer_reader.clone())
                .function_return_types(&view_function)
                .and_then(|tys| {
                    tys.iter()
                        .map(TypeTag::try_from)
                        .collect::<anyhow::Result<Vec<_>>>()
                })
                .map_err(|err| {
                    BasicErrorWith404::bad_request_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &ledger_info,
                    )
                })?;

            let move_vals = values
                .into_iter()
                .zip(return_types.into_iter())
                .map(|(v, ty)| {
                    state_view
                        .as_converter(context.db.clone(), context.indexer_reader.clone())
                        .try_into_move_value(&ty, &v)
                })
                .collect::<anyhow::Result<Vec<_>>>()
                .map_err(|err| {
                    BasicErrorWith404::bad_request_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &ledger_info,
                    )
                })?;

            BasicResponse::try_from_json((move_vals, &ledger_info, BasicResponseStatus::Ok))
        },
    };
    context.view_function_stats().increment(
        FunctionStats::function_to_key(&view_function.module, &view_function.function),
        output.gas_used,
    );
    result.map(|r| r.with_gas_used(Some(output.gas_used)))
}
