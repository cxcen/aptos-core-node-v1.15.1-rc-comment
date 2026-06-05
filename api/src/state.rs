// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    context::api_spawn_blocking,
    failpoint::fail_point_poem,
    response::{
        api_forbidden, build_not_found, module_not_found, resource_not_found, table_item_not_found,
        BadRequestError, BasicErrorWith404, BasicResponse, BasicResponseStatus, BasicResultWith404,
        InternalError,
    },
    ApiTags, Context,
};
use anyhow::Context as AnyhowContext;
use aptos_api_types::{
    verify_module_identifier, Address, AptosErrorCode, AsConverter, IdentifierWrapper,
    MoveModuleBytecode, MoveResource, MoveStructTag, MoveValue, RawStateValueRequest,
    RawTableItemRequest, TableItemRequest, VerifyInput, VerifyInputWithRecursion, U64,
};
use aptos_types::state_store::{state_key::StateKey, table::TableHandle, TStateView};
use move_core_types::language_storage::StructTag;
use poem_openapi::{
    param::{Path, Query},
    payload::Json,
    OpenApi,
};
use std::{convert::TryInto, sync::Arc};

/// 单项状态读取 API。
///
/// 这些接口围绕 `state_view` 在指定 ledger version 读取本地状态。API 层负责解析
/// 路径、查询参数和 JSON 请求体，校验 version 是否可查，并把 storage/pruner
/// 边界映射为 HTTP 错误；它不执行交易，也不等待状态未来变更。
#[derive(Clone)]
pub struct StateApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl StateApi {
    /// 获取账户上的单个资源。
    ///
    /// 在指定 ledger version 读取账户资源；未指定 version 时使用 latest ledger version。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/accounts/:address/resource/:resource_type",
        method = "get",
        operation_id = "get_account_resource",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account_resource(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 要读取的资源 struct 名，例如 `0x1::account::Account`。
        resource_type: Path<MoveStructTag>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<MoveResource> {
        resource_type
            .0
            .verify(0)
            .context("'resource_type' invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        fail_point_poem("endpoint_get_account_resource")?;
        self.context
            .check_api_output_enabled("Get account resource", &accept_type)?;

        let api = self.clone();
        api_spawn_blocking(move || {
            api.resource(
                &accept_type,
                address.0,
                resource_type.0,
                ledger_version.0.map(|inner| inner.0),
            )
        })
        .await
    }

    /// 获取账户上的单个模块。
    ///
    /// 在指定 ledger version 读取账户发布的模块；未指定 version 时使用 latest ledger version。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/accounts/:address/module/:module_name",
        method = "get",
        operation_id = "get_account_module",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account_module(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 要读取的模块名，例如 `coin`。
        module_name: Path<IdentifierWrapper>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<MoveModuleBytecode> {
        verify_module_identifier(module_name.0.as_str())
            .context("'module_name' invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        fail_point_poem("endpoint_get_account_module")?;
        self.context
            .check_api_output_enabled("Get account module", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || {
            api.module(&accept_type, address.0, module_name.0, ledger_version.0)
        })
        .await
    }

    /// 获取 table item。
    ///
    /// 从路径中的 `{table_handle}` 和请求体里的 `key` (`TableItemRequest`) 定位
    /// 指定 ledger version 下的 table item。
    ///
    /// 这是 POST endpoint，因为 table key 可能是复杂 Move 值，字段也可能继续由
    /// struct 组成，无法可靠放进 query 参数。请求体仍只用于查询，不代表状态会被修改。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/tables/:table_handle/item",
        method = "post",
        operation_id = "get_table_item",
        tag = "ApiTags::Tables"
    )]
    async fn get_table_item(
        &self,
        accept_type: AcceptType,
        /// table handle，十六进制编码的 32 字节字符串。
        table_handle: Path<Address>,
        /// 描述 key type、key 和 value type 的 table 查询请求。
        table_item_request: Json<TableItemRequest>,
        /// 用于读取 table 状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<MoveValue> {
        table_item_request
            .0
            .verify()
            .context("'table_item_request' invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        fail_point_poem("endpoint_get_table_item")?;
        self.context
            .check_api_output_enabled("Get table item", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || {
            api.table_item(
                &accept_type,
                table_handle.0,
                table_item_request.0,
                ledger_version.0,
            )
        })
        .await
    }

    /// 获取原始 table item。
    ///
    /// 从路径中的 `{table_handle}` 和请求体里的 raw key (`RawTableItemRequest`) 定位
    /// 指定 ledger version 下的 table item。
    ///
    /// 与 `get_table_item` 需要完整 Move 类型信息不同，`get_raw_table_item` 只要求
    /// 已序列化 key，因此无法在 API 层转换为 JSON MoveValue，只支持 BCS 输出。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/tables/:table_handle/raw_item",
        method = "post",
        operation_id = "get_raw_table_item",
        tag = "ApiTags::Tables"
    )]
    async fn get_raw_table_item(
        &self,
        accept_type: AcceptType,
        /// table handle，十六进制编码的 32 字节字符串。
        table_handle: Path<Address>,
        /// 携带已序列化 raw key 的 table 查询请求。
        table_item_request: Json<RawTableItemRequest>,
        /// 用于读取 table 状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<MoveValue> {
        fail_point_poem("endpoint_get_table_item")?;

        if AcceptType::Json == accept_type {
            return Err(api_forbidden(
                "Get raw table item",
                "Only BCS is supported as an AcceptType.",
            ));
        }
        self.context
            .check_api_output_enabled("Get raw table item", &accept_type)?;

        let api = self.clone();
        api_spawn_blocking(move || {
            api.raw_table_item(
                &accept_type,
                table_handle.0,
                table_item_request.0,
                ledger_version.0,
            )
        })
        .await
    }

    /// 获取原始 state value。
    ///
    /// 按请求体中的 BCS 编码 state key，在指定 ledger version 读取 state value。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。该实验接口只服务原始字节，不提供 JSON 解释。
    #[oai(
        path = "/experimental/state_values/raw",
        method = "post",
        operation_id = "get_raw_state_value",
        tag = "ApiTags::Experimental",
        hidden
    )]
    async fn get_raw_state_value(
        &self,
        accept_type: AcceptType,
        /// 携带 BCS 编码 state key 的请求。
        request: Json<RawStateValueRequest>,
        /// 读取 state value 的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<MoveValue> {
        fail_point_poem("endpoint_get_raw_state_value")?;

        if AcceptType::Json == accept_type {
            return Err(api_forbidden(
                "Get raw state value",
                "Only BCS is supported as an AcceptType.",
            ));
        }
        self.context
            .check_api_output_enabled("Get raw state value", &accept_type)?;

        let api = self.clone();
        api_spawn_blocking(move || api.raw_value(&accept_type, request.0, ledger_version.0)).await
    }
}

impl StateApi {
    /// 在指定 ledger version 读取资源。
    ///
    /// JSON：转换成 `MoveResource`；BCS：直接返回资源原始字节。
    fn resource(
        &self,
        accept_type: &AcceptType,
        address: Address,
        resource_type: MoveStructTag,
        ledger_version: Option<u64>,
    ) -> BasicResultWith404<MoveResource> {
        let tag: StructTag = (&resource_type)
            .try_into()
            .context("Failed to parse given resource type")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;

        let (ledger_info, ledger_version, state_view) = self.context.state_view(ledger_version)?;
        let bytes = state_view
            .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
            .find_resource(&state_view, address, &tag)
            .context(format!(
                "Failed to query DB to check for {} at {}",
                tag.to_canonical_string(),
                address
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| resource_not_found(address, &tag, ledger_version, &ledger_info))?;

        match accept_type {
            AcceptType::Json => {
                let resource = state_view
                    .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                    .try_into_resource(&tag, &bytes)
                    .context("Failed to deserialize resource data retrieved from DB")
                    .map_err(|err| {
                        BasicErrorWith404::internal_with_code(
                            err,
                            AptosErrorCode::InternalError,
                            &ledger_info,
                        )
                    })?;

                BasicResponse::try_from_json((resource, &ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                bytes.to_vec(),
                &ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 在指定 ledger version 读取模块。
    ///
    /// JSON：解析 ABI 和 bytecode；BCS：保持 bytecode 原始 BCS 字节。
    pub fn module(
        &self,
        accept_type: &AcceptType,
        address: Address,
        name: IdentifierWrapper,
        ledger_version: Option<U64>,
    ) -> BasicResultWith404<MoveModuleBytecode> {
        let state_key = StateKey::module(address.inner(), &name);
        let (ledger_info, ledger_version, state_view) = self
            .context
            .state_view(ledger_version.map(|inner| inner.0))?;
        let bytes = state_view
            .get_state_value_bytes(&state_key)
            .context(format!("Failed to query DB to check for {:?}", state_key))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| module_not_found(address, &name, ledger_version, &ledger_info))?;

        match accept_type {
            AcceptType::Json => {
                let module = MoveModuleBytecode::new(bytes.to_vec())
                    .try_parse_abi()
                    .context("Failed to parse move module ABI from bytes retrieved from storage")
                    .map_err(|err| {
                        BasicErrorWith404::internal_with_code(
                            err,
                            AptosErrorCode::InternalError,
                            &ledger_info,
                        )
                    })?;

                BasicResponse::try_from_json((module, &ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                bytes.to_vec(),
                &ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 在指定 ledger version 读取 table item。
    pub fn table_item(
        &self,
        accept_type: &AcceptType,
        table_handle: Address,
        table_item_request: TableItemRequest,
        ledger_version: Option<U64>,
    ) -> BasicResultWith404<MoveValue> {
        // 解析 table 的 key/value Move 类型；解析失败属于客户端输入无效。
        let key_type = (&table_item_request.key_type)
            .try_into()
            .context("Failed to parse key_type")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        let key = table_item_request.key;
        let value_type = (&table_item_request.value_type)
            .try_into()
            .context("Failed to parse value_type")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;

        // 获取指定 version 的本地 state view；这里会统一处理 latest、未来版本和 pruner 边界。
        let (ledger_info, ledger_version, state_view) = self
            .context
            .state_view(ledger_version.map(|inner| inner.0))?;

        let converter =
            state_view.as_converter(self.context.db.clone(), self.context.indexer_reader.clone());

        // 将 JSON key 转成 VM 值后再序列化为 storage lookup 使用的 raw key。
        let vm_key = converter
            .try_into_vm_value(&key_type, key.clone())
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    &ledger_info,
                )
            })?;
        let raw_key = vm_key.undecorate().simple_serialize().ok_or_else(|| {
            BasicErrorWith404::bad_request_with_code(
                "Failed to serialize table key",
                AptosErrorCode::InvalidInput,
                &ledger_info,
            )
        })?;

        // 用 table handle 和 raw key 构造 StateKey 并读取 value 字节。
        let state_key = StateKey::table_item(&TableHandle(table_handle.into()), &raw_key);
        let bytes = state_view
            .get_state_value_bytes(&state_key)
            .context(format!(
                "Failed when trying to retrieve table item from the DB with key: {}",
                key
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| {
                table_item_not_found(table_handle, &key, ledger_version, &ledger_info)
            })?;

        match accept_type {
            AcceptType::Json => {
                let move_value = converter
                    .try_into_move_value(&value_type, &bytes)
                    .context("Failed to deserialize table item retrieved from DB")
                    .map_err(|err| {
                        BasicErrorWith404::internal_with_code(
                            err,
                            AptosErrorCode::InternalError,
                            &ledger_info,
                        )
                    })?;

                BasicResponse::try_from_json((move_value, &ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                bytes.to_vec(),
                &ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 在指定 ledger version 读取 raw table item。
    pub fn raw_table_item(
        &self,
        accept_type: &AcceptType,
        table_handle: Address,
        table_item_request: RawTableItemRequest,
        ledger_version: Option<U64>,
    ) -> BasicResultWith404<MoveValue> {
        // 获取指定 version 的本地 state view；raw 接口只做 key 拼接和字节读取。
        let (ledger_info, ledger_version, state_view) = self
            .context
            .state_view(ledger_version.map(|inner| inner.0))?;

        let state_key =
            StateKey::table_item(&TableHandle(table_handle.into()), &table_item_request.key.0);
        let bytes = state_view
            .get_state_value_bytes(&state_key)
            .context(format!(
                "Failed when trying to retrieve table item from the DB with key: {}",
                table_item_request.key,
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| {
                build_not_found(
                    "Table Item",
                    format!(
                        "Table handle({}), Table key({}) and Ledger version({})",
                        table_handle, table_item_request.key, ledger_version
                    ),
                    AptosErrorCode::TableItemNotFound,
                    &ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => Err(api_forbidden(
                "Get raw table item",
                "Please use get table item instead.",
            )),
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                bytes.to_vec(),
                &ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 在指定 ledger version 读取 raw state value。
    pub fn raw_value(
        &self,
        accept_type: &AcceptType,
        request: RawStateValueRequest,
        ledger_version: Option<U64>,
    ) -> BasicResultWith404<MoveValue> {
        // 获取指定 version 的本地 state view；返回值保持 storage 原始语义。
        let (ledger_info, ledger_version, state_view) = self
            .context
            .state_view(ledger_version.map(|inner| inner.0))?;

        let state_key = bcs::from_bytes(&request.key.0)
            .context(format!(
                "Failed deserializing state value. key: {}",
                request.key
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?;
        let state_value = state_view
            .get_state_value(&state_key)
            .context(format!("Failed fetching state value. key: {}", request.key,))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| {
                build_not_found(
                    "Raw State Value",
                    format!(
                        "StateKey({}) and Ledger version({})",
                        request.key, ledger_version
                    ),
                    AptosErrorCode::StateValueNotFound,
                    &ledger_info,
                )
            })?;
        let bytes = bcs::to_bytes(&state_value)
            .context(format!(
                "Failed serializing state value. key: {}",
                request.key
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => Err(api_forbidden(
                "Get raw state value",
                "This serves only bytes. Use other APIs for Json.",
            )),
            AcceptType::Bcs => {
                BasicResponse::try_from_encoded((bytes, &ledger_info, BasicResponseStatus::Ok))
            },
        }
    }
}
