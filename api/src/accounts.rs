// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    context::{api_spawn_blocking, Context},
    failpoint::fail_point_poem,
    page::determine_limit,
    response::{
        account_not_found, resource_not_found, struct_field_not_found, BadRequestError,
        BasicErrorWith404, BasicResponse, BasicResponseStatus, BasicResultWith404, InternalError,
    },
    ApiTags,
};
use anyhow::Context as AnyhowContext;
use aptos_api_types::{
    AccountData, Address, AptosErrorCode, AsConverter, AssetType, LedgerInfo, MoveModuleBytecode,
    MoveModuleId, MoveResource, MoveStructTag, StateKeyWrapper, U64,
};
use aptos_sdk::types::{get_paired_fa_metadata_address, get_paired_fa_primary_store_address};
use aptos_types::{
    account_config::{
        AccountResource, CoinStoreResourceUntyped, ConcurrentFungibleBalanceResource,
        FungibleStoreResource, ObjectGroupResource,
    },
    event::{EventHandle, EventKey},
    state_store::state_key::StateKey,
};
use move_core_types::{
    identifier::Identifier, language_storage::StructTag, move_resource::MoveStructType,
};
use poem_openapi::{
    param::{Path, Query},
    OpenApi,
};
use std::{collections::BTreeMap, convert::TryInto, str::FromStr, sync::Arc};

/// 账户 API，负责读取账户摘要、资源、余额和模块字节码。
///
/// 所有查询都先确定一个 ledger version：请求未指定时使用本节点 latest version；
/// 指定时会校验该 version 未超过 latest 且未落入 pruner 裁剪范围。API 只读取
/// 本地已提交状态，不等待新交易执行。
pub struct AccountsApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl AccountsApi {
    /// 获取账户摘要。
    ///
    /// 返回账户地址对应的 authentication key 和 sequence number。可选
    /// `ledger_version` 用于读取历史状态；未指定时使用 latest ledger version。
    #[oai(
        path = "/accounts/:address",
        method = "get",
        operation_id = "get_account",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<AccountData> {
        fail_point_poem("endpoint_get_account")?;
        self.context
            .check_api_output_enabled("Get account", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || {
            let account = Account::new(context, address.0, ledger_version.0, None, None)?;
            account.account(&accept_type)
        })
        .await
    }

    /// 获取账户下的全部资源。
    ///
    /// 在指定 ledger version 读取账户资源；未指定 version 时使用 latest ledger version。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/accounts/:address/resources",
        method = "get",
        operation_id = "get_account_resources",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account_resources(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
        /// 分页起始游标。
        ///
        /// 客户端不能手工推导该游标；应先不带该参数调用一次，然后把响应
        /// `X-Aptos-Cursor` header 中返回的值传给下一次请求。
        start: Query<Option<StateKeyWrapper>>,
        /// 最多返回的账户资源数量。
        ///
        /// 未提供时使用默认 page size，并受最大 page size 限制。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<MoveResource>> {
        fail_point_poem("endpoint_get_account_resources")?;
        self.context
            .check_api_output_enabled("Get account resources", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || {
            let account = Account::new(
                context,
                address.0,
                ledger_version.0,
                start.0.map(StateKey::from),
                limit.0,
            )?;
            account.resources(&accept_type)
        })
        .await
    }

    /// 获取账户余额。
    ///
    /// 按资产类型读取 coin 或 fungible asset 余额。fungible asset 仅读取 primary
    /// fungible asset store；指定 ledger version 时读取该历史点，未指定时使用 latest。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/accounts/:address/balance/:asset_type",
        method = "get",
        operation_id = "get_account_balance",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account_balance(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        asset_type: Path<AssetType>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
    ) -> BasicResultWith404<u64> {
        fail_point_poem("endpoint_get_account_balance")?;
        self.context
            .check_api_output_enabled("Get account balance", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || {
            let account = Account::new(context, address.0, ledger_version.0, None, None)?;
            account.balance(asset_type.0, &accept_type)
        })
        .await
    }

    /// 获取账户发布的模块。
    ///
    /// 在指定 ledger version 读取账户发布的全部模块字节码；未指定 version 时使用
    /// latest ledger version。
    ///
    /// Aptos 节点会按配置裁剪历史账户状态。如果请求的 ledger version 已被裁剪，
    /// 服务端返回 410。
    #[oai(
        path = "/accounts/:address/modules",
        method = "get",
        operation_id = "get_account_modules",
        tag = "ApiTags::Accounts"
    )]
    async fn get_account_modules(
        &self,
        accept_type: AcceptType,
        /// 账户地址，可带或不带 `0x` 前缀。
        address: Path<Address>,
        /// 用于读取账户状态的 ledger version。
        ///
        /// 未提供时使用 latest version。
        ledger_version: Query<Option<U64>>,
        /// 分页起始游标。
        ///
        /// 客户端不能手工推导该游标；应先不带该参数调用一次，然后把响应
        /// `X-Aptos-Cursor` header 中返回的值传给下一次请求。
        start: Query<Option<StateKeyWrapper>>,
        /// 最多返回的账户模块数量。
        ///
        /// 未提供时使用默认 page size，并受最大 page size 限制。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<MoveModuleBytecode>> {
        fail_point_poem("endpoint_get_account_modules")?;
        self.context
            .check_api_output_enabled("Get account modules", &accept_type)?;

        let context = self.context.clone();
        api_spawn_blocking(move || {
            let account = Account::new(
                context,
                address.0,
                ledger_version.0,
                start.0.map(StateKey::from),
                limit.0,
            )?;
            account.modules(&accept_type)
        })
        .await
    }
}

/// 单个账户查询过程中的共享上下文。
///
/// 构造时已经解析并校验 lookup ledger version，后续资源、模块和事件 handle 查询
/// 都复用同一个版本边界，避免同一次请求中混用不同 ledger 视图。
pub struct Account {
    context: Arc<Context>,
    /// 被查询的账户地址。
    address: Address,
    /// 已校验的 lookup ledger version。
    pub ledger_version: u64,
    /// 分页起始 state key。
    start: Option<StateKey>,
    /// 最多读取的条目数。
    limit: Option<u16>,
    /// 请求开始时读取到的 latest ledger info，用于响应 header 和错误映射。
    pub latest_ledger_info: LedgerInfo,
}

impl Account {
    pub fn new(
        context: Arc<Context>,
        address: Address,
        requested_ledger_version: Option<U64>,
        start: Option<StateKey>,
        limit: Option<u16>,
    ) -> Result<Self, BasicErrorWith404> {
        let (latest_ledger_info, requested_version) = context
            .get_latest_ledger_info_and_verify_lookup_version(
                requested_ledger_version.map(|inner| inner.0),
            )?;

        Ok(Self {
            context,
            address,
            ledger_version: requested_version,
            start,
            limit,
            latest_ledger_info,
        })
    }

    // 下面的方法与 endpoint 一一对应；它们只做本地状态读取和响应格式转换。

    /// 读取账户对应的 [`AccountData`]。
    ///
    /// * JSON：返回 [`AccountData`] 的 JSON 表示。
    /// * BCS：返回 [`AccountData`] 的 BCS 编码；若数据库已有账户资源字节则直接复用。
    pub fn account(self, accept_type: &AcceptType) -> BasicResultWith404<AccountData> {
        // 先读取 Account resource，再根据 DEFAULT_ACCOUNT_RESOURCE 判断是否生成 stateless 账户。
        let state_value_opt = self.get_account_resource()?;

        let account_resource = if let Some(state_value) = &state_value_opt {
            let account_resource: AccountResource = bcs::from_bytes(state_value)
                .context("Internal error deserializing response from DB")
                .map_err(|err| {
                    BasicErrorWith404::internal_with_code(
                        err,
                        AptosErrorCode::InternalError,
                        &self.latest_ledger_info,
                    )
                })?;
            account_resource
        } else {
            let stateless_account_enabled = self
                .context
                .feature_enabled(
                    aptos_types::on_chain_config::FeatureFlag::DEFAULT_ACCOUNT_RESOURCE,
                )
                .context("Failed to check if stateless account is enabled")
                .map_err(|_| {
                    BasicErrorWith404::internal_with_code(
                        "Failed to check if stateless account is enabled",
                        AptosErrorCode::InternalError,
                        &self.latest_ledger_info,
                    )
                })?;
            if stateless_account_enabled {
                AccountResource::new_stateless(*self.address.inner())
            } else {
                Err(account_not_found(
                    self.address,
                    self.ledger_version,
                    &self.latest_ledger_info,
                ))?
            }
        };

        // 将 AccountResource 转成摘要对象 AccountData；BCS 路径尽量复用原始资源字节。
        match accept_type {
            AcceptType::Json => BasicResponse::try_from_json((
                account_resource.into(),
                &self.latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                state_value_opt.unwrap_or_else(|| bcs::to_bytes(&account_resource).unwrap()),
                &self.latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    pub fn balance(
        &self,
        asset_type: AssetType,
        accept_type: &AcceptType,
    ) -> BasicResultWith404<u64> {
        let (fa_metadata_address, mut balance) = match asset_type {
            AssetType::Coin(move_struct_tag) => {
                let coin_store_type_tag =
                    StructTag::from_str(&format!("0x1::coin::CoinStore<{}>", move_struct_tag))
                        .map_err(|err| {
                            BasicErrorWith404::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                &self.latest_ledger_info,
                            )
                        })?;
                // 读取 coin 余额资源；资源不存在时按 0 处理。
                let state_value = self.context.get_state_value_poem(
                    &StateKey::resource(&self.address.into(), &coin_store_type_tag).map_err(
                        |err| {
                            BasicErrorWith404::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                &self.latest_ledger_info,
                            )
                        },
                    )?,
                    self.ledger_version,
                    &self.latest_ledger_info,
                )?;
                let coin_balance = match state_value {
                    None => 0,
                    Some(bytes) => bcs::from_bytes::<CoinStoreResourceUntyped>(&bytes)
                        .map_err(|err| {
                            BasicErrorWith404::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                &self.latest_ledger_info,
                            )
                        })?
                        .coin(),
                };
                (
                    get_paired_fa_metadata_address(&move_struct_tag),
                    coin_balance,
                )
            },
            AssetType::FungibleAsset(fa_metadata_adddress) => (fa_metadata_adddress.into(), 0),
        };
        let primary_fungible_store_address =
            get_paired_fa_primary_store_address(self.address.into(), fa_metadata_address);
        if let Some(data_blob) = self.context.get_state_value_poem(
            &StateKey::resource_group(
                &primary_fungible_store_address,
                &ObjectGroupResource::struct_tag(),
            ),
            self.ledger_version,
            &self.latest_ledger_info,
        )? {
            if let Ok(object_group) = bcs::from_bytes::<ObjectGroupResource>(&data_blob) {
                if let Some(fa_store) = object_group.group.get(&FungibleStoreResource::struct_tag())
                {
                    let fa_store_resource = bcs::from_bytes::<FungibleStoreResource>(fa_store)
                        .map_err(|err| {
                            BasicErrorWith404::internal_with_code(
                                err,
                                AptosErrorCode::InternalError,
                                &self.latest_ledger_info,
                            )
                        })?;
                    if fa_store_resource.balance != 0 {
                        balance += fa_store_resource.balance();
                    } else if let Some(concurrent_fa_balance) = object_group
                        .group
                        .get(&ConcurrentFungibleBalanceResource::struct_tag())
                    {
                        // 如果普通 FA store 余额为 0，再检查可能存在的 concurrent FA 余额。
                        let concurrent_fa_balance_resource =
                            bcs::from_bytes::<ConcurrentFungibleBalanceResource>(
                                concurrent_fa_balance,
                            )
                            .map_err(|err| {
                                BasicErrorWith404::internal_with_code(
                                    err,
                                    AptosErrorCode::InternalError,
                                    &self.latest_ledger_info,
                                )
                            })?;
                        balance += concurrent_fa_balance_resource.balance();
                    }
                }
            }
        }
        match accept_type {
            AcceptType::Json => BasicResponse::try_from_json((
                balance,
                &self.latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
            AcceptType::Bcs => BasicResponse::try_from_encoded((
                bcs::to_bytes(&balance).unwrap(),
                &self.latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }

    /// 读取账户的 `AccountResource` 原始 BCS 字节。
    fn get_account_resource(&self) -> Result<Option<Vec<u8>>, BasicErrorWith404> {
        let state_key =
            StateKey::resource_typed::<AccountResource>(self.address.inner()).map_err(|e| {
                BasicErrorWith404::internal_with_code(
                    e,
                    AptosErrorCode::InternalError,
                    &self.latest_ledger_info,
                )
            })?;

        self.context
            .get_state_value_poem(&state_key, self.ledger_version, &self.latest_ledger_info)
    }

    /// 读取账户关联的 Move resources。
    ///
    /// * JSON：把资源字节解析为 [`Vec<MoveResource>`]。
    /// * BCS：返回按 `StructTag` 排序的 BCS 资源字节 [`BTreeMap<StructTag, Vec<u8>>`]。
    ///
    /// 注意：BCS 分页响应只保证当前页内部排序；跨页顺序由 storage 分页游标继续约束。
    pub fn resources(self, accept_type: &AcceptType) -> BasicResultWith404<Vec<MoveResource>> {
        let max_account_resources_page_size = self.context.max_account_resources_page_size();
        let (resources, next_state_key) = self
            .context
            .get_resources_by_pagination(
                self.address.into(),
                self.start.as_ref(),
                self.ledger_version,
                // 账户资源列表默认取配置允许的最大页大小。
                determine_limit(
                    self.limit,
                    max_account_resources_page_size,
                    max_account_resources_page_size,
                    &self.latest_ledger_info,
                )? as u64,
            )
            .context("Failed to get resources from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &self.latest_ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => {
                // JSON 路径需要结合 state view 和 converter 将 BCS 资源字节解析为 MoveResource。
                let state_view = self
                    .context
                    .latest_state_view_poem(&self.latest_ledger_info)?;
                let converter = state_view
                    .as_converter(self.context.db.clone(), self.context.indexer_reader.clone());
                let converted_resources = converter
                    .try_into_resources(resources.iter().map(|(k, v)| (k.clone(), v.as_slice())))
                    .context("Failed to build move resource response from data in DB")
                    .map_err(|err| {
                        BasicErrorWith404::internal_with_code(
                            err,
                            AptosErrorCode::InternalError,
                            &self.latest_ledger_info,
                        )
                    })?;
                BasicResponse::try_from_json((
                    converted_resources,
                    &self.latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
                .map(|v| v.with_cursor(next_state_key))
            },
            AcceptType::Bcs => {
                // BCS 路径用 BTreeMap 固定当前页内的输出顺序。
                let resources: BTreeMap<StructTag, Vec<u8>> = resources.into_iter().collect();
                BasicResponse::try_from_bcs((
                    resources,
                    &self.latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
                .map(|v| v.with_cursor(next_state_key))
            },
        }
    }

    /// 读取账户关联的 Move module bytecode。
    ///
    /// * JSON：返回带 ABI 解析结果的 [`Vec<MoveModuleBytecode>`]。
    /// * BCS：返回按 `MoveModuleId` 排序的 bytecode [`BTreeMap<MoveModuleId, Vec<u8>>`]。
    ///
    /// 注意：BCS 分页响应只保证当前页内部排序；跨页顺序由 storage 分页游标继续约束。
    pub fn modules(self, accept_type: &AcceptType) -> BasicResultWith404<Vec<MoveModuleBytecode>> {
        let max_account_modules_page_size = self.context.max_account_modules_page_size();
        let (modules, next_state_key) = self
            .context
            .get_modules_by_pagination(
                self.address.into(),
                self.start.as_ref(),
                self.ledger_version,
                // 账户模块列表默认取配置允许的最大页大小。
                determine_limit(
                    self.limit,
                    max_account_modules_page_size,
                    max_account_modules_page_size,
                    &self.latest_ledger_info,
                )? as u64,
            )
            .context("Failed to get modules from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &self.latest_ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => {
                // JSON 路径解析 bytecode 中的 ABI，供客户端直接展示/检索。
                let mut converted_modules = Vec::new();
                for (_, module) in modules {
                    converted_modules.push(
                        MoveModuleBytecode::new(module.clone())
                            .try_parse_abi()
                            .context("Failed to parse move module ABI")
                            .map_err(|err| {
                                BasicErrorWith404::internal_with_code(
                                    err,
                                    AptosErrorCode::InternalError,
                                    &self.latest_ledger_info,
                                )
                            })?,
                    );
                }
                BasicResponse::try_from_json((
                    converted_modules,
                    &self.latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
                .map(|v| v.with_cursor(next_state_key))
            },
            AcceptType::Bcs => {
                // BCS 路径按 module id 排序，避免 HashMap 顺序影响响应稳定性。
                let modules: BTreeMap<MoveModuleId, Vec<u8>> = modules
                    .into_iter()
                    .map(|(key, value)| (key.into(), value))
                    .collect();
                BasicResponse::try_from_bcs((
                    modules,
                    &self.latest_ledger_info,
                    BasicResponseStatus::Ok,
                ))
                .map(|v| v.with_cursor(next_state_key))
            },
        }
    }

    /// 从 [`MoveStructTag`] 和 [`Identifier`] 字段名解析事件流 [`EventKey`]。
    ///
    /// 例如 `CoinStore` 资源里有 `withdraw_events` 字段，API 会读取该字段中的
    /// `EventHandle` 并提取 key。
    pub fn find_event_key(
        &self,
        struct_tag: MoveStructTag,
        field_name: Identifier,
    ) -> Result<EventKey, BasicErrorWith404> {
        // 先把 API 类型转换成 Move 的 StructTag，非法类型作为 400 返回。
        let struct_tag: StructTag = (&struct_tag)
            .try_into()
            .context("Given event handle was invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    &self.latest_ledger_info,
                )
            })?;

        // 在同一 ledger version 下读取资源并查找指定字段。
        let (_, resource) = self.find_resource(&struct_tag)?;
        let (_id, value) = resource
            .into_iter()
            .find(|(id, _)| id == &field_name)
            .ok_or_else(|| {
                struct_field_not_found(
                    self.address,
                    &struct_tag,
                    &field_name,
                    self.ledger_version,
                    &self.latest_ledger_info,
                )
            })?;

        // 把字段值重新序列化后按 EventHandle 反序列化，从中提取 EventKey。
        let event_handle_bytes = bcs::to_bytes(&value)
            .context("Failed to serialize event handle from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &self.latest_ledger_info,
                )
            })?;
        // 反序列化失败通常说明字段类型不是 EventHandle，按输入无效处理。
        let event_handle: EventHandle = bcs::from_bytes(&event_handle_bytes)
            .context(format!(
                "Deserialization error, field({}) type is not a EventHandle struct",
                field_name
            ))
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code(
                    err,
                    AptosErrorCode::InvalidInput,
                    &self.latest_ledger_info,
                )
            })?;
        Ok(*event_handle.key())
    }

    /// 查找账户上的资源并解析字段。
    ///
    /// 如果目标资源是 enum variant，返回值中的 `Option<Identifier>` 表示 variant 名。
    /// 该方法使用已经校验过的 ledger version，因此会自然受 pruner 边界约束。
    fn find_resource(
        &self,
        resource_type: &StructTag,
    ) -> Result<
        (
            Option<Identifier>,
            Vec<(Identifier, move_core_types::value::MoveValue)>,
        ),
        BasicErrorWith404,
    > {
        let (ledger_info, requested_ledger_version, state_view) =
            self.context.state_view(Some(self.ledger_version))?;

        let bytes = state_view
            .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
            .find_resource(&state_view, self.address, resource_type)
            .context(format!(
                "Failed to query DB to check for {} at {}",
                resource_type.to_canonical_string(),
                self.address
            ))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })?
            .ok_or_else(|| {
                resource_not_found(
                    self.address,
                    resource_type,
                    requested_ledger_version,
                    &ledger_info,
                )
            })?;

        state_view
            .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
            .move_struct_fields(resource_type, &bytes)
            .context("Failed to convert move structs from storage")
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &ledger_info,
                )
            })
    }
}
