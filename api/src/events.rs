// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    accounts::Account,
    context::{api_spawn_blocking, Context},
    failpoint::fail_point_poem,
    page::Page,
    response::{
        BadRequestError, BasicErrorWith404, BasicResponse, BasicResponseStatus, BasicResultWith404,
        InternalError,
    },
    ApiTags,
};
use anyhow::Context as AnyhowContext;
use aptos_api_types::{
    verify_field_identifier, Address, AptosErrorCode, AsConverter, IdentifierWrapper, LedgerInfo,
    MoveStructTag, VerifyInputWithRecursion, VersionedEvent, U64,
};
use aptos_types::event::EventKey;
use poem_openapi::{
    param::{Path, Query},
    OpenApi,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct EventsApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl EventsApi {
    /// 按 creation number 查询事件流。
    ///
    /// 事件流由账户 `address` 和单调递增的 `creation_number` 全局标识。API
    /// 只从本节点已提交且未被裁剪的事件索引读取数据，不证明未来事件一定会出现。
    #[oai(
        path = "/accounts/:address/events/:creation_number",
        method = "get",
        operation_id = "get_events_by_creation_number",
        tag = "ApiTags::Events"
    )]
    async fn get_events_by_creation_number(
        &self,
        accept_type: AcceptType,
        /// 要查询事件所属的 32 字节 Aptos account，可带或不带 `0x` 前缀。
        ///
        /// 这里指事件被写入的账户，不是定义事件类型的 Move module 所在账户。
        address: Path<Address>,
        /// 给定账户下事件流对应的 creation number。
        creation_number: Path<U64>,
        /// 事件分页的起始 sequence number。
        ///
        /// 未指定时默认取最近的事件页。
        start: Query<Option<U64>>,
        /// 最多返回的事件数量。
        ///
        /// 未指定时使用默认 page size，并受最大 page size 限制。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<VersionedEvent>> {
        fail_point_poem("endpoint_get_events_by_event_key")?;
        self.context
            .check_api_output_enabled("Get events by event key", &accept_type)?;
        let page = Page::new(
            start.0.map(|v| v.0),
            limit.0,
            self.context.max_events_page_size(),
        );

        // 先确认账户在当前可见 ledger 中存在，再用 creation number 构造 EventKey。
        let api = self.clone();
        api_spawn_blocking(move || {
            let account = Account::new(api.context.clone(), address.0, None, None, None)?;
            api.list(
                account.latest_ledger_info,
                accept_type,
                page,
                EventKey::new(creation_number.0 .0, address.0.into()),
            )
        })
        .await
    }

    /// 按 event handle 查询事件流。
    ///
    /// API 会读取指定账户资源中的 `eventHandle` 字段，解析出可全局标识事件流的
    /// `EventKey`，再查询匹配该事件类型的事件。资源不存在、字段不存在或版本
    /// 已裁剪都会在接入层映射成对应 HTTP 错误。
    #[oai(
        path = "/accounts/:address/events/:event_handle/:field_name",
        method = "get",
        operation_id = "get_events_by_event_handle",
        tag = "ApiTags::Events"
    )]
    async fn get_events_by_event_handle(
        &self,
        accept_type: AcceptType,
        /// 要查询事件所属的 32 字节 Aptos account，可带或不带 `0x` 前缀。
        ///
        /// 这里指事件被写入的账户，不是定义事件类型的 Move module 所在账户。
        address: Path<Address>,
        /// 用于查找 event handle 的 struct 名，例如 `0x1::account::Account`。
        event_handle: Path<MoveStructTag>,
        /// 用于查找 event handle 的字段名，例如 `withdraw_events`。
        field_name: Path<IdentifierWrapper>,
        /// 事件分页的起始 sequence number。
        ///
        /// 未指定时默认取最近的事件页。
        start: Query<Option<U64>>,
        /// 最多返回的事件数量。
        ///
        /// 未指定时使用默认 page size，并受最大 page size 限制。
        limit: Query<Option<u16>>,
    ) -> BasicResultWith404<Vec<VersionedEvent>> {
        event_handle
            .0
            .verify(0)
            .context("'event_handle' invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        verify_field_identifier(field_name.as_str())
            .context("'field_name' invalid")
            .map_err(|err| {
                BasicErrorWith404::bad_request_with_code_no_info(err, AptosErrorCode::InvalidInput)
            })?;
        fail_point_poem("endpoint_get_events_by_event_handle")?;
        self.context
            .check_api_output_enabled("Get events by event handle", &accept_type)?;
        let page = Page::new(
            start.0.map(|v| v.0),
            limit.0,
            self.context.max_events_page_size(),
        );

        let api = self.clone();
        api_spawn_blocking(move || {
            let account = Account::new(api.context.clone(), address.0, None, None, None)?;
            let key = account.find_event_key(event_handle.0, field_name.0.into())?;
            api.list(account.latest_ledger_info, accept_type, page, key)
        })
        .await
    }
}

impl EventsApi {
    /// 从已经解析好的 [`EventKey`] 读取事件列表。
    ///
    /// 查询使用 latest ledger version 作为上界，因此不会等待未来交易提交；JSON
    /// 响应会基于最新 state view 解析事件类型，BCS 响应则返回存储中的事件字节。
    fn list(
        &self,
        latest_ledger_info: LedgerInfo,
        accept_type: AcceptType,
        page: Page,
        event_key: EventKey,
    ) -> BasicResultWith404<Vec<VersionedEvent>> {
        let ledger_version = latest_ledger_info.version();
        let events = self
            .context
            .get_events(
                &event_key,
                page.start_option(),
                page.limit(&latest_ledger_info)?,
                ledger_version,
            )
            .context(format!("Failed to find events by key {}", event_key))
            .map_err(|err| {
                BasicErrorWith404::internal_with_code(
                    err,
                    AptosErrorCode::InternalError,
                    &latest_ledger_info,
                )
            })?;

        match accept_type {
            AcceptType::Json => {
                let events = self
                    .context
                    .latest_state_view_poem(&latest_ledger_info)?
                    .as_converter(self.context.db.clone(), self.context.indexer_reader.clone())
                    .try_into_versioned_events(&events)
                    .context("Failed to convert events from storage into response")
                    .map_err(|err| {
                        BasicErrorWith404::internal_with_code(
                            err,
                            AptosErrorCode::InternalError,
                            &latest_ledger_info,
                        )
                    })?;

                BasicResponse::try_from_json((events, &latest_ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => {
                BasicResponse::try_from_bcs((events, &latest_ledger_info, BasicResponseStatus::Ok))
            },
        }
    }
}
