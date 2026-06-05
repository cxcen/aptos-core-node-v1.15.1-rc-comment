// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    context::{api_spawn_blocking, Context},
    response::{BasicResponse, BasicResponseStatus, BasicResult},
    ApiTags,
};
use aptos_api_types::{IndexResponse, IndexResponseBcs};
use poem_openapi::OpenApi;
use std::sync::Arc;

/// 根路径 API，用于返回本节点当前可见的 ledger 信息。
///
/// 该接口是客户端发现链 ID、最新 version、epoch、pruner 边界和节点角色的入口。
/// 它只反映本节点本地存储与配置，不保证另一个 fullnode 在同一时刻具有相同进度。
pub struct IndexApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl IndexApi {
    /// 获取 latest ledger info。
    ///
    /// 返回 chain ID、节点角色、latest/oldest ledger version、epoch、block height
    /// 等客户端后续请求需要的边界信息。
    #[oai(
        path = "/",
        method = "get",
        operation_id = "get_ledger_info",
        tag = "ApiTags::General"
    )]
    async fn get_ledger_info(&self, accept_type: AcceptType) -> BasicResult<IndexResponse> {
        self.context
            .check_api_output_enabled("Get ledger info", &accept_type)?;
        let ledger_info = self.context.get_latest_ledger_info()?;
        let node_role = self.context.node_role();
        let encryption_key_hex = self
            .context
            .get_encryption_key(ledger_info.version())
            .unwrap_or(None)
            .map(hex::encode);

        api_spawn_blocking(move || match accept_type {
            AcceptType::Json => {
                let index_response = IndexResponse::new(
                    ledger_info.clone(),
                    node_role,
                    Some(aptos_build_info::get_git_hash()),
                    encryption_key_hex,
                );
                BasicResponse::try_from_json((
                    index_response,
                    &ledger_info,
                    BasicResponseStatus::Ok,
                ))
            },
            AcceptType::Bcs => {
                let index_response = IndexResponseBcs::new(ledger_info.clone(), node_role);
                BasicResponse::try_from_bcs((index_response, &ledger_info, BasicResponseStatus::Ok))
            },
        })
        .await
    }
}
