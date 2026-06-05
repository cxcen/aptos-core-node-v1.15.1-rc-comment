// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    accept_type::AcceptType,
    context::{api_spawn_blocking, Context},
    failpoint::fail_point_poem,
    response::{BasicResponse, BasicResponseStatus, BasicResultWith404},
    ApiTags,
};
use aptos_api_types::{BcsBlock, Block, LedgerInfo};
use poem_openapi::{
    param::{Path, Query},
    OpenApi,
};
use std::sync::Arc;

/// 区块查询 API，负责把 block height/version 映射到本地存储中的区块信息。
///
/// 这里读取的是本节点已经提交并保留的 ledger 数据。`with_transactions` 只控制
/// 是否附带区块内交易，若交易数量超过默认上限，客户端仍需通过交易分页接口补查。
#[derive(Clone)]
pub struct BlocksApi {
    pub context: Arc<Context>,
}

#[OpenApi]
impl BlocksApi {
    /// 按 block height 查询区块。
    ///
    /// 返回指定高度对应的区块信息，并可选择附带该区块中的交易。
    ///
    /// 附带交易受默认最大交易数限制；如果响应中没有包含全部交易，调用方需要
    /// 继续使用 get transactions API 按版本范围查询剩余交易。
    ///
    /// 如果区块高度早于本节点保留的最老 block height，返回 410。
    #[oai(
        path = "/blocks/by_height/:block_height",
        method = "get",
        operation_id = "get_block_by_height",
        tag = "ApiTags::Blocks"
    )]
    async fn get_block_by_height(
        &self,
        accept_type: AcceptType,
        /// 要查询的 block height，从 0 开始。
        block_height: Path<u64>,
        /// 设为 true 时尝试附带区块内交易。
        ///
        /// 未提供时只返回区块元信息，不读取交易列表。
        with_transactions: Query<Option<bool>>,
    ) -> BasicResultWith404<Block> {
        fail_point_poem("endpoint_get_block_by_height")?;
        self.context
            .check_api_output_enabled("Get block by height", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || {
            api.get_by_height(
                accept_type,
                block_height.0,
                with_transactions.0.unwrap_or_default(),
            )
        })
        .await
    }

    /// 按 ledger version 查询其所在区块。
    ///
    /// 输入区块内任意 ledger version，返回该 version 所属的区块信息，并可选择
    /// 附带该区块中的交易。
    ///
    /// 附带交易受默认最大交易数限制；如果响应中没有包含全部交易，调用方需要
    /// 继续使用 get transactions API 按版本范围查询剩余交易。
    ///
    /// 如果该 version 所在区块已被 pruner 裁剪，返回 410。
    #[oai(
        path = "/blocks/by_version/:version",
        method = "get",
        operation_id = "get_block_by_version",
        tag = "ApiTags::Blocks"
    )]
    async fn get_block_by_version(
        &self,
        accept_type: AcceptType,
        /// 用于定位区块的 ledger version。
        version: Path<u64>,
        /// 设为 true 时尝试附带区块内交易。
        ///
        /// 未提供时只返回区块元信息，不读取交易列表。
        with_transactions: Query<Option<bool>>,
    ) -> BasicResultWith404<Block> {
        fail_point_poem("endpoint_get_block_by_version")?;
        self.context
            .check_api_output_enabled("Get block by version", &accept_type)?;
        let api = self.clone();
        api_spawn_blocking(move || {
            api.get_by_version(
                accept_type,
                version.0,
                with_transactions.0.unwrap_or_default(),
            )
        })
        .await
    }
}

impl BlocksApi {
    fn get_by_height(
        &self,
        accept_type: AcceptType,
        block_height: u64,
        with_transactions: bool,
    ) -> BasicResultWith404<Block> {
        let latest_ledger_info = self.context.get_latest_ledger_info()?;
        let bcs_block = self.context.get_block_by_height(
            block_height,
            &latest_ledger_info,
            with_transactions,
        )?;

        self.render_bcs_block(&accept_type, latest_ledger_info, bcs_block)
    }

    fn get_by_version(
        &self,
        accept_type: AcceptType,
        version: u64,
        with_transactions: bool,
    ) -> BasicResultWith404<Block> {
        let latest_ledger_info = self.context.get_latest_ledger_info()?;
        let bcs_block =
            self.context
                .get_block_by_version(version, &latest_ledger_info, with_transactions)?;

        self.render_bcs_block(&accept_type, latest_ledger_info, bcs_block)
    }

    /// 根据 `AcceptType` 渲染区块响应。
    ///
    /// JSON 响应会把交易字节解析成人类可读结构；BCS 响应直接返回
    /// [`BcsBlock`]，尽量保留存储侧已经构造好的二进制形态。
    fn render_bcs_block(
        &self,
        accept_type: &AcceptType,
        latest_ledger_info: LedgerInfo,
        bcs_block: BcsBlock,
    ) -> BasicResultWith404<Block> {
        match accept_type {
            AcceptType::Json => {
                let transactions = if let Some(inner) = bcs_block.transactions {
                    Some(self.context.render_transactions_sequential(
                        &latest_ledger_info,
                        inner,
                        bcs_block.block_timestamp,
                    )?)
                } else {
                    None
                };
                let block = Block {
                    block_height: bcs_block.block_height.into(),
                    block_hash: bcs_block.block_hash.into(),
                    block_timestamp: bcs_block.block_timestamp.into(),
                    first_version: bcs_block.first_version.into(),
                    last_version: bcs_block.last_version.into(),
                    transactions,
                };
                BasicResponse::try_from_json((block, &latest_ledger_info, BasicResponseStatus::Ok))
            },
            AcceptType::Bcs => BasicResponse::try_from_bcs((
                bcs_block,
                &latest_ledger_info,
                BasicResponseStatus::Ok,
            )),
        }
    }
}
