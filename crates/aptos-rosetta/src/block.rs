// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        check_network, get_block_index_from_request, get_timestamp, handle_request, with_context,
        BlockHash, Y2K_MS,
    },
    error::ApiResult,
    types::{Block, BlockIdentifier, BlockRequest, BlockResponse, Transaction},
    RosettaContext,
};
use aptos_logger::{debug, trace};
use aptos_types::chain_id::ChainId;
use std::sync::Arc;
use warp::Filter;

pub fn block_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("block")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(block))
}

/// 根据 Rosetta BlockIdentifier 读取 block。
///
/// 当前实现支持按 `index`（block height）或 `hash` 查询；二者同时存在时优先
/// 使用 `index`。
///
/// [API Spec](https://www.rosetta-api.org/docs/BlockApi.html#block)
async fn block(request: BlockRequest, server_context: RosettaContext) -> ApiResult<BlockResponse> {
    debug!("/block");
    trace!(
        request = ?request,
        server_context = ?server_context,
        "/block",
    );

    check_network(request.network_identifier, &server_context)?;

    // 解析 block index 或 hash；两者都缺失时读取当前最新 block。
    let block_index =
        get_block_index_from_request(&server_context, request.block_identifier).await?;

    let (parent_transaction, block) = get_block_by_index(
        server_context.block_cache()?.as_ref(),
        block_index,
        server_context.chain_id,
    )
    .await?;

    // 默认可丢弃没有 Rosetta operations 的交易以减少响应体；metadata 可要求保留。
    let keep_empty_transactions = request
        .metadata
        .as_ref()
        .and_then(|inner| inner.keep_empty_transactions)
        .unwrap_or_default();

    // 把 Aptos BCS block 转换成 Rosetta Block 表示。
    let block = build_block(
        &server_context,
        parent_transaction,
        block,
        server_context.chain_id,
        keep_empty_transactions,
    )
    .await?;

    Ok(BlockResponse { block })
}

/// 构造 Rosetta Block，其中每个 Transaction 的 `operations` 来自 Aptos 交易的
/// write set、event 或失败 payload 推导。
async fn build_block(
    server_context: &RosettaContext,
    parent_block_identifier: BlockIdentifier,
    block: aptos_rest_client::aptos_api_types::BcsBlock,
    chain_id: ChainId,
    keep_empty_transactions: bool,
) -> ApiResult<Block> {
    // Aptos block timestamp 是微秒，Rosetta Block timestamp 使用毫秒。
    let timestamp = get_timestamp(block.block_timestamp);
    let block_identifier = BlockIdentifier::from_block(&block, chain_id);

    // 转换 block 内交易，构造 Rosetta Transaction 列表。
    let mut transactions: Vec<Transaction> = Vec::new();
    // TODO: 可并行转换交易，最后再排序。
    if let Some(txns) = block.transactions {
        // 将 Aptos 交易转换成 Rosetta 外部表示。
        for txn in txns {
            let transaction = Transaction::from_transaction(server_context, txn).await?;

            // 没有 operations 的交易默认跳过，因为 Rosetta 客户端主要消费 operation 变化。
            if keep_empty_transactions || !transaction.operations.is_empty() {
                transactions.push(transaction)
            }
        }
    }

    // Rosetta 要求交易顺序稳定；大 block 上排序可能有成本。
    transactions.sort_by(|first, second| first.metadata.version.0.cmp(&second.metadata.version.0));

    Ok(Block {
        block_identifier,
        parent_block_identifier,
        timestamp,
        transactions,
    })
}

/// 按 block height 读取 block，并返回父 block identifier。
async fn get_block_by_index(
    block_cache: &BlockRetriever,
    block_height: u64,
    chain_id: ChainId,
) -> ApiResult<(
    BlockIdentifier,
    aptos_rest_client::aptos_api_types::BcsBlock,
)> {
    let block = block_cache.get_block_by_height(block_height, true).await?;

    // genesis block 的 parent_block_identifier 填自身，符合 Rosetta 规范：
    // https://www.rosetta-api.org/docs/common_mistakes.html#malformed-genesis-block
    if block_height == 0 {
        Ok((BlockIdentifier::from_block(&block, chain_id), block))
    } else {
        // 读取前一个 block 的 identifier。
        let prev_block = block_cache
            .get_block_by_height(block_height - 1, false)
            .await?;
        let prev_block_id = BlockIdentifier::from_block(&prev_block, chain_id);

        // 返回当前 block 与父 identifier。
        Ok((prev_block_id, block))
    }
}

/// 不包含交易列表的 block 摘要，用于边界和余额查询。
#[derive(Clone, Debug)]
pub struct BlockInfo {
    /// block identifier，包含 block hash 和 block height。
    pub block_id: BlockIdentifier,
    /// 毫秒时间戳。
    pub timestamp: u64,
    /// block 中最后一个 version，用于读取 block 结束时状态。
    pub last_version: u64,
}

impl BlockInfo {
    pub fn from_block(
        block: &aptos_rest_client::aptos_api_types::BcsBlock,
        chain_id: ChainId,
    ) -> BlockInfo {
        BlockInfo {
            block_id: BlockIdentifier::from_block(block, chain_id),
            timestamp: get_timestamp(block.block_timestamp),
            last_version: block.last_version,
        }
    }
}

/// block 查询器，用于按 height 读取 block 边界信息；当前名称带 cache，但不
/// 保存跨请求缓存。
#[derive(Debug)]
pub struct BlockRetriever {
    page_size: u16,
    rest_client: Arc<aptos_rest_client::Client>,
}

impl BlockRetriever {
    pub fn new(page_size: u16, rest_client: Arc<aptos_rest_client::Client>) -> Self {
        BlockRetriever {
            page_size,
            rest_client,
        }
    }

    /// 按 height 读取 block 摘要。
    pub async fn get_block_info_by_height(
        &self,
        height: u64,
        chain_id: ChainId,
    ) -> ApiResult<BlockInfo> {
        // genesis block 摘要固定构造。
        if height == 0 {
            return Ok(BlockInfo {
                block_id: BlockIdentifier {
                    index: 0,
                    hash: BlockHash::new(chain_id, 0).to_string(),
                },
                timestamp: Y2K_MS,
                last_version: 0,
            });
        }

        let block = self.get_block_by_height(height, false).await?;
        Ok(BlockInfo::from_block(&block, chain_id))
    }

    /// 按 height 读取完整或摘要 block。
    pub async fn get_block_by_height(
        &self,
        height: u64,
        with_transactions: bool,
    ) -> ApiResult<aptos_rest_client::aptos_api_types::BcsBlock> {
        // 读取交易时必须传 page size，理想情况下应大于最大 block 大小，否则
        // 可能漏掉交易。
        if with_transactions {
            Ok(self
                .rest_client
                .get_full_block_by_height_bcs(height, self.page_size)
                .await?
                .into_inner())
        } else {
            Ok(self
                .rest_client
                .get_block_by_height_bcs(height, false)
                .await?
                .into_inner())
        }
    }
}
