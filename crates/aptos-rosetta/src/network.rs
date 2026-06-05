// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{check_network, handle_request, with_context, with_empty_request},
    error::ApiError,
    types::{
        Allow, MetadataRequest, NetworkListResponse, NetworkOptionsResponse, NetworkRequest,
        NetworkStatusResponse, OperationStatusType, OperationType, Version,
    },
    RosettaContext, NODE_VERSION, ROSETTA_VERSION,
};
use aptos_logger::{debug, trace};
use warp::Filter;

pub fn list_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("network" / "list")
        .and(warp::post())
        .and(with_empty_request())
        .and(with_context(server_context))
        .and_then(handle_request(network_list))
}

pub fn options_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("network" / "options")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(network_options))
}

pub fn status_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("network" / "status")
        .and(warp::post())
        .and(warp::body::json())
        .and(with_context(server_context))
        .and_then(handle_request(network_status))
}

/// 列出该 Rosetta proxy 支持的 NetworkIdentifier，也就是当前 ChainId。
///
/// 该接口不需要 fullnode 连接，offline 模式也可运行。
///
/// [API Spec](https://www.rosetta-api.org/docs/NetworkApi.html#networklist)
async fn network_list(
    _empty: MetadataRequest,
    server_context: RosettaContext,
) -> Result<NetworkListResponse, ApiError> {
    debug!("/network/list");
    trace!(
        server_context = ?server_context,
        "network_list",
    );

    // 单个 Rosetta server 一次只服务一个 chain。
    let response = NetworkListResponse {
        network_identifiers: vec![server_context.chain_id.into()],
    };

    Ok(response)
}

/// 获取 Rosetta network options。
///
/// 响应声明该实例支持的错误、operation、状态与版本信息。该接口不需要
/// fullnode 连接，offline 模式也可运行。
///
/// [API Spec](https://www.rosetta-api.org/docs/NetworkApi.html#networkoptions)
async fn network_options(
    request: NetworkRequest,
    server_context: RosettaContext,
) -> Result<NetworkOptionsResponse, ApiError> {
    debug!("/network/options");
    trace!(
        request = ?request,
        server_context = ?server_context,
        "network_options",
    );

    check_network(request.network_identifier, &server_context)?;

    let version = Version {
        rosetta_version: ROSETTA_VERSION.to_string(),
        // TODO: 通过 REST API 从节点读取真实 node version。
        node_version: NODE_VERSION.to_string(),
        middleware_version: "0.1.0".to_string(),
    };

    // 收集 Rosetta spec 要求声明的可用状态、operation 和错误集合。
    let operation_statuses = OperationStatusType::all()
        .into_iter()
        .map(|status| status.into())
        .collect();
    let operation_types = OperationType::all()
        .into_iter()
        .map(|op| op.to_string())
        .collect();
    let errors = ApiError::all()
        .into_iter()
        .map(|err| err.into_error())
        .collect();

    let allow = Allow {
        operation_statuses,
        operation_types,
        errors,
        // 允许历史余额查询；剪枝场景由下游 API 返回错误。
        historical_balance_lookup: true,
        // timestamp 实际从 block 2 开始，因为 block 0 是 genesis，block 1 没有有效 timestamp。
        timestamp_start_index: 2,
        // 当前不支持 call methods；未来可能用于 view function。
        call_methods: vec![],
        balance_exemptions: vec![],
        // 当前不支持 mempool 余额影响查询。
        mempool_coins: false,
    };

    let response = NetworkOptionsResponse { version, allow };

    Ok(response)
}

/// 获取 network status，包括最新 block、genesis、剪枝边界等外部状态。
///
/// 该接口需要 fullnode 连接，从 REST API 读取当前 ledger 状态。
///
/// [API Spec](https://www.rosetta-api.org/docs/NetworkApi.html#networkoptions)
async fn network_status(
    request: NetworkRequest,
    server_context: RosettaContext,
) -> Result<NetworkStatusResponse, ApiError> {
    debug!("/network/status");
    trace!(
        request = ?request,
        server_context = ?server_context,
        "network_status",
    );

    check_network(request.network_identifier, &server_context)?;
    let chain_id = server_context.chain_id;
    let rest_client = server_context.rest_client()?;
    let block_cache = server_context.block_cache()?;

    // 读取 genesis block 信息。
    let genesis_block_identifier = block_cache
        .get_block_info_by_height(0, chain_id)
        .await?
        .block_id;

    // 读取当前 ledger state。
    let response = rest_client.get_ledger_information().await?;
    let state = response.state();

    // 读取剪枝后仍可访问的最早 block。
    let oldest_block_identifier = block_cache
        .get_block_info_by_height(state.oldest_block_height, chain_id)
        .await?
        .block_id;

    // 读取最新 block。
    let current_block = block_cache
        .get_block_info_by_height(state.block_height, chain_id)
        .await?;
    let current_block_identifier = current_block.block_id;

    let response = NetworkStatusResponse {
        current_block_identifier,
        current_block_timestamp: current_block.timestamp,
        genesis_block_identifier,
        oldest_block_identifier,
        sync_status: None,
        peers: vec![],
    };

    Ok(response)
}
