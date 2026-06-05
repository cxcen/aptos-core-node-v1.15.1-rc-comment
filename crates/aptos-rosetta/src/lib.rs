// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos Rosetta API。
//!
//! [Rosetta API Spec](https://www.rosetta-api.org/docs/Reference.html)

use crate::{
    block::BlockRetriever,
    common::{handle_request, native_coin, usdc_currency, usdc_testnet_currency, with_context},
    error::{ApiError, ApiResult},
    types::Currency,
};
use aptos_config::config::ApiConfig;
use aptos_logger::debug;
use aptos_types::{account_address::AccountAddress, chain_id::ChainId};
use aptos_warp_webserver::{logger, Error, WebServer};
use std::{collections::HashSet, convert::Infallible, sync::Arc};
use tokio::task::JoinHandle;
use warp::{
    http::{HeaderValue, Method, StatusCode},
    reply, Filter, Rejection, Reply,
};

mod account;
mod block;
mod construction;
mod network;

pub mod client;
pub mod common;
pub mod error;
pub mod types;

#[cfg(test)]
mod test;

pub const NODE_VERSION: &str = "0.1";
pub const ROSETTA_VERSION: &str = "1.4.12";

/// 所有 Rosetta API 共享的请求上下文。这里保存的是代理层需要的外部网络、
/// fullnode client、block 查询器和对外 currency 列表，不是 VM/storage 上下文。
#[derive(Clone, Debug)]
pub struct RosettaContext {
    /// 连接 fullnode 的 REST client；offline 模式为空。
    rest_client: Option<Arc<aptos_rest_client::Client>>,
    /// 当前 Rosetta 实例接受的 chain id。
    pub chain_id: ChainId,
    /// block 查询器；名称保留为 cache，但当前实现主要负责按 height 拉取 block。
    pub block_cache: Option<Arc<BlockRetriever>>,
    /// 该 Rosetta 实例对外支持的 currency 集合。
    pub currencies: HashSet<Currency>,
}

impl RosettaContext {
    pub async fn new(
        rest_client: Option<Arc<aptos_rest_client::Client>>,
        chain_id: ChainId,
        block_cache: Option<Arc<BlockRetriever>>,
        mut currencies: HashSet<Currency>,
    ) -> Self {
        // APT 始终是基础支持 currency。
        currencies.insert(native_coin());

        // 根据网络自动加入对应 USDC currency。
        if chain_id.is_mainnet() {
            currencies.insert(usdc_currency());
        } else if chain_id.is_testnet() {
            currencies.insert(usdc_testnet_currency());
        }

        RosettaContext {
            rest_client,
            chain_id,
            block_cache,
            currencies,
        }
    }

    fn rest_client(&self) -> ApiResult<Arc<aptos_rest_client::Client>> {
        if let Some(ref client) = self.rest_client {
            Ok(client.clone())
        } else {
            Err(ApiError::NodeIsOffline)
        }
    }

    fn block_cache(&self) -> ApiResult<Arc<BlockRetriever>> {
        if let Some(ref block_cache) = self.block_cache {
            Ok(block_cache.clone())
        } else {
            Err(ApiError::NodeIsOffline)
        }
    }
}

/// 创建并启动基于 warp 的 Rosetta HTTP server runtime。
pub fn bootstrap(
    chain_id: ChainId,
    api_config: ApiConfig,
    rest_client: Option<aptos_rest_client::Client>,
    supported_currencies: HashSet<Currency>,
) -> anyhow::Result<tokio::runtime::Runtime> {
    let runtime = aptos_runtimes::spawn_named_runtime("rosetta".into(), None);

    debug!("Starting up Rosetta server with {:?}", api_config);

    runtime.spawn(bootstrap_async(
        chain_id,
        api_config,
        rest_client,
        supported_currencies,
    ));
    Ok(runtime)
}

/// 在已有 async runtime 中创建 Rosetta HTTP server。
pub async fn bootstrap_async(
    chain_id: ChainId,
    api_config: ApiConfig,
    rest_client: Option<aptos_rest_client::Client>,
    supported_currencies: HashSet<Currency>,
) -> anyhow::Result<JoinHandle<()>> {
    debug!("Starting up Rosetta server with {:?}", api_config);

    if let Some(ref client) = rest_client {
        assert_eq!(
            chain_id.id(),
            client
                .get_ledger_information()
                .await
                .expect("Should successfully get ledger information from Rest API on bootstap")
                .into_inner()
                .chain_id,
            "Failed to match Rosetta chain Id to upstream server"
        );
    }

    let api = WebServer::from(api_config.clone());
    let handle = tokio::spawn(async move {
        // online 模式才有 fullnode client，因此也才创建 block 查询器。
        let rest_client = rest_client.map(Arc::new);

        // TODO: BlockRetriever 当前没有真正缓存，`block_cache` 名称后续应调整。
        let block_cache = rest_client.as_ref().map(|rest_client| {
            Arc::new(BlockRetriever::new(
                api_config.max_transactions_page_size,
                rest_client.clone(),
            ))
        });

        let context = RosettaContext::new(
            rest_client.clone(),
            chain_id,
            block_cache,
            supported_currencies,
        )
        .await;
        api.serve(routes(context)).await;
    });
    Ok(handle)
}

/// Collection of all routes for the server
pub fn routes(
    context: RosettaContext,
) -> impl Filter<Extract = (impl Reply,), Error = Infallible> + Clone {
    account::routes(context.clone())
        .or(block::block_route(context.clone()))
        .or(construction::combine_route(context.clone()))
        .or(construction::derive_route(context.clone()))
        .or(construction::hash_route(context.clone()))
        .or(construction::metadata_route(context.clone()))
        .or(construction::parse_route(context.clone()))
        .or(construction::payloads_route(context.clone()))
        .or(construction::preprocess_route(context.clone()))
        .or(construction::submit_route(context.clone()))
        .or(network::list_route(context.clone()))
        .or(network::options_route(context.clone()))
        .or(network::status_route(context.clone()))
        .or(health_check_route(context))
        .with(
            warp::cors()
                .allow_any_origin()
                .allow_methods(vec![Method::GET, Method::POST])
                .allow_headers(vec![warp::http::header::CONTENT_TYPE]),
        )
        .with(logger())
        .recover(handle_rejection)
}

/// Handle error codes from warp
async fn handle_rejection(err: Rejection) -> Result<impl Reply, Infallible> {
    debug!("Failed with: {:?}", err);
    let body = reply::json(&Error::new(
        StatusCode::INTERNAL_SERVER_ERROR,
        format!("unexpected error: {:?}", err),
    ));
    let mut rep = reply::with_status(body, StatusCode::INTERNAL_SERVER_ERROR).into_response();
    rep.headers_mut()
        .insert("access-control-allow-origin", HeaderValue::from_static("*"));
    Ok(rep)
}

/// These parameters are directly passed onto the underlying rest server for a healthcheck
#[derive(serde::Deserialize)]
struct HealthCheckParams {
    pub duration_secs: Option<u64>,
}

/// Default amount of time the fullnode is accepted to be behind (arbitrarily it's 5 minutes)
const HEALTH_CHECK_DEFAULT_SECS: u64 = 300;

pub fn health_check_route(
    server_context: RosettaContext,
) -> impl Filter<Extract = (impl warp::Reply,), Error = warp::Rejection> + Clone {
    warp::path!("-" / "healthy")
        .and(warp::path::end())
        .and(warp::query().map(move |params: HealthCheckParams| params))
        .and(with_context(server_context))
        .and_then(handle_request(health_check))
}

/// Calls the underlying REST health check
async fn health_check(
    params: HealthCheckParams,
    server_context: RosettaContext,
) -> ApiResult<&'static str> {
    let rest_client = server_context.rest_client()?;
    let duration_secs = params.duration_secs.unwrap_or(HEALTH_CHECK_DEFAULT_SECS);
    rest_client.health_check(duration_secs).await?;

    Ok("aptos-node:ok")
}
