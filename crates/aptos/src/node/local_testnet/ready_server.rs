// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{health_checker::HealthChecker, traits::ServiceManager, RunLocalnet};
use anyhow::Result;
use async_trait::async_trait;
use clap::Parser;
use maplit::hashset;
use poem::{
    get, handler,
    http::StatusCode,
    listener::TcpListener,
    middleware::Tracing,
    web::{Data, Json},
    EndpointExt, IntoResponse, Route, Server,
};
use serde::Serialize;
use std::{
    collections::HashSet,
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};
use tokio::time::timeout;

/// localnet ready server 参数。
///
/// ready server 允许用户或客户端通过单一 endpoint 判断 localnet 中所有服务是否 ready，
/// 不需要逐个 ping Node API、faucet、Postgres、processors 或 indexer API。
#[derive(Debug, Clone, Parser)]
pub struct ReadyServerArgs {
    /// ready server 监听端口。它在 `/` 暴露整个 localnet 的 readiness 检查。
    #[clap(long, default_value_t = 8070)]
    pub ready_server_listen_port: u16,
}

#[derive(Clone, Debug)]
pub struct ReadyServerManager {
    config: ReadyServerArgs,
    bind_to: Ipv4Addr,
    health_checkers: HashSet<HealthChecker>,
}

impl ReadyServerManager {
    pub fn new(
        args: &RunLocalnet,
        bind_to: Ipv4Addr,
        health_checkers: HashSet<HealthChecker>,
    ) -> Result<Self> {
        Ok(ReadyServerManager {
            config: args.ready_server_args.clone(),
            bind_to,
            health_checkers,
        })
    }
}

#[async_trait]
impl ServiceManager for ReadyServerManager {
    fn get_name(&self) -> String {
        "Ready Server".to_string()
    }

    fn get_health_checkers(&self) -> HashSet<HealthChecker> {
        // ready server 本身就是 health check 聚合入口，不再为它注册额外 health check。
        hashset! {}
    }

    fn get_prerequisite_health_checkers(&self) -> HashSet<&HealthChecker> {
        // ready server 应先启动，让外部客户端能看到其它服务逐步 ready。
        hashset! {}
    }

    async fn run_service(self: Box<ReadyServerManager>) -> Result<()> {
        run_ready_server(self.health_checkers, self.config, self.bind_to).await
    }
}

/// 运行一个 web server，在单一端口暴露统一 health checking endpoint。
///
/// 客户端可通过 `/` 获得 ready / not_ready 列表；HTTP 状态码为 200 表示全部 ready。
pub async fn run_ready_server(
    health_checkers: HashSet<HealthChecker>,
    config: ReadyServerArgs,
    bind_to: Ipv4Addr,
) -> Result<()> {
    let app = Route::new()
        .at("/", get(root))
        .data(HealthCheckers { health_checkers })
        .with(Tracing);
    Server::new(TcpListener::bind(SocketAddrV4::new(
        bind_to,
        config.ready_server_listen_port,
    )))
    .name("ready-server")
    .run(app)
    .await?;
    Err(anyhow::anyhow!("Ready server exited unexpectedly"))
}

#[derive(Clone, Debug)]
struct HealthCheckers {
    pub health_checkers: HashSet<HealthChecker>,
}

#[derive(Serialize)]
struct ReadyData {
    pub ready: Vec<HealthChecker>,
    pub not_ready: Vec<HealthChecker>,
}

#[handler]
async fn root(health_checkers: Data<&HealthCheckers>) -> impl IntoResponse + use<> {
    let mut ready = vec![];
    let mut not_ready = vec![];
    for health_checker in &health_checkers.health_checkers {
        // 对每个检查加 timeout，避免底层服务未 ready 时阻塞整个 ready endpoint。
        // 这是 best effort；timeout 语义见 tokio::time::timeout。
        match timeout(Duration::from_secs(3), health_checker.check()).await {
            Ok(Ok(())) => ready.push(health_checker.clone()),
            _ => {
                not_ready.push(health_checker.clone());
            },
        }
    }
    let status_code = if not_ready.is_empty() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    Json(ReadyData { ready, not_ready }).with_status(status_code)
}
