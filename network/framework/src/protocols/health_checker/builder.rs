// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    application::{interface::NetworkClient, storage::PeersAndMetadata},
    protocols::{
        health_checker::{
            interface::HealthCheckNetworkInterface, HealthChecker, HealthCheckerMsg,
            HealthCheckerNetworkEvents,
        },
        network::NetworkSender,
        wire::handshake::v1::ProtocolId::HealthCheckerRpc,
    },
};
use aptos_config::network_id::NetworkContext;
use aptos_logger::prelude::*;
use aptos_time_service::TimeService;
use maplit::hashmap;
use std::{sync::Arc, time::Duration};
use tokio::runtime::Handle;

pub struct HealthCheckerBuilder {
    service: Option<HealthChecker<NetworkClient<HealthCheckerMsg>>>,
}

impl HealthCheckerBuilder {
    /// 创建 health checker 服务。
    ///
    /// health checker 只注册 RPC 协议：client 周期性向 peer 发送健康检查请求，入站事件由
    /// `network_rx` 驱动。`peers_and_metadata` 让 client 在发送前按当前连接状态和协议支持
    /// 选择目标 peer。
    pub fn new(
        network_context: NetworkContext,
        time_service: TimeService,
        ping_interval_ms: u64,
        ping_timeout_ms: u64,
        ping_failures_tolerated: u64,
        disconnect_on_failure: bool,
        network_sender: NetworkSender<HealthCheckerMsg>,
        network_rx: HealthCheckerNetworkEvents,
        peers_and_metadata: Arc<PeersAndMetadata>,
    ) -> Self {
        let network_senders = hashmap! {network_context.network_id() => network_sender};
        let network_client = NetworkClient::new(
            vec![],
            vec![HealthCheckerRpc],
            network_senders,
            peers_and_metadata,
        );
        let service = HealthChecker::new(
            network_context,
            time_service,
            HealthCheckNetworkInterface::new(network_client, network_rx),
            Duration::from_millis(ping_interval_ms),
            Duration::from_millis(ping_timeout_ms),
            ping_failures_tolerated,
            disconnect_on_failure,
        );
        Self {
            service: Some(service),
        }
    }

    /// 在指定 executor 上启动 health checker。
    ///
    /// service 被 `take()` 移入后台任务，drop builder 不会再影响已经启动的任务；若未调用
    /// `start()`，service 会随 builder drop 而停止存在。
    pub fn start(&mut self, executor: &Handle) {
        if let Some(service) = self.service.take() {
            spawn_named!("[Network] HC", executor, service.start());
        }
    }
}
