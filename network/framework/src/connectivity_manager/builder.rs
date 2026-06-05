// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    application::storage::PeersAndMetadata,
    connectivity_manager::{ConnectivityManager, ConnectivityRequest},
    counters,
    peer_manager::{conn_notifs_channel, ConnectionRequestSender},
};
use aptos_config::{
    config::{AccessControlPolicy, PeerSet},
    network_id::NetworkContext,
};
use aptos_time_service::TimeService;
use std::{sync::Arc, time::Duration};
use tokio::runtime::Handle;
use tokio_retry::strategy::ExponentialBackoff;

pub type ConnectivityManagerService = ConnectivityManager<ExponentialBackoff>;

/// ConnectivityManager 的装配器。
///
/// builder 创建请求通道并暂存 service 本体；`start()` 只能调用一次，会把 service 移入
/// 传入的 Tokio executor。返回给外部的 `conn_mgr_reqs_tx` 是控制面入口，用于在运行中
/// 请求检查连接、更新 seeds 或触发拨号。
pub struct ConnectivityManagerBuilder {
    connectivity_manager: Option<ConnectivityManagerService>,
    conn_mgr_reqs_tx: aptos_channels::Sender<ConnectivityRequest>,
}

impl ConnectivityManagerBuilder {
    /// 构造带指数退避策略的 connectivity manager。
    ///
    /// `peers_and_metadata` 是 PeerManager 与应用层共享的连接视图；`connection_reqs_tx`
    /// 是向 PeerManager 发起 outbound dial 的唯一通道；`connection_notifs_rx` 则接收
    /// 已连接/断开通知，用于更新本地目标 peer 集合。
    pub fn create(
        network_context: NetworkContext,
        time_service: TimeService,
        peers_and_metadata: Arc<PeersAndMetadata>,
        seeds: PeerSet,
        connectivity_check_interval_ms: u64,
        backoff_base: u64,
        max_connection_delay_ms: u64,
        channel_size: usize,
        connection_reqs_tx: ConnectionRequestSender,
        connection_notifs_rx: conn_notifs_channel::Receiver,
        outbound_connection_limit: Option<usize>,
        mutual_authentication: bool,
        enable_latency_aware_dialing: bool,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
    ) -> Self {
        let (conn_mgr_reqs_tx, conn_mgr_reqs_rx) = aptos_channels::new(
            channel_size,
            &counters::PENDING_CONNECTIVITY_MANAGER_REQUESTS,
        );

        Self {
            conn_mgr_reqs_tx,
            connectivity_manager: Some(ConnectivityManager::new(
                network_context,
                time_service,
                peers_and_metadata,
                seeds,
                connection_reqs_tx,
                connection_notifs_rx,
                conn_mgr_reqs_rx,
                Duration::from_millis(connectivity_check_interval_ms),
                ExponentialBackoff::from_millis(backoff_base).factor(1000),
                Duration::from_millis(max_connection_delay_ms),
                outbound_connection_limit,
                mutual_authentication,
                enable_latency_aware_dialing,
                access_control_policy,
            )),
        }
    }

    pub fn conn_mgr_reqs_tx(&self) -> aptos_channels::Sender<ConnectivityRequest> {
        self.conn_mgr_reqs_tx.clone()
    }

    /// 启动 connectivity manager 的异步事件循环。
    ///
    /// `take()` 确保同一个 service 不会被重复 spawn；builder 保留的 sender clone 仍可在
    /// service 启动后继续作为控制入口使用。
    pub fn start(&mut self, executor: &Handle) {
        let conn_mgr = self
            .connectivity_manager
            .take()
            .expect("Service Must be present");
        executor.spawn(conn_mgr.start());
    }
}
