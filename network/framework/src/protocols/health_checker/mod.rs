// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 用于确认 peer 存活性的健康检查协议。
//!
//! HealthChecker 会周期性检查当前连接 peer，向 peer 发送 Ping 探测并期待收到带相同 nonce
//! 的 Pong。某个 peer 连续探测失败超过阈值后，HealthChecker 会请求断开连接，并依赖
//! ConnectivityManager 或远端重新建立连接。
//!
//! 后续可改进方向:
//! - 将 ping 失败解释策略抽象为可插拔策略。
//! - 将成功收到的入站 ping 也作为远端健康信号。
//! - 仅在一段时间没有应用层通信时才 ping 对端。
use crate::{
    application::interface::NetworkClientInterface,
    constants::NETWORK_CHANNEL_SIZE,
    counters,
    logging::NetworkSchema,
    peer::DisconnectReason,
    protocols::{
        health_checker::interface::HealthCheckNetworkInterface,
        network::{
            Event, NetworkApplicationConfig, NetworkClientConfig, NetworkEvents,
            NetworkServiceConfig,
        },
        rpc::error::RpcError,
    },
    ProtocolId,
};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::network_id::{NetworkContext, PeerNetworkId};
use aptos_logger::prelude::*;
use aptos_short_hex_str::AsShortHexStr;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::PeerId;
use bytes::Bytes;
use futures::{
    channel::oneshot,
    stream::{FuturesUnordered, StreamExt},
};
use rand::{rngs::SmallRng, Rng, SeedableRng};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, time::Duration};
use tokio::time::timeout;

pub mod builder;
mod interface;
#[cfg(test)]
mod test;

// TODO: 后续移除健康检查协议，并由 peer monitoring service 承担健康探测职责。
pub type HealthCheckerNetworkEvents = NetworkEvents<HealthCheckerMsg>;
pub fn health_checker_network_config() -> NetworkApplicationConfig {
    let direct_send_protocols = vec![]; // Health checker 不使用 direct send。
    let rpc_protocols = vec![ProtocolId::HealthCheckerRpc];

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(NETWORK_CHANNEL_SIZE)
            .queue_style(QueueStyle::LIFO)
            .counters(&counters::PENDING_HEALTH_CHECKER_NETWORK_EVENTS),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum HealthCheckerMsg {
    Ping(Ping),
    Pong(Pong),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Ping(u32);

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct Pong(u32);

/// 执行 Ping/Pong 健康检查的 actor。
pub struct HealthChecker<NetworkClient> {
    network_context: NetworkContext,
    /// 可 mock 的时间服务，用于 ticker 和超时。
    time_service: TimeService,
    /// 发起网络请求、接收事件和维护健康状态的接口。
    network_interface: HealthCheckNetworkInterface<NetworkClient>,
    /// 为每轮 ping 生成 nonce 的随机数生成器。
    rng: SmallRng,
    /// 每轮健康检查之间的间隔。
    ping_interval: Duration,
    /// 单次 Ping RPC 的超时时间。
    ping_timeout: Duration,
    /// 判定 peer 不健康前可容忍的连续 ping 失败次数。
    ping_failures_tolerated: u64,
    /// 健康检查失败时是否主动断开连接。
    disconnect_on_failure: bool,
    /// 健康检查轮次计数器。
    round: u64,
    /// 上一轮检测到的已连接 peer 集合。
    known_peers: HashSet<PeerId>,
}

impl<NetworkClient: NetworkClientInterface<HealthCheckerMsg> + Unpin> HealthChecker<NetworkClient> {
    /// 创建 HealthChecker actor。
    pub fn new(
        network_context: NetworkContext,
        time_service: TimeService,
        network_interface: HealthCheckNetworkInterface<NetworkClient>,
        ping_interval: Duration,
        ping_timeout: Duration,
        ping_failures_tolerated: u64,
        disconnect_on_failure: bool,
    ) -> Self {
        HealthChecker {
            network_context,
            time_service,
            network_interface,
            rng: SmallRng::from_entropy(),
            ping_interval,
            ping_timeout,
            ping_failures_tolerated,
            disconnect_on_failure,
            round: 0,
            known_peers: HashSet::new(),
        }
    }

    /// 比较当前连接 peer 和上一轮已知集合，检测新增/丢失 peer 并同步健康数据。
    fn detect_peer_changes(&mut self) {
        // 读取当前网络实例下的已连接 peer。
        let peers_and_metadata = self.network_interface.get_peers_and_metadata();
        let current_peers = match peers_and_metadata.get_connected_peers_and_metadata() {
            Ok(peers_and_metadata) => {
                let self_network_id = self.network_context.network_id();
                // 只保留当前 network id 下的 peer。
                peers_and_metadata
                    .into_iter()
                    .filter(|(peer_network_id, _)| peer_network_id.network_id() == self_network_id)
                    .map(|(peer_network_id, _)| peer_network_id.peer_id())
                    .collect::<HashSet<_>>()
            },
            Err(e) => {
                warn!(
                    NetworkSchema::new(&self.network_context),
                    error = ?e,
                    "{} Failed to get connected peers: {}",
                    self.network_context,
                    e
                );
                return;
            },
        };
        // 发现新增 peer 时初始化其健康检查状态。
        for peer_id in current_peers.difference(&self.known_peers) {
            info!(
                NetworkSchema::new(&self.network_context).remote_peer(peer_id),
                "{} New peer detected: {}",
                self.network_context,
                peer_id.short_str()
            );
            self.network_interface
                .create_peer_and_health_data(*peer_id, self.round);
        }
        // 发现丢失 peer 时删除对应健康检查状态。
        for peer_id in self.known_peers.difference(&current_peers) {
            info!(
                NetworkSchema::new(&self.network_context).remote_peer(peer_id),
                "{} Lost peer detected: {}",
                self.network_context,
                peer_id.short_str()
            );
            self.network_interface.remove_peer_and_health_data(peer_id);
        }
        // 保存本轮快照，供下一轮计算差异。
        self.known_peers = current_peers;
    }

    /// 启动健康检查 actor；测试代码以外不应传入额外连接事件源。
    pub async fn start(mut self) {
        let mut tick_handlers = FuturesUnordered::new();
        info!(
            NetworkSchema::new(&self.network_context),
            "{} Health checker actor started", self.network_context
        );

        let ticker = self.time_service.interval(self.ping_interval);
        tokio::pin!(ticker);
        // 启动时先初始化当前已连接 peer 的健康状态。
        self.detect_peer_changes();

        loop {
            futures::select! {
                maybe_event = self.network_interface.next() => {
                    // PeerManager drop 对应网络实例后，事件流结束，HealthChecker 随之退出。
                    let event = match maybe_event {
                        Some(event) => event,
                        None => break,
                    };

                    match event {
                        Event::RpcRequest(peer_id, msg, protocol, res_tx) => {
                            match msg {
                                HealthCheckerMsg::Ping(ping) => self.handle_ping_request(peer_id, ping, protocol, res_tx),
                                _ => {
                                    warn!(
                                        SecurityEvent::InvalidHealthCheckerMsg,
                                        NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                                        rpc_message = msg,
                                        "{} Unexpected RPC message from {}",
                                        self.network_context,
                                        peer_id
                                    );
                                    debug_assert!(false, "Unexpected rpc request");
                                }
                            };
                        }
                        Event::Message(peer_id, msg) => {
                            error!(
                                SecurityEvent::InvalidNetworkEventHC,
                                NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                                "{} Unexpected direct send from {} msg {:?}",
                                self.network_context,
                                peer_id,
                                msg,
                            );
                            debug_assert!(false, "Unexpected network event");
                        }
                    }
                }
                _ = ticker.select_next_some() => {
                    self.round += 1;
                    // 每轮开始前刷新 peer 增删状态。
                    self.detect_peer_changes();

                    let connected = self.network_interface.connected_peers();
                    if connected.is_empty() {
                        trace!(
                            NetworkSchema::new(&self.network_context),
                            round = self.round,
                            "{} No connected peer to ping round: {}",
                            self.network_context,
                            self.round
                        );
                        continue
                    }

                    for peer_id in connected {
                        let nonce = self.rng.r#gen::<u32>();
                        trace!(
                            NetworkSchema::new(&self.network_context),
                            round = self.round,
                            "{} Will ping: {} for round: {} nonce: {}",
                            self.network_context,
                            peer_id.short_str(),
                            self.round,
                            nonce
                        );

                        tick_handlers.push(Self::ping_peer(
                            self.network_context,
                            self.network_interface.network_client(),
                            peer_id,
                            self.round,
                            nonce,
                            self.ping_timeout,
                        ));
                    }
                }
                res = tick_handlers.select_next_some() => {
                    let (peer_id, round, nonce, ping_result) = res;
                    self.handle_ping_response(peer_id, round, nonce, ping_result).await;
                }
            }
        }
        warn!(
            NetworkSchema::new(&self.network_context),
            "{} Health checker actor terminated", self.network_context
        );
    }

    fn handle_ping_request(
        &mut self,
        peer_id: PeerId,
        ping: Ping,
        protocol: ProtocolId,
        res_tx: oneshot::Sender<Result<Bytes, RpcError>>,
    ) {
        let message = match protocol.to_bytes(&HealthCheckerMsg::Pong(Pong(ping.0))) {
            Ok(msg) => msg,
            Err(e) => {
                warn!(
                    NetworkSchema::new(&self.network_context),
                    error = ?e,
                    "{} Unable to serialize pong response: {}", self.network_context, e
                );
                return;
            },
        };
        trace!(
            NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
            "{} Sending Pong response to peer: {} with nonce: {}",
            self.network_context,
            peer_id.short_str(),
            ping.0,
        );
        // 收到对端主动 Ping 也说明该 peer 当前可达，重置失败计数。
        self.network_interface.reset_peer_failures(peer_id);

        let _ = res_tx.send(Ok(message.into()));
    }

    async fn handle_ping_response(
        &mut self,
        peer_id: PeerId,
        round: u64,
        req_nonce: u32,
        ping_result: Result<Pong, RpcError>,
    ) {
        match ping_result {
            Ok(pong) => {
                if pong.0 == req_nonce {
                    trace!(
                        NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                        rount = round,
                        "{} Ping successful for peer: {} round: {}",
                        self.network_context,
                        peer_id.short_str(),
                        round
                    );
                    // pong 成功时推进该 peer 的最新成功轮次，并清零失败计数。
                    self.network_interface
                        .reset_peer_round_state(peer_id, round);
                } else {
                    warn!(
                        SecurityEvent::InvalidHealthCheckerMsg,
                        NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                        "{} Pong nonce doesn't match Ping nonce. Round: {}, Pong: {}, Ping: {}",
                        self.network_context,
                        round,
                        pong.0,
                        req_nonce
                    );
                    debug_assert!(false, "Pong nonce doesn't match our challenge Ping nonce");
                }
            },
            Err(err) => {
                warn!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    round = round,
                    "{} Ping failed for peer: {} round: {} with error: {:#}",
                    self.network_context,
                    peer_id.short_str(),
                    round,
                    err
                );
                self.network_interface
                    .increment_peer_round_failure(peer_id, round);
                // 连续失败次数超过阈值时，HealthChecker 只负责断连，重连由 ConnectivityManager 或远端处理。
                let failures = self
                    .network_interface
                    .get_peer_failures(peer_id)
                    .unwrap_or(0);
                if failures > self.ping_failures_tolerated {
                    // 只有配置允许时才主动断开健康检查失败的 peer。
                    if self.disconnect_on_failure {
                        info!(
                            NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                            "{} Disconnecting from peer: {}",
                            self.network_context,
                            peer_id.short_str()
                        );
                        let peer_network_id =
                            PeerNetworkId::new(self.network_context.network_id(), peer_id);
                        if let Err(err) = timeout(
                            Duration::from_millis(50),
                            self.network_interface.disconnect_peer(
                                peer_network_id,
                                DisconnectReason::NetworkHealthCheckFailure,
                            ),
                        )
                        .await
                        {
                            warn!(
                                NetworkSchema::new(&self.network_context)
                                    .remote_peer(&peer_id),
                                error = ?err,
                                "{} Failed to disconnect from peer: {} with error: {:?}",
                                self.network_context,
                                peer_id.short_str(),
                                err
                            );
                        }
                    } else {
                        warn!(
                            NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                            "{} Too many ping failures for peer: {}, but disconnect is disabled",
                            self.network_context,
                            peer_id.short_str()
                        );
                    }
                }
            },
        }
    }

    async fn ping_peer(
        network_context: NetworkContext,
        network_client: NetworkClient, // TODO: 后续通过接口注入，避免直接传递完整 client。
        peer_id: PeerId,
        round: u64,
        nonce: u32,
        ping_timeout: Duration,
    ) -> (PeerId, u64, u32, Result<Pong, RpcError>) {
        trace!(
            NetworkSchema::new(&network_context).remote_peer(&peer_id),
            round = round,
            "{} Sending Ping request to peer: {} for round: {} nonce: {}",
            network_context,
            peer_id.short_str(),
            round,
            nonce
        );
        let peer_network_id = PeerNetworkId::new(network_context.network_id(), peer_id);
        let res_pong_msg = network_client
            .send_to_peer_rpc(
                HealthCheckerMsg::Ping(Ping(nonce)),
                ping_timeout,
                peer_network_id,
            )
            .await
            .map_err(|error| RpcError::Error(error.into()))
            .and_then(|msg| match msg {
                HealthCheckerMsg::Pong(res) => Ok(res),
                _ => Err(RpcError::InvalidRpcResponse),
            });
        (peer_id, round, nonce, res_pong_msg)
    }
}
