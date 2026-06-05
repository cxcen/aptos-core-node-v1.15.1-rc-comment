// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    application::{
        error::Error, interface::NetworkClientInterface, metadata::ConnectionState,
        storage::PeersAndMetadata,
    },
    peer::DisconnectReason,
    protocols::{
        health_checker::{HealthCheckerMsg, HealthCheckerNetworkEvents},
        network::Event,
    },
};
use aptos_config::network_id::PeerNetworkId;
use aptos_infallible::RwLock;
use aptos_types::PeerId;
use futures::{stream::FusedStream, Stream};
use std::{
    collections::HashMap,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub struct HealthCheckData {
    pub round: u64,
    pub failures: u64,
}

impl HealthCheckData {
    pub fn new(round: u64) -> Self {
        HealthCheckData { round, failures: 0 }
    }
}

/// HealthChecker 访问网络层和健康状态存储的接口。
pub struct HealthCheckNetworkInterface<NetworkClient> {
    health_check_data: RwLock<HashMap<PeerId, HealthCheckData>>,
    network_client: NetworkClient,
    receiver: HealthCheckerNetworkEvents,
}

impl<NetworkClient: NetworkClientInterface<HealthCheckerMsg>>
    HealthCheckNetworkInterface<NetworkClient>
{
    pub fn new(network_client: NetworkClient, receiver: HealthCheckerNetworkEvents) -> Self {
        Self {
            health_check_data: RwLock::new(HashMap::new()),
            network_client,
            receiver,
        }
    }

    // TODO: NetworkClient 支持对应接口后，将这条路径迁移过去。
    pub fn connected_peers(&self) -> Vec<PeerId> {
        self.health_check_data.read().keys().cloned().collect()
    }

    pub async fn disconnect_peer(
        &mut self,
        peer_network_id: PeerNetworkId,
        disconnect_reason: DisconnectReason,
    ) -> Result<(), Error> {
        let _ = self.update_connection_state(peer_network_id, ConnectionState::Disconnecting);
        let result = self
            .network_client
            .disconnect_from_peer(peer_network_id, disconnect_reason)
            .await;
        let peer_id = peer_network_id.peer_id();
        if result.is_ok() {
            self.health_check_data.write().remove(&peer_id);
        }
        result
    }

    /// 更新全局 peer 连接状态。
    fn update_connection_state(
        &self,
        peer_network_id: PeerNetworkId,
        state: ConnectionState,
    ) -> Result<(), Error> {
        self.network_client
            .get_peers_and_metadata()
            .update_connection_state(peer_network_id, state)
    }

    /// 为指定 peer 创建或更新健康检查状态。
    pub fn create_peer_and_health_data(&mut self, peer_id: PeerId, round: u64) {
        self.health_check_data
            .write()
            .entry(peer_id)
            .and_modify(|health_check_data| health_check_data.round = round)
            .or_insert_with(|| HealthCheckData::new(round));
    }

    /// 移除 peer 及其健康检查状态。
    pub fn remove_peer_and_health_data(&mut self, peer_id: &PeerId) {
        self.health_check_data.write().remove(peer_id);
    }

    /// 增加指定 round 的失败次数；如果传入 round 落后于已记录状态，则忽略。
    pub fn increment_peer_round_failure(&mut self, peer_id: PeerId, round: u64) {
        if let Some(health_check_data) = self.health_check_data.write().get_mut(&peer_id) {
            if health_check_data.round <= round {
                health_check_data.failures += 1;
            }
        }
    }

    /// 清零指定 peer 的失败次数；peer 不存在时忽略。
    pub fn reset_peer_failures(&mut self, peer_id: PeerId) {
        if let Some(health_check_data) = self.health_check_data.write().get_mut(&peer_id) {
            health_check_data.failures = 0;
        }
    }

    /// 当传入 round 更新时，推进 peer 状态并清零失败次数；旧 round 会被忽略。
    pub fn reset_peer_round_state(&mut self, peer_id: PeerId, round: u64) {
        if let Some(health_check_data) = self.health_check_data.write().get_mut(&peer_id) {
            if round > health_check_data.round {
                health_check_data.round = round;
                health_check_data.failures = 0;
            }
        }
    }

    /// 返回当前记录的 peer 失败次数。
    pub fn get_peer_failures(&self, peer_id: PeerId) -> Option<u64> {
        self.health_check_data
            .read()
            .get(&peer_id)
            .map(|health_check_data| health_check_data.failures)
    }

    pub fn get_peers_and_metadata(&self) -> Arc<PeersAndMetadata> {
        self.network_client.get_peers_and_metadata()
    }

    // TODO: 收敛上层调用后不应再暴露这个底层句柄。
    pub fn network_client(&self) -> NetworkClient {
        self.network_client.clone()
    }
}

impl<NetworkClient: Unpin> Stream for HealthCheckNetworkInterface<NetworkClient> {
    type Item = Event<HealthCheckerMsg>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        Pin::new(&mut self.get_mut().receiver).poll_next(cx)
    }
}

impl<NetworkClient: Unpin> FusedStream for HealthCheckNetworkInterface<NetworkClient> {
    fn is_terminated(&self) -> bool {
        self.receiver.is_terminated()
    }
}
