// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    protocols::wire::handshake::v1::{ProtocolId, ProtocolIdSet},
    transport::ConnectionMetadata,
};
use aptos_peer_monitoring_service_types::PeerMonitoringMetadata;
use serde::{Deserialize, Serialize};
/// TODO: 后续允许不健康但仍需观察的节点保持连接。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub enum ConnectionState {
    Connected,
    Disconnecting,
    Disconnected, // 当前未使用；后续需要补齐显式断连状态的写入路径。
}

/// 保存某个 peer 的连接元数据、连接状态和 peer monitoring 观测信息。
///
/// 该结构是 `PeersAndMetadata` 缓存中对外暴露的值类型；更新路径会克隆并替换整份
/// metadata，因此读者拿到的快照不会随底层写锁更新而原地变化。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PeerMetadata {
    pub(crate) connection_state: ConnectionState,
    pub(crate) connection_metadata: ConnectionMetadata,
    pub(crate) peer_monitoring_metadata: PeerMonitoringMetadata,
}

impl PeerMetadata {
    /// 使用已升级连接的 metadata 创建 peer metadata，初始状态为 connected。
    pub fn new(connection_metadata: ConnectionMetadata) -> Self {
        PeerMetadata {
            connection_state: ConnectionState::Connected,
            connection_metadata,
            peer_monitoring_metadata: PeerMonitoringMetadata::default(),
        }
    }

    /// 为测试或 fuzzing 构造带指定 monitoring metadata 的 peer metadata。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_for_test(
        connection_metadata: ConnectionMetadata,
        peer_monitoring_metadata: PeerMonitoringMetadata,
    ) -> Self {
        PeerMetadata {
            connection_state: ConnectionState::Connected,
            connection_metadata,
            peer_monitoring_metadata,
        }
    }

    /// 当 peer 当前状态仍为 connected 时返回 true。
    pub fn is_connected(&self) -> bool {
        self.connection_state == ConnectionState::Connected
    }

    /// 当该 peer 在握手中声明支持给定协议时返回 true。
    pub fn supports_protocol(&self, protocol_id: ProtocolId) -> bool {
        self.connection_metadata
            .application_protocols
            .contains(protocol_id)
    }

    /// 当该 peer 支持给定协议列表中的至少一个协议时返回 true。
    pub fn supports_any_protocol(&self, protocol_ids: &[ProtocolId]) -> bool {
        let protocol_id_set = ProtocolIdSet::from_iter(protocol_ids);
        !self
            .connection_metadata
            .application_protocols
            .intersect(&protocol_id_set)
            .is_empty()
    }

    /// 返回该 peer 在握手中声明的协议集合副本。
    pub fn get_supported_protocols(&self) -> ProtocolIdSet {
        self.connection_metadata.application_protocols.clone()
    }

    /// 返回当前连接状态快照。
    pub fn get_connection_state(&self) -> ConnectionState {
        self.connection_state
    }

    /// 返回连接 metadata 副本；其中包含连接方向、network id、地址和协商协议。
    pub fn get_connection_metadata(&self) -> ConnectionMetadata {
        self.connection_metadata.clone()
    }

    /// 返回 peer monitoring metadata 引用，供延迟排序和健康状态读取。
    pub fn get_peer_monitoring_metadata(&self) -> &PeerMonitoringMetadata {
        &self.peer_monitoring_metadata
    }
}
