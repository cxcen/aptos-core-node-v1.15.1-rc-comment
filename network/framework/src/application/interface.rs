// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 应用接口层把 consensus、mempool、state sync 等上层服务和底层网络 actor 解耦。
//! `NetworkClient` 按 `NetworkId` 选择对应的 `NetworkSender`，再按远端连接协商出的
//! `ProtocolIdSet` 选择 DirectSend 或 RPC 协议；因此 validator/fullnode 身份、对端集合
//! 和协议能力都来自连接元数据，而不是调用方临时推断。
//! DirectSend 只保证消息进入本地网络队列，RPC 才通过 oneshot 等待远端响应或超时，
//! 两者的背压、失败和投递语义必须由调用方分别处理。

use crate::{
    application::{error::Error, storage::PeersAndMetadata},
    peer::DisconnectReason,
    protocols::{
        network::{Message, NetworkEvents, NetworkSender},
        wire::handshake::v1::{ProtocolId, ProtocolIdSet},
    },
};
use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_logger::{prelude::*, sample, sample::SampleRate};
use aptos_types::{network_address::NetworkAddress, PeerId};
use async_trait::async_trait;
use bytes::Bytes;
use itertools::Itertools;
use std::{collections::HashMap, fmt::Debug, sync::Arc, time::Duration};
// TODO: 将这个 trait 约束合并到共享位置，避免多个协议文件重复声明。
pub trait NetworkMessageTrait: Clone + Message + Send + Sync + 'static {}
impl<T: Clone + Message + Send + Sync + 'static> NetworkMessageTrait for T {}
// TODO: 后续补充元数据管理、状态更新等面向应用的控制接口。
#[async_trait]
pub trait NetworkClientInterface<Message: NetworkMessageTrait>: Clone + Send + Sync {
    /// 将给定 peer 列表加入 discovery 候选集合，后续连接管理器可以尝试拨号。
    async fn add_peers_to_discovery(
        &self,
        _peers: &[(PeerNetworkId, NetworkAddress)],
    ) -> Result<(), Error>;

    /// 请求断开指定 peer 的网络连接，并携带上层选择的断连原因。
    async fn disconnect_from_peer(
        &self,
        _peer: PeerNetworkId,
        _disconnect_reason: DisconnectReason,
    ) -> Result<(), Error>;

    /// 返回当前已连接且支持本客户端相关协议的可用 peers。
    fn get_available_peers(&self) -> Result<Vec<PeerNetworkId>, Error>;

    /// 返回全局 `PeersAndMetadata` 容器的共享句柄，供调用方查询连接状态和协议能力。
    fn get_peers_and_metadata(&self) -> Arc<PeersAndMetadata>;

    /// 通过 direct-send 向指定 peer 发送消息；该调用不保证投递成功，也不等待响应。
    fn send_to_peer(&self, _message: Message, _peer: PeerNetworkId) -> Result<(), Error>;

    /// 通过 direct-send 向指定 peer 发送已序列化消息 bytes；该调用不保证投递成功，也不等待响应。
    fn send_to_peer_raw(&self, _message: Bytes, _peer: PeerNetworkId) -> Result<(), Error>;

    /// 向指定 peer 列表逐个发送 direct-send 消息；发送前会按共同支持的协议分组。
    fn send_to_peers(&self, _message: Message, _peers: Vec<PeerNetworkId>) -> Result<(), Error>;

    /// 通过 RPC 向指定 peer 发送消息，并等待远端响应或 `rpc_timeout` 超时。
    async fn send_to_peer_rpc(
        &self,
        _message: Message,
        _rpc_timeout: Duration,
        _peer: PeerNetworkId,
    ) -> Result<Message, Error>;

    /// 通过 RPC 向指定 peer 发送已序列化消息 bytes，并等待远端响应或超时。
    async fn send_to_peer_rpc_raw(
        &self,
        _message: Bytes,
        _rpc_timeout: Duration,
        _peer: PeerNetworkId,
    ) -> Result<Message, Error>;

    /// 根据每个 peer 支持的首选协议，把同一条消息预先序列化为对应 bytes。
    fn to_bytes_by_protocol(
        &self,
        _peers: Vec<PeerNetworkId>,
        _message: Message,
    ) -> anyhow::Result<HashMap<PeerNetworkId, Bytes>>;

    /// 按 peer monitoring 中记录的延迟信息重排 peers，优先选择延迟更优的连接。
    fn sort_peers_by_latency(&self, _network: NetworkId, _peers: &mut [PeerId]);
}

/// 面向 consensus、state sync、mempool 等应用的网络客户端。
///
/// 该结构只封装协议选择、peer metadata 查询和发送入口；实际连接生命周期、socket IO 和
/// handler 调度仍由底层 network actor 负责。
#[derive(Clone, Debug)]
pub struct NetworkClient<Message> {
    direct_send_protocols_and_preferences: Vec<ProtocolId>, // 协议按偏好从高到低排序。
    rpc_protocols_and_preferences: Vec<ProtocolId>,         // 协议按偏好从高到低排序。
    network_senders: HashMap<NetworkId, NetworkSender<Message>>,
    peers_and_metadata: Arc<PeersAndMetadata>,
}

impl<Message: NetworkMessageTrait + Clone> NetworkClient<Message> {
    pub fn new(
        direct_send_protocols_and_preferences: Vec<ProtocolId>,
        rpc_protocols_and_preferences: Vec<ProtocolId>,
        network_senders: HashMap<NetworkId, NetworkSender<Message>>,
        peers_and_metadata: Arc<PeersAndMetadata>,
    ) -> Self {
        Self {
            direct_send_protocols_and_preferences,
            rpc_protocols_and_preferences,
            network_senders,
            peers_and_metadata,
        }
    }

    /// 返回指定 network ID 对应的 network sender。
    fn get_sender_for_network_id(
        &self,
        network_id: &NetworkId,
    ) -> Result<&NetworkSender<Message>, Error> {
        self.network_senders.get(network_id).ok_or_else(|| {
            Error::UnexpectedError(format!(
                "Unknown network ID specified for sender: {:?}",
                network_id
            ))
        })
    }

    /// 从指定 peer 的连接 metadata 中识别其支持的协议集合。
    fn get_supported_protocols(&self, peer: &PeerNetworkId) -> Result<ProtocolIdSet, Error> {
        let peers_and_metadata = self.get_peers_and_metadata();
        peers_and_metadata
            .get_metadata_for_peer(*peer)
            .map(|peer_metadata| peer_metadata.get_supported_protocols())
    }

    /// 为指定 peer 选择首选协议；`preferred_protocols` 应按偏好从高到低排序。
    fn get_preferred_protocol_for_peer(
        &self,
        peer: &PeerNetworkId,
        preferred_protocols: &[ProtocolId],
    ) -> Result<ProtocolId, Error> {
        let protocols_supported_by_peer = self.get_supported_protocols(peer)?;
        for protocol in preferred_protocols {
            if protocols_supported_by_peer.contains(*protocol) {
                return Ok(*protocol);
            }
        }
        Err(Error::NetworkError(format!(
            "None of the preferred protocols are supported by this peer! \
            Peer: {:?}, supported protocols: {:?}",
            peer, protocols_supported_by_peer
        )))
    }

    fn group_peers_by_protocol(
        &self,
        peers: Vec<PeerNetworkId>,
    ) -> HashMap<ProtocolId, Vec<PeerNetworkId>> {
        // 按每个 peer 支持的最佳 direct-send 协议分组。
        let mut peers_per_protocol = HashMap::new();
        let mut peers_without_a_protocol = vec![];
        for peer in peers {
            match self
                .get_preferred_protocol_for_peer(&peer, &self.direct_send_protocols_and_preferences)
            {
                Ok(protocol) => peers_per_protocol
                    .entry(protocol)
                    .or_insert_with(Vec::new)
                    .push(peer),
                Err(_) => peers_without_a_protocol.push(peer),
            }
        }
        if !peers_without_a_protocol.is_empty() {
            // 只周期性记录不可用 peers，避免协议不匹配时持续刷日志。
            sample!(
                SampleRate::Duration(Duration::from_secs(10)),
                warn!(
                    "[sampled] Unavailable peers (without a common network protocol): {:?}",
                    peers_without_a_protocol
                )
            );
        }

        peers_per_protocol
    }
}

#[async_trait]
impl<Message: NetworkMessageTrait> NetworkClientInterface<Message> for NetworkClient<Message> {
    async fn add_peers_to_discovery(
        &self,
        _peers: &[(PeerNetworkId, NetworkAddress)],
    ) -> Result<(), Error> {
        unimplemented!("Adding peers to discovery is not yet supported!");
    }

    async fn disconnect_from_peer(
        &self,
        peer: PeerNetworkId,
        disconnect_reason: DisconnectReason,
    ) -> Result<(), Error> {
        let network_sender = self.get_sender_for_network_id(&peer.network_id())?;
        Ok(network_sender
            .disconnect_peer(peer.peer_id(), disconnect_reason)
            .await?)
    }

    fn get_available_peers(&self) -> Result<Vec<PeerNetworkId>, Error> {
        let supported_protocol_ids: Vec<ProtocolId> = self
            .direct_send_protocols_and_preferences
            .iter()
            .chain(self.rpc_protocols_and_preferences.iter())
            .cloned()
            .collect();
        self.peers_and_metadata
            .get_connected_supported_peers(&supported_protocol_ids)
    }

    fn get_peers_and_metadata(&self) -> Arc<PeersAndMetadata> {
        self.peers_and_metadata.clone()
    }

    fn send_to_peer(&self, message: Message, peer: PeerNetworkId) -> Result<(), Error> {
        let network_sender = self.get_sender_for_network_id(&peer.network_id())?;
        let direct_send_protocol_id = self
            .get_preferred_protocol_for_peer(&peer, &self.direct_send_protocols_and_preferences)?;
        Ok(network_sender.send_to(peer.peer_id(), direct_send_protocol_id, message)?)
    }

    fn send_to_peer_raw(&self, message: Bytes, peer: PeerNetworkId) -> Result<(), Error> {
        let network_sender = self.get_sender_for_network_id(&peer.network_id())?;
        let direct_send_protocol_id = self
            .get_preferred_protocol_for_peer(&peer, &self.direct_send_protocols_and_preferences)?;
        Ok(network_sender.send_to_raw(peer.peer_id(), direct_send_protocol_id, message)?)
    }

    fn send_to_peers(&self, message: Message, peers: Vec<PeerNetworkId>) -> Result<(), Error> {
        let peers_per_protocol = self.group_peers_by_protocol(peers);
        // 在每个协议组和 network 内向所有 peers 发送。
        for (protocol_id, peers) in peers_per_protocol {
            for (network_id, peers) in &peers
                .iter()
                .chunk_by(|peer_network_id| peer_network_id.network_id())
            {
                // 同一 network/protocol 组内可以复用一次协议选择结果批量发送。
                let network_sender = self.get_sender_for_network_id(&network_id)?;
                let peer_ids = peers.map(|peer_network_id| peer_network_id.peer_id());
                network_sender.send_to_many(peer_ids, protocol_id, message.clone())?;
            }
        }
        Ok(())
    }

    async fn send_to_peer_rpc(
        &self,
        message: Message,
        rpc_timeout: Duration,
        peer: PeerNetworkId,
    ) -> Result<Message, Error> {
        let network_sender = self.get_sender_for_network_id(&peer.network_id())?;
        let rpc_protocol_id =
            self.get_preferred_protocol_for_peer(&peer, &self.rpc_protocols_and_preferences)?;
        Ok(network_sender
            .send_rpc(peer.peer_id(), rpc_protocol_id, message, rpc_timeout)
            .await?)
    }

    async fn send_to_peer_rpc_raw(
        &self,
        message: Bytes,
        rpc_timeout: Duration,
        peer: PeerNetworkId,
    ) -> Result<Message, Error> {
        let network_sender = self.get_sender_for_network_id(&peer.network_id())?;
        let rpc_protocol_id =
            self.get_preferred_protocol_for_peer(&peer, &self.rpc_protocols_and_preferences)?;
        Ok(network_sender
            .send_rpc_raw(peer.peer_id(), rpc_protocol_id, message, rpc_timeout)
            .await?)
    }

    fn to_bytes_by_protocol(
        &self,
        peers: Vec<PeerNetworkId>,
        message: Message,
    ) -> anyhow::Result<HashMap<PeerNetworkId, Bytes>> {
        let peers_per_protocol = self.group_peers_by_protocol(peers);
        let mut bytes_per_peer = HashMap::new();
        // 按协议转换为 bytes，避免对同一协议重复序列化。
        for (protocol_id, peers) in peers_per_protocol {
            // 每种协议只转换一次 bytes，再分配给支持该协议的 peers。
            let bytes: Bytes = protocol_id.to_bytes(&message)?.into();
            for peer in peers {
                bytes_per_peer.insert(peer, bytes.clone());
            }
        }

        Ok(bytes_per_peer)
    }

    fn sort_peers_by_latency(&self, network_id: NetworkId, peers: &mut [PeerId]) {
        self.peers_and_metadata
            .sort_peers_by_latency(network_id, peers)
    }
}

/// 服务端应用接收网络事件的包装类型。
///
/// 该类型把按 `NetworkId` 分区的 `NetworkEvents` 交给上层服务消费，典型调用方包括
/// consensus、state sync 和 mempool 的网络处理任务。
pub struct NetworkServiceEvents<Message> {
    network_and_events: HashMap<NetworkId, NetworkEvents<Message>>,
}

impl<Message> NetworkServiceEvents<Message> {
    pub fn new(network_and_events: HashMap<NetworkId, NetworkEvents<Message>>) -> Self {
        Self { network_and_events }
    }

    /// 消费自身并返回底层 network/events map，调用方随后负责分别轮询各网络事件流。
    pub fn into_network_and_events(self) -> HashMap<NetworkId, NetworkEvents<Message>> {
        self.network_and_events
    }
}
