// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 应用侧 peer 元数据存储维护每个 `NetworkId` 下的可信 peer set、连接状态、协议能力
//! 和健康检查信息。写路径持有 `RwLock` 更新权威 map，然后用 `ArcSwap` 发布只读缓存；
//! 读路径只读取缓存，避免高频应用查询和 PeerManager 连接通知互相抢锁。
//! `PeerNetworkId` 同时包含 validator/fullnode 网络身份和 `PeerId`，调用方不能只用
//! `PeerId` 跨网络查询，否则会混淆不同网络上的同一个账户地址。

use crate::{
    application::{
        error::Error,
        metadata::{ConnectionState, PeerMetadata},
    },
    counters,
    transport::{ConnectionId, ConnectionMetadata},
    ProtocolId,
};
use aptos_config::{
    config::{Peer, PeerSet},
    network_id::{NetworkId, PeerNetworkId},
};
use aptos_infallible::RwLock;
use aptos_peer_monitoring_service_types::PeerMonitoringMetadata;
use aptos_types::{account_address::AccountAddress, PeerId};
use arc_swap::ArcSwap;
use std::{
    collections::{hash_map::Entry, HashMap},
    sync::{Arc, RwLockWriteGuard},
};

/// 跟踪节点已知的所有 peers 及其 metadata 的容器。
///
/// 该容器同时被网络层连接通知和上层应用更新。权威数据存在写锁保护的 map 中；高频读
/// 通过 `ArcSwap` 缓存完成，缓存只克隆 `Arc<PeerMetadata>` 指针，不深拷贝连接地址、
/// 协议集合等 metadata。
#[derive(Debug)]
pub struct PeersAndMetadata {
    peers_and_metadata: RwLock<HashMap<NetworkId, HashMap<PeerId, Arc<PeerMetadata>>>>,
    trusted_peers: HashMap<NetworkId, Arc<ArcSwap<PeerSet>>>,
    // 缓存 peers 和 metadata，降低高频读与低频写之间的锁竞争。
    // 每次底层 map 更新后都会发布新缓存；`Arc<PeerMetadata>` 让缓存刷新只需克隆指针。
    // TODO: 支持 generational versioning 后评估是否还能移除这份缓存。
    cached_peers_and_metadata: Arc<ArcSwap<HashMap<NetworkId, HashMap<PeerId, Arc<PeerMetadata>>>>>,
}

impl PeersAndMetadata {
    /// 为给定 network IDs 初始化 peers/metadata 容器和 trusted peer set。
    pub fn new(network_ids: &[NetworkId]) -> Arc<PeersAndMetadata> {
        // 创建空容器，随后按 network 初始化内部 map。
        let mut peers_and_metadata = PeersAndMetadata {
            peers_and_metadata: RwLock::new(HashMap::new()),
            trusted_peers: HashMap::new(),
            cached_peers_and_metadata: Arc::new(ArcSwap::from(Arc::new(HashMap::new()))),
        };
        network_ids.iter().for_each(|network_id| {
            // 初始化每个 network 对应的 metadata map 和 trusted peer set。
            peers_and_metadata
                .peers_and_metadata
                .write()
                .insert(*network_id, HashMap::new());
            // 为该 network 初始化 trusted peer set。
            peers_and_metadata.trusted_peers.insert(
                *network_id,
                Arc::new(ArcSwap::from(Arc::new(PeerSet::new()))),
            );
        });
        // 初始化只读缓存；这里克隆的是 map 和 `Arc` 指针，不复制 metadata 内部对象。
        let cached_peers_and_metadata = peers_and_metadata.peers_and_metadata.read().clone();
        peers_and_metadata.set_cached_peers_and_metadata(cached_peers_and_metadata);
        // 返回共享容器句柄。
        Arc::new(peers_and_metadata)
    }

    /// 返回所有已登记 peers，包括已断开或不健康的 peers。
    ///
    /// 应用通常应使用 `get_connected_peers_and_metadata()`，避免把不可用连接当成发送目标。
    pub fn get_all_peers(&self) -> Vec<PeerNetworkId> {
        // 从 ArcSwap 读取缓存快照，避免获取写锁。
        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();
        let mut all_peers = Vec::new();
        // 收集所有 network 下的 peers。
        for (network_id, peers_and_metadata) in cached_peers_and_metadata.iter() {
            for (peer_id, _) in peers_and_metadata.iter() {
                let peer_network_id = PeerNetworkId::new(*network_id, *peer_id);
                all_peers.push(peer_network_id);
            }
        }
        all_peers
    }

    /// 返回当前处于 connected 状态的 peers 及其 metadata 快照。
    pub fn get_connected_peers_and_metadata(
        &self,
    ) -> Result<HashMap<PeerNetworkId, PeerMetadata>, Error> {
        // 从 ArcSwap 读取缓存快照，避免和连接更新路径抢锁。
        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();
        let mut connected_peers_and_metadata = HashMap::new();
        // 克隆 connected peers 的 metadata 快照；`Arc` 解引用后只克隆值类型返回。
        for (network_id, peers_and_metadata) in cached_peers_and_metadata.iter() {
            for (peer_id, peer_metadata) in peers_and_metadata.iter() {
                if peer_metadata.is_connected() {
                    let peer_network_id = PeerNetworkId::new(*network_id, *peer_id);
                    connected_peers_and_metadata.insert(peer_network_id, (**peer_metadata).clone());
                }
            }
        }
        Ok(connected_peers_and_metadata)
    }

    /// 返回当前已连接且至少支持一个给定协议的 peers。
    pub fn get_connected_supported_peers(
        &self,
        protocol_ids: &[ProtocolId],
    ) -> Result<Vec<PeerNetworkId>, Error> {
        // 从 ArcSwap 读取缓存快照。
        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();
        let mut connected_supported_peers = Vec::new();
        // 只收集当前 connected 且支持至少一个目标协议的 peers。
        for (network_id, peers_and_metadata) in cached_peers_and_metadata.iter() {
            for (peer_id, peer_metadata) in peers_and_metadata.iter() {
                if peer_metadata.is_connected() && peer_metadata.supports_any_protocol(protocol_ids)
                {
                    let peer_network_id = PeerNetworkId::new(*network_id, *peer_id);
                    connected_supported_peers.push(peer_network_id);
                }
            }
        }
        Ok(connected_supported_peers)
    }

    /// 从缓存中读取指定 peer 的 metadata；找不到 network 或 peer 时返回错误。
    pub fn get_metadata_for_peer(
        &self,
        peer_network_id: PeerNetworkId,
    ) -> Result<PeerMetadata, Error> {
        // 从缓存中读取，不阻塞连接状态写路径。
        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();
        let network_id = peer_network_id.network_id();
        // 先按 network 定位 metadata map。
        let peer_metadata_for_network = cached_peers_and_metadata
            .get(&network_id)
            .ok_or_else(|| missing_network_metadata_error(&network_id))?;
        // 再按 peer id 取出 metadata，并通过 `Arc` 解引用后克隆快照。
        peer_metadata_for_network
            .get(&peer_network_id.peer_id())
            .map(|arc_meta| (**arc_meta).clone())
            .ok_or_else(|| missing_peer_metadata_error(&peer_network_id))
    }

    /// 返回容器当前登记的 networks。
    pub fn get_registered_networks(&self) -> impl Iterator<Item = NetworkId> + '_ {
        // 从缓存中读取当前登记的 networks。
        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();
        cached_peers_and_metadata
            .keys()
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
    }

    /// 插入或更新指定 peer 的连接 metadata。
    ///
    /// 该方法更新权威 map 后立即刷新 `ArcSwap` 缓存；同一 peer 的旧 metadata 会被整份
    /// 替换，避免读者观察到半更新状态。
    pub fn insert_connection_metadata(
        &self,
        peer_network_id: PeerNetworkId,
        connection_metadata: ConnectionMetadata,
    ) -> Result<(), Error> {
        // 获取 peer metadata 写锁，准备更新权威 map。
        let mut peers_and_metadata = self.peers_and_metadata.write();
        // 取出该 peer 所在 network 的 metadata map。
        let peer_metadata_for_network =
            get_peer_metadata_for_network(&peer_network_id, &mut peers_and_metadata)?;
        match peer_metadata_for_network.entry(peer_network_id.peer_id()) {
            Entry::Occupied(mut entry) => {
                // 只更新连接 metadata，保留当前连接状态和 peer monitoring metadata。
                let mut updated = (**entry.get()).clone();
                updated.connection_metadata = connection_metadata;
                entry.insert(Arc::new(updated));
            },
            Entry::Vacant(entry) => {
                entry.insert(Arc::new(PeerMetadata::new(connection_metadata)));
            },
        }
        // 更新缓存；由于 metadata 包在 `Arc` 中，刷新成本主要是指针克隆。
        self.set_cached_peers_and_metadata(peers_and_metadata.clone());

        Ok(())
    }

    /// 删除指定 peer 的 metadata，并返回删除前的值。
    ///
    /// 只有当前活跃 `ConnectionId` 与入参匹配时才会删除，避免旧连接的关闭通知误删新连接。
    pub fn remove_peer_metadata(
        &self,
        peer_network_id: PeerNetworkId,
        connection_id: ConnectionId,
    ) -> Result<PeerMetadata, Error> {
        // 获取 peer metadata 写锁，准备删除权威 map 中的条目。
        let mut peers_and_metadata = self.peers_and_metadata.write();
        // 取出该 peer 所在 network 的 metadata map。
        let peer_metadata_for_network =
            get_peer_metadata_for_network(&peer_network_id, &mut peers_and_metadata)?;
        let peer_metadata = if let Entry::Occupied(entry) =
            peer_metadata_for_network.entry(peer_network_id.peer_id())
        {
            // 只有连接 ID 匹配才删除，避免旧连接关闭事件误删新连接。
            let active_connection_id = entry.get().connection_metadata.connection_id;
            if active_connection_id == connection_id {
                let arc_peer_metadata = entry.remove();
                // 如果没有其他读者持有 `Arc`，直接取回内部值；否则克隆快照返回。
                Arc::try_unwrap(arc_peer_metadata).unwrap_or_else(|arc| (*arc).clone())
            } else {
                return Err(Error::UnexpectedError(format!(
                    "The peer connection id did not match! Given: {:?}, found: {:?}.",
                    connection_id, active_connection_id
                )));
            }
        } else {
            // 找不到该 peer 的 metadata 时直接返回错误。
            return Err(missing_peer_metadata_error(&peer_network_id));
        };
        // 删除后刷新缓存，让后续读路径不再看到该 peer。
        self.set_cached_peers_and_metadata(peers_and_metadata.clone());

        Ok(peer_metadata)
    }

    /// 更新指定 peer 的连接状态；peer 不存在时返回错误。
    pub fn update_connection_state(
        &self,
        peer_network_id: PeerNetworkId,
        connection_state: ConnectionState,
    ) -> Result<(), Error> {
        // 获取 peer metadata 写锁，准备更新权威 map。
        let mut peers_and_metadata = self.peers_and_metadata.write();
        // 取出该 peer 所在 network 的 metadata map。
        let peer_metadata_for_network =
            get_peer_metadata_for_network(&peer_network_id, &mut peers_and_metadata)?;
        if let Some(arc_peer_metadata) =
            peer_metadata_for_network.get_mut(&peer_network_id.peer_id())
        {
            // 替换整份 metadata 快照，保持读路径无锁且不可变。
            let mut updated = (**arc_peer_metadata).clone();
            updated.connection_state = connection_state;
            *arc_peer_metadata = Arc::new(updated);
        } else {
            // 找不到该 peer 的 metadata 时直接返回错误。
            return Err(missing_peer_metadata_error(&peer_network_id));
        }
        // 刷新缓存；这里只克隆 map 和 `Arc` 指针。
        self.set_cached_peers_and_metadata(peers_and_metadata.clone());

        Ok(())
    }

    /// 更新指定 peer 的 peer monitoring metadata；peer 不存在时返回错误。
    pub fn update_peer_monitoring_metadata(
        &self,
        peer_network_id: PeerNetworkId,
        peer_monitoring_metadata: PeerMonitoringMetadata,
    ) -> Result<(), Error> {
        // 获取 peer metadata 写锁，准备更新权威 map。
        let mut peers_and_metadata = self.peers_and_metadata.write();
        // 取出该 peer 所在 network 的 metadata map。
        let peer_metadata_for_network =
            get_peer_metadata_for_network(&peer_network_id, &mut peers_and_metadata)?;
        if let Some(arc_peer_metadata) =
            peer_metadata_for_network.get_mut(&peer_network_id.peer_id())
        {
            // 只替换 monitoring metadata，保留连接状态和握手协商出的连接 metadata。
            let mut updated = (**arc_peer_metadata).clone();
            updated.peer_monitoring_metadata = peer_monitoring_metadata;
            *arc_peer_metadata = Arc::new(updated);
        } else {
            return Err(missing_peer_metadata_error(&peer_network_id));
        }
        // 刷新缓存；这里只克隆 map 和 `Arc` 指针。
        self.set_cached_peers_and_metadata(peers_and_metadata.clone());

        Ok(())
    }

    /// 使用给定 map 更新 cached peers/metadata。
    ///
    /// `PeerMetadata` 包在 `Arc` 中，因此这里发布新缓存时只增加引用计数，不深拷贝每个
    /// peer 的 metadata。
    fn set_cached_peers_and_metadata(
        &self,
        cached_peers_and_metadata: HashMap<NetworkId, HashMap<PeerId, Arc<PeerMetadata>>>,
    ) {
        self.cached_peers_and_metadata
            .store(Arc::new(cached_peers_and_metadata));
    }

    /// 返回指定 network 的 trusted peer set 快照。
    pub fn get_trusted_peers(&self, network_id: &NetworkId) -> Result<PeerSet, Error> {
        let trusted_peers = self.get_trusted_peer_set_for_network(network_id)?;
        // `load()` 返回可解引用到 `Arc<PeerSet>` 的 guard；解引用两次到达 `PeerSet` 后克隆。
        Ok((**trusted_peers.load()).clone())
    }

    /// 返回指定 network ID 对应的 trusted peer set 存储。
    fn get_trusted_peer_set_for_network(
        &self,
        network_id: &NetworkId,
    ) -> Result<Arc<ArcSwap<PeerSet>>, Error> {
        self.trusted_peers.get(network_id).cloned().ok_or_else(|| {
            Error::UnexpectedError(format!(
                "No trusted peers were found for the given network id: {:?}",
                network_id
            ))
        })
    }

    /// 返回指定 peer 在 trusted peer set 中的配置状态；未知 peer 返回 `None`。
    pub fn get_trusted_peer_state(
        &self,
        peer_network_id: &PeerNetworkId,
    ) -> Result<Option<Peer>, Error> {
        let trusted_peers = self.get_trusted_peer_set_for_network(&peer_network_id.network_id())?;
        let trusted_peer_state = trusted_peers
            .load()
            .get(&peer_network_id.peer_id())
            .cloned();
        Ok(trusted_peer_state)
    }

    /// 原子发布指定 network 的新 trusted peer set。
    pub fn set_trusted_peers(
        &self,
        network_id: &NetworkId,
        trusted_peer_set: PeerSet,
    ) -> Result<(), Error> {
        let trusted_peers = self.get_trusted_peer_set_for_network(network_id)?;
        trusted_peers.store(Arc::new(trusted_peer_set));
        Ok(())
    }

    #[cfg(test)]
    /// 返回所有内部 map，仅用于测试检查缓存和权威状态是否一致。
    pub(crate) fn get_all_internal_maps(
        &self,
    ) -> (
        HashMap<NetworkId, HashMap<PeerId, Arc<PeerMetadata>>>,
        HashMap<NetworkId, Arc<ArcSwap<PeerSet>>>,
        Arc<ArcSwap<HashMap<NetworkId, HashMap<PeerId, Arc<PeerMetadata>>>>>,
    ) {
        let peers_and_metadata = self.peers_and_metadata.read().clone();
        let trusted_peers = self.trusted_peers.clone();
        let cached_peers_and_metadata = self.cached_peers_and_metadata.clone();

        (peers_and_metadata, trusted_peers, cached_peers_and_metadata)
    }

    /// 根据 peer monitoring 中记录的平均 ping 延迟对 peers 排序。
    ///
    /// 该排序只影响本地发送目标选择，不改变连接状态或 trusted peer set。
    pub fn sort_peers_by_latency(&self, network_id: NetworkId, peers: &mut [PeerId]) {
        let _timer = counters::OP_MEASURE
            .with_label_values(&["sort_peers"])
            .start_timer();

        let cached_peers_and_metadata = self.cached_peers_and_metadata.load();

        peers.sort_unstable_by(|peer_network_a, peer_network_b| {
            let get_latency = |&network_id, peer| -> f64 {
                cached_peers_and_metadata
                    .get(&network_id)
                    .and_then(|peers| peers.get(peer))
                    .and_then(|arc_peer| {
                        arc_peer
                            .get_peer_monitoring_metadata()
                            .average_ping_latency_secs
                    })
                    .unwrap_or_default()
            };

            let a_latency = get_latency(&network_id, peer_network_a);
            let b_latency = get_latency(&network_id, peer_network_b);
            b_latency
                .partial_cmp(&a_latency)
                .expect("latency is never NaN")
        })
    }
}

/// 返回指定 network 对应的 peer metadata map。
fn get_peer_metadata_for_network<'a>(
    peer_network_id: &'a PeerNetworkId,
    peers_and_metadata: &'a mut RwLockWriteGuard<
        HashMap<NetworkId, HashMap<AccountAddress, Arc<PeerMetadata>>>,
    >,
) -> Result<&'a mut HashMap<AccountAddress, Arc<PeerMetadata>>, Error> {
    match peers_and_metadata.get_mut(&peer_network_id.network_id()) {
        Some(peer_metadata_for_network) => Ok(peer_metadata_for_network),
        None => Err(missing_network_metadata_error(
            &peer_network_id.network_id(),
        )),
    }
}

/// 构造缺失 network metadata 的错误。
fn missing_network_metadata_error(network_id: &NetworkId) -> Error {
    Error::UnexpectedError(format!(
        "No metadata was found for the given network: {:?}",
        network_id
    ))
}

/// 构造指定 peer metadata 缺失的错误。
fn missing_peer_metadata_error(peer_network_id: &PeerNetworkId) -> Error {
    Error::UnexpectedError(format!(
        "No metadata was found for the given peer: {:?}",
        peer_network_id
    ))
}
