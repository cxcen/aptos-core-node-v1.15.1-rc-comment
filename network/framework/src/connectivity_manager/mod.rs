// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! ConnectivityManager 根据 discovery 输出、静态种子、可信对端集合和当前连接状态，决定
//! 哪些对端需要拨号、保留或断开。validator 网络通常只接受可信 validator/fullnode 对端，
//! public fullnode 网络则可能允许更开放的发现来源；这些差异通过 `NetworkContext`、
//! `AccessControlPolicy` 和 `PeerRole` 进入选择逻辑。
//! 本 actor 只下发连接请求和断连请求，不拥有套接字；PeerManager 通过连接通知回写状态，
//! 因此 shutdown、重试退避和 pending dial 的清理都必须保持幂等。

use crate::{
    application::storage::PeersAndMetadata,
    counters,
    logging::NetworkSchema,
    peer::DisconnectReason,
    peer_manager::{self, conn_notifs_channel, ConnectionRequestSender, PeerManagerError},
    transport::ConnectionMetadata,
};
use aptos_config::{
    config::{AccessControlPolicy, Peer, PeerRole, PeerSet},
    network_id::NetworkContext,
};
use aptos_crypto::x25519;
use aptos_infallible::RwLock;
use aptos_logger::prelude::*;
use aptos_netcore::transport::ConnectionOrigin;
use aptos_num_variants::NumVariants;
use aptos_short_hex_str::AsShortHexStr;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{account_address::AccountAddress, network_address::NetworkAddress, PeerId};
use futures::{
    channel::oneshot,
    future::{BoxFuture, FutureExt},
    stream::{FuturesUnordered, StreamExt},
};
use futures_util::future::join_all;
use itertools::Itertools;
use ordered_float::OrderedFloat;
use rand_latest::Rng;
use serde::Serialize;
use std::{
    cmp::{min, Ordering},
    collections::{hash_map::Entry, HashMap, HashSet},
    fmt,
    net::{Shutdown, TcpStream, ToSocketAddrs},
    sync::Arc,
    time::{Duration, Instant, SystemTime},
};
use tokio::task::JoinHandle;
use tokio_retry::strategy::jitter;

pub mod builder;
mod selection;
#[cfg(test)]
mod test;

/// 除退避策略外，每次拨号前额外加入的小随机抖动。
///
/// 该抖动降低节点同时启动时集中拨号的概率，避免 startup 阶段出现 thundering herd 或
/// 连接请求尖峰。
const MAX_CONNECTION_DELAY_JITTER: Duration = Duration::from_millis(100);

/// 单次连接尝试的最大超时时间；保持较小值可以避免拨号任务长时间占用。
const MAX_CONNECTION_TIMEOUT_SECS: u64 = 2;

/// 对单个网络地址最多尝试 ping 的 socket 地址数量。
const MAX_SOCKET_ADDRESSES_TO_PING: usize = 2;

/// 再次拨打同一 peer 前至少等待的时间。
///
/// 当前设为 5 分钟，用于在重试同一 peer 前尽量轮转到其他 peers。
const TRY_DIAL_BACKOFF_TIME: Duration = Duration::from_secs(300);

/// ConnectivityManager actor。
///
/// 该 actor 只维护发现到的 peer、pending dial 和已连接状态，并把拨号/断连请求交给
/// PeerManager；它不直接拥有 socket。
pub struct ConnectivityManager<TBackoff> {
    network_context: NetworkContext,
    /// 时间服务句柄，便于测试中 mock tick、sleep 和 interval。
    time_service: TimeService,
    /// 全局 peers/metadata 容器，用于读写 trusted peer set 和连接 metadata。
    peers_and_metadata: Arc<PeersAndMetadata>,
    /// 当前已经连接的远端 peer id 及其连接 metadata。
    connected: HashMap<PeerId, ConnectionMetadata>,
    /// 从 discovery 来源聚合出的全部 peer 信息。
    discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
    /// 发送给 PeerManager 的连接请求通道。
    connection_reqs_tx: ConnectionRequestSender,
    /// 从 PeerManager 接收连接状态通知的通道。
    connection_notifs_rx: conn_notifs_channel::Receiver,
    /// 接收其他 actor 发来的 connectivity 请求。
    requests_rx: aptos_channels::Receiver<ConnectivityRequest>,
    /// 已排队等待拨号的 peers；通过对应 oneshot sender 可取消该 dial。
    dial_queue: HashMap<PeerId, oneshot::Sender<()>>,
    /// 正在执行或等待执行的 dial 状态，用于计算下一次延迟和地址轮转位置。
    dial_states: HashMap<PeerId, DialState<TBackoff>>,
    /// 触发 connectivity check 的周期。
    connectivity_check_interval: Duration,
    /// 用于失败后重试的退避策略。
    backoff_strategy: TBackoff,
    /// 同一断连 peer 两次连续拨号之间允许的最大延迟。
    max_delay: Duration,
    /// 本地事件计数器，仅用于调试日志关联。
    event_id: u32,
    /// 对主动拨出的连接数量限制；不限制入站连接。
    outbound_connection_limit: Option<usize>,
    /// 是否使用 mutual authentication。
    mutual_authentication: bool,
    /// 是否启用基于延迟的 peer 拨号选择。
    enable_latency_aware_dialing: bool,
    /// peer 连接的访问控制策略。
    access_control_policy: Option<Arc<AccessControlPolicy>>,
}

/// peer 地址的 discovery 来源，按优先级排序：on-chain 最高，config 最低。
#[repr(u8)]
#[derive(Copy, Clone, Eq, Hash, PartialEq, Ord, PartialOrd, NumVariants, Serialize)]
pub enum DiscoverySource {
    OnChainValidatorSet,
    File,
    Rest,
    Config,
}

impl fmt::Debug for DiscoverySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl fmt::Display for DiscoverySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", match self {
            DiscoverySource::OnChainValidatorSet => "OnChainValidatorSet",
            DiscoverySource::File => "File",
            DiscoverySource::Config => "Config",
            DiscoverySource::Rest => "Rest",
        })
    }
}

/// 上游模块发送给 `ConnectivityManager` actor 的请求。
#[derive(Debug, Serialize)]
pub enum ConnectivityRequest {
    /// 更新指定来源发现到的 peer set。
    UpdateDiscoveredPeers(DiscoverySource, PeerSet),
    /// 获取当前已连接 peer 数量，主要用于测试。
    #[serde(skip)]
    GetConnectedSize(oneshot::Sender<usize>),
    /// 获取当前 dial queue 大小，主要用于测试。
    #[serde(skip)]
    GetDialQueueSize(oneshot::Sender<usize>),
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
struct DiscoveredPeerSet {
    peer_set: HashMap<PeerId, DiscoveredPeer>,
}

impl DiscoveredPeerSet {
    #[cfg(test)]
    /// 从指定 peer set 构造 discovered peer set，供测试直接设置内部状态。
    pub fn new_from_peer_set(peer_set: HashMap<PeerId, DiscoveredPeer>) -> Self {
        Self { peer_set }
    }

    /// 返回 discovered set 中满足基本 eligibility 条件的 peers。
    fn get_eligible_peers(&self) -> PeerSet {
        self.peer_set
            .iter()
            .filter(|(_, peer)| peer.is_eligible())
            .map(|(peer_id, peer)| (*peer_id, peer.into()))
            .collect()
    }

    /// 如果指定 peer 已经没有地址和公钥状态，则从集合中移除。
    fn remove_peer_if_empty(&mut self, peer_id: &PeerId) {
        if let Entry::Occupied(entry) = self.peer_set.entry(*peer_id) {
            if entry.get().is_empty() {
                entry.remove();
            }
        }
    }

    /// 更新指定 peer 最近一次被尝试拨号的时间。
    fn update_last_dial_time(&mut self, peer_id: &PeerId) {
        if let Some(discovered_peer) = self.peer_set.get_mut(peer_id) {
            discovered_peer.update_last_dial_time()
        }
    }

    /// 返回指定 peer 的 ping latency，未知 peer 或尚未测量时返回 None。
    fn get_ping_latency_secs(&self, peer_id: &PeerId) -> Option<f64> {
        if let Some(discovered_peer) = self.peer_set.get(peer_id) {
            discovered_peer.ping_latency_secs
        } else {
            None
        }
    }

    /// 更新指定 peer 的 ping latency。
    fn update_ping_latency_secs(&mut self, peer_id: &PeerId, latency_secs: f64) {
        if let Some(discovered_peer) = self.peer_set.get_mut(peer_id) {
            discovered_peer.set_ping_latency_secs(latency_secs)
        }
    }
}

/// discovered peer 的聚合信息。
///
/// 地址和公钥按 discovery 来源分桶保存，`last_dial_time` 用于退避/轮转，`ping_latency_secs`
/// 用于 latency-aware 拨号选择。
#[derive(Clone, Debug, PartialEq, Serialize)]
struct DiscoveredPeer {
    role: PeerRole,
    addrs: Addresses,
    keys: PublicKeys,
    /// 最近一次尝试连接该节点的时间。
    last_dial_time: SystemTime,
    /// 已测得的 peer ping latency，单位为秒。
    ping_latency_secs: Option<f64>,
}

impl DiscoveredPeer {
    pub fn new(role: PeerRole) -> Self {
        Self {
            role,
            addrs: Addresses::default(),
            keys: PublicKeys::default(),
            last_dial_time: SystemTime::UNIX_EPOCH,
            ping_latency_secs: None,
        }
    }

    /// 没有公钥的 peer 无法完成 mutual authentication，因此不可作为 eligible peer。
    pub fn is_eligible(&self) -> bool {
        !self.keys.is_empty()
    }

    /// 没有地址的 peer 无法被主动拨号。
    pub fn is_eligible_to_be_dialed(&self) -> bool {
        self.is_eligible() && !self.addrs.is_empty()
    }

    /// 当该 peer 的地址和公钥都为空时返回 true。
    pub fn is_empty(&self) -> bool {
        self.addrs.is_empty() && self.keys.is_empty()
    }

    /// 更新最近一次尝试连接该节点的时间。
    pub fn update_last_dial_time(&mut self) {
        self.last_dial_time = SystemTime::now();
    }

    /// 更新该 peer 的 ping latency。
    pub fn set_ping_latency_secs(&mut self, latency_secs: f64) {
        self.ping_latency_secs = Some(latency_secs);
    }

    /// 根据退避窗口判断该 peer 是否刚被拨打过。
    pub fn has_dialed_recently(&self) -> bool {
        if let Ok(duration_since_last_dial) = self.last_dial_time.elapsed() {
            duration_since_last_dial < TRY_DIAL_BACKOFF_TIME
        } else {
            false
        }
    }
}

impl PartialOrd for DiscoveredPeer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        let self_dialed_recently = self.has_dialed_recently();
        let other_dialed_recently = other.has_dialed_recently();
        // 更久未拨打过的 peer 优先于最近拨打过的 peer。
        if !self_dialed_recently && other_dialed_recently {
            Some(Ordering::Less)
        } else if self_dialed_recently && !other_dialed_recently {
            Some(Ordering::Greater)
        } else {
            self.role.partial_cmp(&other.role)
        }
    }
}

impl From<&DiscoveredPeer> for Peer {
    fn from(peer: &DiscoveredPeer) -> Self {
        Peer::new(peer.addrs.union(), peer.keys.union(), peer.role)
    }
}

/// 单个 peer 的网络地址集合，按 `DiscoverySource` 优先级分桶保存。
#[derive(Clone, Default, PartialEq, Serialize)]
struct Addresses([Vec<NetworkAddress>; DiscoverySource::NUM_VARIANTS]);

/// 单个 peer 的 x25519 public keys 集合，按 `DiscoverySource` 优先级分桶保存。
#[derive(Clone, Default, PartialEq, Serialize)]
struct PublicKeys([HashSet<x25519::PublicKey>; DiscoverySource::NUM_VARIANTS]);

#[derive(Debug)]
enum DialResult {
    Success,
    Cancelled,
    Failed(PeerManagerError),
}

/// 为指定 peer 计算下一次 dial delay 和 dial address 所需的状态。
#[derive(Debug, Clone)]
struct DialState<TBackoff> {
    /// 该 peer 当前的退避状态。
    backoff: TBackoff,
    /// 下一次要拨打的地址下标，对应 `DiscoveredPeer` 的地址集合。
    addr_idx: usize,
}

/////////////////////////
// ConnectivityManager //
/////////////////////////

impl<TBackoff> ConnectivityManager<TBackoff>
where
    TBackoff: Iterator<Item = Duration> + Clone,
{
    /// 创建新的 `ConnectivityManager` actor 实例。
    pub fn new(
        network_context: NetworkContext,
        time_service: TimeService,
        peers_and_metadata: Arc<PeersAndMetadata>,
        seeds: PeerSet,
        connection_reqs_tx: ConnectionRequestSender,
        connection_notifs_rx: conn_notifs_channel::Receiver,
        requests_rx: aptos_channels::Receiver<ConnectivityRequest>,
        connectivity_check_interval: Duration,
        backoff_strategy: TBackoff,
        max_delay: Duration,
        outbound_connection_limit: Option<usize>,
        mutual_authentication: bool,
        enable_latency_aware_dialing: bool,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
    ) -> Self {
        // 确认当前 network 的 trusted peer set 已存在且初始为空。
        let trusted_peers = peers_and_metadata
            .get_trusted_peers(&network_context.network_id())
            .unwrap_or_else(|error| {
                panic!("Trusted peers must exist, but found error: {:?}", error)
            });
        assert!(
            trusted_peers.is_empty(),
            "Trusted peers must be empty. Found: {:?}",
            trusted_peers
        );

        info!(
            NetworkSchema::new(&network_context),
            "{} Initialized connectivity manager", network_context
        );

        let mut connmgr = Self {
            network_context,
            time_service,
            peers_and_metadata,
            connected: HashMap::new(),
            discovered_peers: Arc::new(RwLock::new(DiscoveredPeerSet::default())),
            connection_reqs_tx,
            connection_notifs_rx,
            requests_rx,
            dial_queue: HashMap::new(),
            dial_states: HashMap::new(),
            connectivity_check_interval,
            backoff_strategy,
            max_delay,
            event_id: 0,
            outbound_connection_limit,
            mutual_authentication,
            enable_latency_aware_dialing,
            access_control_policy,
        };
        // 用 seed config 初始化发现到的地址和公钥。
        connmgr.handle_update_discovered_peers(DiscoverySource::Config, seeds);
        connmgr
    }

    /// 根据访问控制策略判断 peer 是否允许连接。
    fn is_peer_allowed(&self, peer_id: &PeerId) -> bool {
        match &self.access_control_policy {
            Some(access_control_policy) => access_control_policy.is_peer_allowed(peer_id),
            None => true, // 默认允许所有 peer。
        }
    }

    /// 启动 `ConnectivityManager` actor 主循环。
    pub async fn start(mut self) {
        // ConnectivityManager 关心三类事件：
        // 1. 周期性 tick，用来触发 connectivity check；
        // 2. 其他 actor 发来的连接/断连请求；
        // 3. PeerManager 发送的新连接或连接丢失通知。
        let mut pending_dials = FuturesUnordered::new();

        let ticker = self.time_service.interval(self.connectivity_check_interval);
        tokio::pin!(ticker);

        info!(
            NetworkSchema::new(&self.network_context),
            "{} Starting ConnectivityManager actor", self.network_context
        );

        loop {
            self.event_id = self.event_id.wrapping_add(1);
            futures::select! {
                _ = ticker.select_next_some() => {
                    self.check_connectivity(&mut pending_dials).await;
                },
                req = self.requests_rx.select_next_some() => {
                    self.handle_request(req);
                },
                maybe_notif = self.connection_notifs_rx.next() => {
                    // PeerManager 关闭时也关闭 ConnectivityManager。
                    match maybe_notif {
                        Some(notif) => {
                            self.handle_control_notification(notif);
                        },
                        None => break,
                    }
                },
                peer_id = pending_dials.select_next_some() => {
                    trace!(
                        NetworkSchema::new(&self.network_context)
                            .remote_peer(&peer_id),
                        "{} Dial complete to {}",
                        self.network_context,
                        peer_id.short_str(),
                    );
                    self.dial_queue.remove(&peer_id);
                },
            }
        }

        warn!(
            NetworkSchema::new(&self.network_context),
            "{} ConnectivityManager actor terminated", self.network_context
        );
    }

    /// 返回当前 network context 的 trusted peers；缺失时记录错误并返回 None。
    fn get_trusted_peers(&self) -> Option<PeerSet> {
        let network_id = self.network_context.network_id();
        match self.peers_and_metadata.get_trusted_peers(&network_id) {
            Ok(trusted_peers) => Some(trusted_peers),
            Err(error) => {
                error!(
                    NetworkSchema::new(&self.network_context),
                    "Failed to find trusted peers for network context: {:?}, error: {:?}",
                    self.network_context,
                    error
                );
                None
            },
        }
    }

    /// 关闭已经不再 eligible 的现存连接。
    async fn close_stale_connections(&mut self) {
        if let Some(trusted_peers) = self.get_trusted_peers() {
            let stale_peers = self
                .connected
                .iter()
                .filter(|(peer_id, _)| !trusted_peers.contains_key(peer_id))
                .filter_map(|(peer_id, metadata)| {
                    // TODO: discovery 来源应在更早阶段过滤掉 `Unknown` 角色。
                    if !self.mutual_authentication
                        && metadata.origin == ConnectionOrigin::Inbound
                        && (metadata.role == PeerRole::ValidatorFullNode
                            || metadata.role == PeerRole::Unknown)
                    {
                        None
                    } else {
                        Some(*peer_id) // 该 peer 已经陈旧。
                    }
                });
            // 关闭所有 stale peer 的现存连接。
            for stale_peer in stale_peers {
                info!(
                    NetworkSchema::new(&self.network_context).remote_peer(&stale_peer),
                    "{} Closing stale connection to peer {}",
                    self.network_context,
                    stale_peer.short_str()
                );

                if let Err(disconnect_error) = self
                    .connection_reqs_tx
                    .disconnect_peer(stale_peer, DisconnectReason::StaleConnection)
                    .await
                {
                    info!(
                        NetworkSchema::new(&self.network_context)
                            .remote_peer(&stale_peer),
                        error = %disconnect_error,
                        "{} Failed to close stale connection to peer {}, error: {}",
                        self.network_context,
                        stale_peer.short_str(),
                        disconnect_error
                    );
                }
            }
        }
    }

    /// 取消所有已经不再 eligible 的 pending dials。
    ///
    /// 例如 validator 在 reconfiguration 后离开 validator set 时，对它的 pending dial
    /// 应从 dial queue 中移除。
    async fn cancel_stale_dials(&mut self) {
        if let Some(trusted_peers) = self.get_trusted_peers() {
            // 识别不再属于 trusted peer set 的 pending dials。
            let stale_peer_dials: Vec<AccountAddress> = self
                .dial_queue
                .keys()
                .filter(|peer_id| !trusted_peers.contains_key(peer_id))
                .copied()
                .collect();
            // 从 dial queue 中移除 stale dials；drop sender 会取消对应 future。
            for stale_peer_dial in stale_peer_dials {
                debug!(
                    NetworkSchema::new(&self.network_context).remote_peer(&stale_peer_dial),
                    "{} Cancelling stale dial {}",
                    self.network_context,
                    stale_peer_dial.short_str()
                );
                self.dial_queue.remove(&stale_peer_dial);
            }
        }
    }

    /// 识别 eligible peers 并把它们加入拨号队列。
    async fn dial_eligible_peers<'a>(
        &'a mut self,
        pending_dials: &'a mut FuturesUnordered<BoxFuture<'static, PeerId>>,
    ) {
        for (peer_id, peer) in self.choose_peers_to_dial().await {
            self.queue_dial_peer(peer_id, peer, pending_dials);
        }
    }

    /// 选择本轮需要主动拨号的 peers。
    async fn choose_peers_to_dial(&mut self) -> Vec<(PeerId, DiscoveredPeer)> {
        // 获取当前网络和本节点角色允许拨打的上游角色集合。
        let network_id = self.network_context.network_id();
        let role = self.network_context.role();
        let roles_to_dial = network_id.upstream_roles(&role);
        // 持有读锁期间只克隆符合条件的 peers，避免复制完整 discovered peer set。
        let eligible_peers: Vec<_> = {
            let discovered_peers = self.discovered_peers.read();
            discovered_peers
                .peer_set
                .iter()
                .filter(|(peer_id, peer)| {
                    peer.is_eligible_to_be_dialed() // 该节点允许被主动拨号。
                        && !self.connected.contains_key(peer_id) // 当前还没有现存连接。
                        && !self.dial_queue.contains_key(peer_id) // 当前没有发往该节点的 pending dial。
                        && roles_to_dial.contains(&peer.role) // 当前策略允许拨打该角色。
                        && self.is_peer_allowed(peer_id) // 检查 allow/block 列表。
                })
                .map(|(peer_id, peer)| (*peer_id, peer.clone()))
                .collect()
        };
        // 为新增 eligible peers 初始化 dial state。
        for (peer_id, _) in &eligible_peers {
            self.dial_states
                .entry(*peer_id)
                .or_insert_with(|| DialState::new(self.backoff_strategy.clone()));
        }
        // outbound_connection_limit 只限制 fullnode 主动拨出的连接数量，不限制入站连接。
        let num_eligible_peers = eligible_peers.len();
        let num_peers_to_dial =
            if let Some(outbound_connection_limit) = self.outbound_connection_limit {
                // 统计当前 outbound connections。
                let num_outbound_connections = self
                    .connected
                    .iter()
                    .filter(|(_, metadata)| metadata.origin == ConnectionOrigin::Outbound)
                    .count();
                // pending dials 也计入主动拨出连接预算。
                let total_outbound_connections =
                    num_outbound_connections.saturating_add(self.dial_queue.len());
                // 计算本轮还可以尝试拨号的 peer 数量。
                let num_peers_to_dial =
                    outbound_connection_limit.saturating_sub(total_outbound_connections);
                // 不能超过实际 eligible peers 数量。
                min(num_peers_to_dial, num_eligible_peers)
            } else {
                num_eligible_peers // 否则尝试拨打全部符合条件的 peer。
            };
        // 没有可拨号容量时提前返回。
        if num_peers_to_dial == 0 {
            return vec![];
        }
        // 根据配置选择 latency-aware 选择或随机选择。
        if selection::should_select_peers_by_latency(
            &self.network_context,
            self.enable_latency_aware_dialing,
        ) {
            // 先 ping 缺少 latency 信息的 eligible peers。
            self.ping_eligible_peers(&eligible_peers).await;
            // 再按 ping latency 加权选择 peers。
            selection::choose_random_peers_by_ping_latency(
                self.network_context,
                eligible_peers,
                num_peers_to_dial,
                self.discovered_peers.clone(),
            )
        } else {
            // 未启用 latency-aware 时随机选择 peers。
            selection::choose_peers_to_dial_randomly(eligible_peers, num_peers_to_dial)
        }
    }

    /// 并发 ping 尚未有 latency 信息的 eligible peers。
    async fn ping_eligible_peers(&mut self, eligible_peers: &[(PeerId, DiscoveredPeer)]) {
        let peers_to_ping = eligible_peers
            .iter()
            .filter(|(_, peer)| peer.ping_latency_secs.is_none())
            .collect::<Vec<_>>();
        let num_peers_to_ping = peers_to_ping.len();
        if num_peers_to_ping == 0 {
            return;
        }
        let ping_start_time = Instant::now();
        let mut ping_tasks = vec![];
        for (peer_id, peer) in &peers_to_ping {
            // 为该 peer 选择一个网络地址用于 latency ping。
            let network_context = self.network_context;
            let network_address = match self.dial_states.get(peer_id) {
                Some(dial_state) => match dial_state.random_addr(&peer.addrs) {
                    Some(network_address) => network_address.clone(),
                    None => {
                        warn!(
                            NetworkSchema::new(&network_context),
                            "Peer {} does not have a network address!",
                            peer_id.short_str()
                        );
                        continue; // 继续处理下一个 peer。
                    },
                },
                None => {
                    warn!(
                        NetworkSchema::new(&network_context),
                        "Peer {} does not have a dial state!",
                        peer_id.short_str()
                    );
                    continue; // 继续处理下一个 peer。
                },
            };
            // 生成实际执行 TCP connect-timeout 的 blocking ping 任务。
            let ping_task = spawn_latency_ping_task(
                network_context,
                *peer_id,
                network_address,
                self.discovered_peers.clone(),
            );
            // 将 ping 任务加入待等待列表。
            ping_tasks.push(ping_task);
        }
        // 等待所有 ping 任务完成或各自超时。
        let num_ping_tasks = ping_tasks.len();
        join_all(ping_tasks).await;
        // 记录本轮 ping 观测结果。
        log_peer_ping_latencies(
            self.network_context,
            self.discovered_peers.clone(),
            num_peers_to_ping,
            num_ping_tasks,
            ping_start_time,
        );
    }

    /// 将指定 peer 的 dial 加入 pending 队列。
    fn queue_dial_peer<'a>(
        &'a mut self,
        peer_id: PeerId,
        peer: DiscoveredPeer,
        pending_dials: &'a mut FuturesUnordered<BoxFuture<'static, PeerId>>,
    ) {
        // 准备主动拨号时该 peer 不应处于 connected 状态，先把连接指标置为 0。
        counters::peer_connected(&self.network_context, &peer_id, 0);
        // 获取该 peer 的 dial state，用来决定下一次地址和退避延迟。
        let dial_state = match self.dial_states.get_mut(&peer_id) {
            Some(dial_state) => dial_state,
            None => {
                // eligible peer 理论上必须已有 dial state；没有则记录错误并跳过。
                error!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    "{} Peer {} does not have a dial state!",
                    self.network_context,
                    peer_id.short_str()
                );
                return;
            },
        };
        // 按 round-robin 地址顺序选择下一次要拨打的地址。
        let addr = match dial_state.next_addr(&peer.addrs) {
            Some(addr) => addr.clone(),
            None => {
                warn!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    "{} Peer {} does not have any network addresses!",
                    self.network_context,
                    peer_id.short_str()
                );
                return;
            },
        };
        // 根据该 peer 当前退避状态计算下一次拨号前的延迟。
        let dial_delay = dial_state.next_backoff_delay(self.max_delay);
        let f_delay = self.time_service.sleep(dial_delay);

        let (cancel_tx, cancel_rx) = oneshot::channel();

        let network_context = self.network_context;
        // 创建 future：要么延迟结束后发起拨号，要么被取消信号提前终止。
        let connection_reqs_tx = self.connection_reqs_tx.clone();
        let f = async move {
            // `cancel_rx` 收到信号或 sender 被 drop 时，该 pending dial 被取消。
            let dial_result = futures::select! {
                _ = f_delay.fuse() => {
                    info!(
                        NetworkSchema::new(&network_context)
                            .remote_peer(&peer_id)
                            .network_address(&addr),
                        "{} Dialing peer {} at {}",
                        network_context,
                        peer_id.short_str(),
                        addr
                    );
                    match connection_reqs_tx.dial_peer(peer_id, addr.clone()).await {
                        Ok(_) => DialResult::Success,
                        Err(e) => DialResult::Failed(e),
                    }
                },
                _ = cancel_rx.fuse() => DialResult::Cancelled,
            };
            log_dial_result(network_context, peer_id, addr, dial_result);
            // future 结果返回 peer_id，主循环据此从 dial queue 中移除。
            peer_id
        };
        pending_dials.push(f.boxed());
        // 记录最近一次尝试拨号的时间。
        self.discovered_peers
            .write()
            .update_last_dial_time(&peer_id);
        self.dial_queue.insert(peer_id, cancel_tx);
    }

    // 注意：这里不检查旧 incarnation 节点的连接是否已经断开，而是依赖节点进入新 epoch
    // 后自然打断旧 incarnation 建立的连接。
    async fn check_connectivity<'a>(
        &'a mut self,
        pending_dials: &'a mut FuturesUnordered<BoxFuture<'static, PeerId>>,
    ) {
        trace!(
            NetworkSchema::new(&self.network_context),
            "{} Checking connectivity",
            self.network_context
        );
        // 周期性记录 discovery 中带地址的 eligible peers。
        sample!(SampleRate::Duration(Duration::from_secs(60)), {
            info!(
                NetworkSchema::new(&self.network_context),
                discovered_peers = ?self.discovered_peers,
                "Active discovered peers"
            )
        });
        // 取消已经不再 eligible 的 pending dials。
        self.cancel_stale_dials().await;
        // 断开已经连接但不再 eligible 的 peers。
        self.close_stale_connections().await;
        // 对 eligible 但尚未 connected 或 queued 的 peers 发起拨号。
        self.dial_eligible_peers(pending_dials).await;
        // 刷新 peer ping latency 相关指标。
        self.update_ping_latency_metrics();
    }

    /// 更新 pre-dial 和 connected peer ping latency 指标。
    fn update_ping_latency_metrics(&self) {
        // 更新 pre-dial peer ping latency 指标。
        for (_, peer) in self.discovered_peers.read().peer_set.iter() {
            if let Some(ping_latency_secs) = peer.ping_latency_secs {
                counters::observe_pre_dial_ping_time(&self.network_context, ping_latency_secs);
            }
        }
        // 更新已连接 peer 的 ping latency 指标。
        for peer_id in self.connected.keys() {
            if let Some(ping_latency_secs) =
                self.discovered_peers.read().get_ping_latency_secs(peer_id)
            {
                counters::observe_connected_ping_time(&self.network_context, ping_latency_secs);
            }
        }
    }

    fn handle_request(&mut self, req: ConnectivityRequest) {
        trace!(
            NetworkSchema::new(&self.network_context),
            connectivity_request = req,
            "{} Handling ConnectivityRequest",
            self.network_context
        );

        match req {
            ConnectivityRequest::UpdateDiscoveredPeers(src, discovered_peers) => {
                trace!(
                    NetworkSchema::new(&self.network_context),
                    "{} Received updated list of discovered peers: src: {:?}",
                    self.network_context,
                    src,
                );
                self.handle_update_discovered_peers(src, discovered_peers);
            },
            ConnectivityRequest::GetDialQueueSize(sender) => {
                sender.send(self.dial_queue.len()).unwrap();
            },
            ConnectivityRequest::GetConnectedSize(sender) => {
                sender.send(self.connected.len()).unwrap();
            },
        }
    }

    /// 处理新发现 peers 的更新，通常发生在节点启动或 epoch 变更时。
    fn handle_update_discovered_peers(
        &mut self,
        src: DiscoverySource,
        new_discovered_peers: PeerSet,
    ) {
        // 记录 discovery 更新事件。
        info!(
            NetworkSchema::new(&self.network_context),
            "{} Received updated list of discovered peers! Source: {:?}, num peers: {:?}",
            self.network_context,
            src,
            new_discovered_peers.len()
        );
        // 清除指定来源下已经不再携带相关网络信息的 peers。
        let mut keys_updated = false;
        let mut peers_to_check_remove = Vec::new();
        for (peer_id, peer) in self.discovered_peers.write().peer_set.iter_mut() {
            let new_peer = new_discovered_peers.get(peer_id);
            let check_remove = if let Some(new_peer) = new_peer {
                if new_peer.keys.is_empty() {
                    keys_updated |= peer.keys.clear_src(src);
                }
                if new_peer.addresses.is_empty() {
                    peer.addrs.clear_src(src);
                }
                new_peer.addresses.is_empty() && new_peer.keys.is_empty()
            } else {
                keys_updated |= peer.keys.clear_src(src);
                peer.addrs.clear_src(src);
                true
            };
            if check_remove {
                peers_to_check_remove.push(*peer_id);
            }
        }
        // 删除已经没有任何状态的 peers。
        for peer_id in peers_to_check_remove {
            self.discovered_peers.write().remove_peer_if_empty(&peer_id);
        }
        // 应用本次 discovery 更新。
        for (peer_id, discovered_peer) in new_discovered_peers {
            // 不把自己加入拨号候选，节点不需要主动拨号自己。
            if peer_id == self.network_context.peer_id() {
                continue;
            }
            // 新 peer 第一次出现时创建 `DiscoveredPeer`，role 在首次发现时确定。
            let mut discovered_peers = self.discovered_peers.write();
            let peer = discovered_peers
                .peer_set
                .entry(peer_id)
                .or_insert_with(|| DiscoveredPeer::new(discovered_peer.role));
            // 更新该 peer 的 public keys。
            let mut peer_updated = false;
            if peer.keys.update(src, discovered_peer.keys) {
                info!(
                    NetworkSchema::new(&self.network_context)
                        .remote_peer(&peer_id)
                        .discovery_source(&src),
                    "{} pubkey sets updated for peer: {}, pubkeys: {}",
                    self.network_context,
                    peer_id.short_str(),
                    peer.keys
                );
                keys_updated = true;
                peer_updated = true;
            }
            // 更新该 peer 的地址。
            if peer.addrs.update(src, discovered_peer.addresses) {
                info!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    network_addresses = &peer.addrs,
                    "{} addresses updated for peer: {}, update src: {:?}, addrs: {}",
                    self.network_context,
                    peer_id.short_str(),
                    src,
                    &peer.addrs,
                );
                peer_updated = true;
            }
            // 如果该 peer 当前已有 pending dial，则重置 dial state：下一次从新地址列表首个地址
            // 开始，并使用新退避状态，避免旧地址失败造成的 max backoff 持续影响。
            if peer_updated {
                if let Some(dial_state) = self.dial_states.get_mut(&peer_id) {
                    *dial_state = DialState::new(self.backoff_strategy.clone());
                }
            }
        }
        // public keys 变化会影响 eligibility，因此需要更新 trusted peer set。
        if keys_updated {
            // 合并每个 peer 来自所有 discovery source 的 public keys，生成新的 eligible set。
            let new_eligible = self.discovered_peers.read().get_eligible_peers();
            // 发布新的 eligible/trusted peer set。
            if let Err(error) = self
                .peers_and_metadata
                .set_trusted_peers(&self.network_context.network_id(), new_eligible)
            {
                error!(
                    NetworkSchema::new(&self.network_context),
                    error = %error,
                    "Failed to update trusted peers set"
                );
            }
        }
    }

    fn handle_control_notification(&mut self, notif: peer_manager::ConnectionNotification) {
        trace!(
            NetworkSchema::new(&self.network_context),
            connection_notification = notif,
            "Connection notification"
        );
        match notif {
            peer_manager::ConnectionNotification::NewPeer(metadata, _network_id) => {
                let peer_id = metadata.remote_peer_id;
                counters::peer_connected(&self.network_context, &peer_id, 1);
                self.connected.insert(peer_id, metadata);
                // 新连接建立后，取消该 peer 可能存在的 pending dial。
                self.dial_states.remove(&peer_id);
                self.dial_queue.remove(&peer_id);
            },
            peer_manager::ConnectionNotification::LostPeer(metadata, _network_id) => {
                let peer_id = metadata.remote_peer_id;
                if let Some(stored_metadata) = self.connected.get(&peer_id) {
                    // 从 connected peers 列表中移除该节点。
                    counters::peer_connected(&self.network_context, &peer_id, 0);

                    info!(
                        NetworkSchema::new(&self.network_context)
                            .remote_peer(&peer_id)
                            .connection_metadata(&metadata),
                        stored_metadata = stored_metadata,
                        "{} Removing peer '{}' metadata: {}, vs event metadata: {}",
                        self.network_context,
                        peer_id.short_str(),
                        stored_metadata,
                        metadata
                    );
                    self.connected.remove(&peer_id);
                } else {
                    info!(
                        NetworkSchema::new(&self.network_context)
                            .remote_peer(&peer_id)
                            .connection_metadata(&metadata),
                        "{} Ignoring stale lost peer event for peer: {}, addr: {}",
                        self.network_context,
                        peer_id.short_str(),
                        metadata.addr
                    );
                }
            },
        }
    }

    #[cfg(test)]
    /// 返回 connected peers 集合，仅供测试断言使用。
    fn get_connected_peers(&self) -> HashMap<PeerId, ConnectionMetadata> {
        self.connected.clone()
    }
}

fn log_dial_result(
    network_context: NetworkContext,
    peer_id: PeerId,
    addr: NetworkAddress,
    dial_result: DialResult,
) {
    match dial_result {
        DialResult::Success => {
            info!(
                NetworkSchema::new(&network_context)
                    .remote_peer(&peer_id)
                    .network_address(&addr),
                "{} Successfully connected to peer: {} at address: {}",
                network_context,
                peer_id.short_str(),
                addr
            );
        },
        DialResult::Cancelled => {
            info!(
                NetworkSchema::new(&network_context).remote_peer(&peer_id),
                "{} Cancelled pending dial to peer: {}",
                network_context,
                peer_id.short_str()
            );
        },
        DialResult::Failed(err) => match err {
            PeerManagerError::AlreadyConnected(a) => {
                info!(
                    NetworkSchema::new(&network_context)
                        .remote_peer(&peer_id)
                        .network_address(&a),
                    "{} Already connected to peer: {} at address: {}",
                    network_context,
                    peer_id.short_str(),
                    a
                );
            },
            e => {
                info!(
                    NetworkSchema::new(&network_context)
                        .remote_peer(&peer_id)
                        .network_address(&addr),
                    error = %e,
                    "{} Failed to connect to peer: {} at address: {}; error: {}",
                    network_context,
                    peer_id.short_str(),
                    addr,
                    e
                );
            },
        },
    }
}

/// 记录本轮总 ping 耗时以及每个 eligible peer 的 ping latency。
fn log_peer_ping_latencies(
    network_context: NetworkContext,
    discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
    total_peers_to_ping: usize,
    num_peers_pinged: usize,
    ping_start_time: Instant,
) {
    // 记录本轮 ping 的总耗时。
    let ping_latency_duration = Instant::now().duration_since(ping_start_time);
    info!(
        NetworkSchema::new(&network_context),
        "Finished pinging eligible peers! Total peers to ping: {}, num peers pinged: {}, time: {} secs",
        total_peers_to_ping,
        num_peers_pinged,
        ping_latency_duration.as_secs_f64()
    );
    // 按 latency 排序后记录 eligible peers 的单独 ping latency。
    let eligible_peers_and_latencies = {
        let peers = discovered_peers.read();
        peers
            .peer_set
            .iter()
            .map(|(peer_id, peer)| (*peer_id, peer.ping_latency_secs))
            .collect::<Vec<_>>()
    };
    let sorted_eligible_peers_and_latencies = eligible_peers_and_latencies
        .iter()
        .sorted_by_key(|(_, ping_latency_secs)| ping_latency_secs.map(OrderedFloat))
        .collect::<Vec<_>>();
    info!(
        NetworkSchema::new(&network_context),
        "Sorted eligible peers with recorded ping latencies: {:?}",
        sorted_eligible_peers_and_latencies
    );
}

/// 启动一个 blocking 任务 ping 指定网络地址，并更新该 peer 的 ping latency。
fn spawn_latency_ping_task(
    network_context: NetworkContext,
    peer_id: AccountAddress,
    network_address: NetworkAddress,
    discovered_peers: Arc<RwLock<DiscoveredPeerSet>>,
) -> JoinHandle<()> {
    tokio::task::spawn_blocking(move || {
        // 从 network address 中提取可拨打的 socket addresses。
        let socket_addresses = match network_address.to_socket_addrs() {
            Ok(socket_addresses) => socket_addresses.collect::<Vec<_>>(),
            Err(error) => {
                warn!(
                    NetworkSchema::new(&network_context),
                    "Failed to resolve network address {:?}: {}", network_address, error
                );
                return;
            },
        };
        // 没有可用 socket address 时记录并返回。
        if socket_addresses.is_empty() {
            warn!(
                NetworkSchema::new(&network_context),
                "Peer {} does not have any socket addresses for network address {:?}!",
                peer_id.short_str(),
                network_address,
            );
            return;
        }
        // 限制单个 network address 实际尝试连接的 socket 地址数量。
        let socket_addresses = socket_addresses
            .iter()
            .take(MAX_SOCKET_ADDRESSES_TO_PING)
            .collect::<Vec<_>>();
        // 通过 TCP connect timeout 估算连接延迟。
        for socket_address in socket_addresses {
            // 启动本次 socket address 的 ping 计时。
            let start_time = Instant::now();
            // 尝试连接 socket address。
            if let Ok(tcp_stream) = TcpStream::connect_timeout(
                socket_address,
                Duration::from_secs(MAX_CONNECTION_TIMEOUT_SECS),
            ) {
                // 成功连接后，用耗时更新该 peer 的 ping latency。
                let ping_latency_secs = start_time.elapsed().as_secs_f64();
                discovered_peers
                    .write()
                    .update_ping_latency_secs(&peer_id, ping_latency_secs);
                // 尝试干净关闭 TCP stream，避免留下半开连接。
                if let Err(error) = tcp_stream.shutdown(Shutdown::Both) {
                    warn!(
                        NetworkSchema::new(&network_context),
                        "Failed to terminate TCP stream to peer {} after pinging: {}",
                        peer_id.short_str(),
                        error
                    );
                }

                return;
            } else {
                // 该 socket address 连接失败时记录日志，再尝试下一个地址。
                info!(
                    NetworkSchema::new(&network_context),
                    "Failed to ping peer {} at socket address {:?} after pinging",
                    peer_id.short_str(),
                    socket_address
                );
            }
        }
    })
}

/////////////////////
// DiscoverySource //
/////////////////////

impl DiscoverySource {
    fn as_usize(self) -> usize {
        self as u8 as usize
    }
}

///////////////
// Addresses //
///////////////

impl Addresses {
    fn len(&self) -> usize {
        self.0.iter().map(Vec::len).sum()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 更新指定 `DiscoverySource` bucket 的地址；实际发生变化时返回 true。
    fn update(&mut self, src: DiscoverySource, addrs: Vec<NetworkAddress>) -> bool {
        let src_idx = src.as_usize();
        if self.0[src_idx] != addrs {
            self.0[src_idx] = addrs;
            true
        } else {
            false
        }
    }

    fn clear_src(&mut self, src: DiscoverySource) -> bool {
        self.update(src, Vec::new())
    }

    fn get(&self, idx: usize) -> Option<&NetworkAddress> {
        self.0.iter().flatten().nth(idx)
    }

    /// 合并所有 discovery source 的地址；union 结果不保证稳定顺序。
    fn union(&self) -> Vec<NetworkAddress> {
        let set: HashSet<_> = self.0.iter().flatten().cloned().collect();
        set.into_iter().collect()
    }
}

impl fmt::Display for Addresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不输出典型的 "Addresses(..)" 包装，降低调试日志噪声。
        write!(f, "{:?}", self.0)
    }
}

impl fmt::Debug for Addresses {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

////////////////
// PublicKeys //
////////////////

impl PublicKeys {
    fn len(&self) -> usize {
        self.0.iter().map(HashSet::len).sum()
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn update(&mut self, src: DiscoverySource, pubkeys: HashSet<x25519::PublicKey>) -> bool {
        let src_idx = src.as_usize();
        if self.0[src_idx] != pubkeys {
            self.0[src_idx] = pubkeys;
            true
        } else {
            false
        }
    }

    fn clear_src(&mut self, src: DiscoverySource) -> bool {
        self.update(src, HashSet::new())
    }

    fn union(&self) -> HashSet<x25519::PublicKey> {
        self.0.iter().flatten().copied().collect()
    }
}

impl fmt::Display for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // 不输出典型的 "PublicKeys(..)" 包装，降低调试日志噪声。
        write!(f, "{:?}", self.0)
    }
}

impl fmt::Debug for PublicKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

///////////////
// DialState //
///////////////

impl<TBackoff> DialState<TBackoff>
where
    TBackoff: Iterator<Item = Duration> + Clone,
{
    fn new(backoff: TBackoff) -> Self {
        Self {
            backoff,
            addr_idx: 0,
        }
    }

    /// 返回指定下标对应的可拨打地址。
    fn get_addr_at_index<'a>(
        &self,
        addr_index: usize,
        addrs: &'a Addresses,
    ) -> Option<&'a NetworkAddress> {
        addrs.get(addr_index % addrs.len())
    }

    /// 返回当前要拨打的地址，并把内部状态推进到下一个地址。
    fn next_addr<'a>(&mut self, addrs: &'a Addresses) -> Option<&'a NetworkAddress> {
        let curr_addr = self.get_addr_at_index(self.addr_idx, addrs);
        self.addr_idx = self.addr_idx.wrapping_add(1);
        curr_addr
    }

    /// 为该 peer 随机选择一个可拨打地址。
    fn random_addr<'a>(&self, addrs: &'a Addresses) -> Option<&'a NetworkAddress> {
        let addr_index = ::rand_latest::thread_rng().gen_range(0..addrs.len());
        self.get_addr_at_index(addr_index, addrs)
    }

    fn next_backoff_delay(&mut self, max_delay: Duration) -> Duration {
        let jitter = jitter(MAX_CONNECTION_DELAY_JITTER);

        min(max_delay, self.backoff.next().unwrap_or(max_delay)) + jitter
    }
}
