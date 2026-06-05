// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    application::storage::PeersAndMetadata,
    counters,
    noise::{stream::NoiseStream, HandshakeAuthMode},
    peer_manager::{
        conn_notifs_channel, ConnectionRequest, ConnectionRequestSender, PeerManager,
        PeerManagerRequest, PeerManagerRequestSender,
    },
    protocols::{
        network::{NetworkClientConfig, NetworkServiceConfig, ReceivedMessage},
        wire::handshake::v1::ProtocolIdSet,
    },
    transport::{self, AptosNetTransport, Connection, APTOS_TCP_TRANSPORT},
    ProtocolId,
};
use aptos_channels::{self, aptos_channel, message_queues::QueueStyle};
use aptos_config::{
    config::{AccessControlPolicy, RateLimitConfig, HANDSHAKE_VERSION},
    network_id::NetworkContext,
};
use aptos_crypto::x25519;
use aptos_logger::prelude::*;
#[cfg(any(test, feature = "testing", feature = "fuzzing"))]
use aptos_netcore::transport::memory::MemoryTransport;
use aptos_netcore::transport::{
    tcp::{TCPBufferCfg, TcpSocket, TcpTransport},
    Transport,
};
use aptos_time_service::TimeService;
use aptos_types::{chain_id::ChainId, network_address::NetworkAddress, PeerId};
use std::{clone::Clone, collections::HashMap, fmt::Debug, sync::Arc};
use tokio::runtime::Handle;

/// 入站和出站连接都使用 NoiseIK；dialer 始终校验 listener。
#[derive(Debug)]
pub enum AuthenticationMode {
    /// 入站连接优先按 known peers 做 mutual 认证；未知 peer 进入 unknown peer 池。
    MaybeMutual(x25519::PrivateKey),
    /// dialer 和 listener 在 handshake 中都会校验对方公钥。
    Mutual(x25519::PrivateKey),
}

struct TransportContext {
    chain_id: ChainId,
    supported_protocols: ProtocolIdSet,
    authentication_mode: AuthenticationMode,
    peers_and_metadata: Arc<PeersAndMetadata>,
    enable_proxy_protocol: bool,
}

impl TransportContext {
    fn add_protocols(&mut self, protocols: &Vec<ProtocolId>) {
        let protocol_id_set = ProtocolIdSet::from_iter(protocols);
        self.supported_protocols = self.supported_protocols.union(&protocol_id_set);
    }
}

struct PeerManagerContext {
    // TODO(philiphayes): 这里暂时只保存一组监听地址；后续需要完整支持多个监听地址。
    pm_reqs_tx: aptos_channel::Sender<(PeerId, ProtocolId), PeerManagerRequest>,
    pm_reqs_rx: aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
    connection_reqs_tx: aptos_channel::Sender<PeerId, ConnectionRequest>,
    connection_reqs_rx: aptos_channel::Receiver<PeerId, ConnectionRequest>,

    peers_and_metadata: Arc<PeersAndMetadata>,
    upstream_handlers:
        HashMap<ProtocolId, aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>>,
    connection_event_handlers: Vec<conn_notifs_channel::Sender>,

    channel_size: usize,
    max_frame_size: usize,
    max_message_size: usize,
    inbound_connection_limit: usize,
    tcp_buffer_cfg: TCPBufferCfg,
    access_control_policy: Option<Arc<AccessControlPolicy>>,
    priority_inbound_peers: Vec<PeerId>,
    inbound_rate_limit_config: Option<RateLimitConfig>,
}

impl PeerManagerContext {
    #[allow(clippy::too_many_arguments)]
    fn new(
        pm_reqs_tx: aptos_channel::Sender<(PeerId, ProtocolId), PeerManagerRequest>,
        pm_reqs_rx: aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
        connection_reqs_tx: aptos_channel::Sender<PeerId, ConnectionRequest>,
        connection_reqs_rx: aptos_channel::Receiver<PeerId, ConnectionRequest>,

        peers_and_metadata: Arc<PeersAndMetadata>,
        upstream_handlers: HashMap<
            ProtocolId,
            aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>,
        >,
        connection_event_handlers: Vec<conn_notifs_channel::Sender>,

        channel_size: usize,
        max_frame_size: usize,
        max_message_size: usize,
        inbound_connection_limit: usize,
        tcp_buffer_cfg: TCPBufferCfg,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
        priority_inbound_peers: Vec<PeerId>,
        inbound_rate_limit_config: Option<RateLimitConfig>,
    ) -> Self {
        Self {
            pm_reqs_tx,
            pm_reqs_rx,
            connection_reqs_tx,
            connection_reqs_rx,

            peers_and_metadata,
            upstream_handlers,
            connection_event_handlers,

            channel_size,
            max_frame_size,
            max_message_size,
            inbound_connection_limit,
            tcp_buffer_cfg,
            access_control_policy,
            priority_inbound_peers,
            inbound_rate_limit_config,
        }
    }

    fn add_upstream_handler(
        &mut self,
        protocol_id: ProtocolId,
        channel: aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>,
    ) -> &mut Self {
        self.upstream_handlers.insert(protocol_id, channel);
        self
    }

    pub fn add_connection_event_listener(&mut self) -> conn_notifs_channel::Receiver {
        let (tx, rx) = conn_notifs_channel::new();
        self.connection_event_handlers.push(tx);
        rx
    }
}

#[cfg(any(test, feature = "testing", feature = "fuzzing"))]
type MemoryPeerManager =
    PeerManager<AptosNetTransport<MemoryTransport>, NoiseStream<aptos_memsocket::MemorySocket>>;
type TcpPeerManager = PeerManager<AptosNetTransport<TcpTransport>, NoiseStream<TcpSocket>>;

enum TransportPeerManager {
    #[cfg(any(test, feature = "testing", feature = "fuzzing"))]
    Memory(MemoryPeerManager),
    Tcp(TcpPeerManager),
}

pub struct PeerManagerBuilder {
    network_context: NetworkContext,
    time_service: TimeService,
    transport_context: Option<TransportContext>,
    peer_manager_context: Option<PeerManagerContext>,
    // TODO(philiphayes): 当前 builder 接口仍以单监听地址为主，后续需要提升为多地址模型。
    peer_manager: Option<TransportPeerManager>,
    listen_address: NetworkAddress,
}

impl PeerManagerBuilder {
    #[allow(clippy::too_many_arguments)]
    pub fn create(
        chain_id: ChainId,
        network_context: NetworkContext,
        time_service: TimeService,
        // TODO(philiphayes): 多监听地址应在 builder 内统一累积，而不是依赖最后一次设置。
        listen_address: NetworkAddress,
        peers_and_metadata: Arc<PeersAndMetadata>,
        authentication_mode: AuthenticationMode,
        channel_size: usize,
        max_frame_size: usize,
        max_message_size: usize,
        enable_proxy_protocol: bool,
        inbound_connection_limit: usize,
        tcp_buffer_cfg: TCPBufferCfg,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
        priority_inbound_peers: Vec<PeerId>,
        inbound_rate_limit_config: Option<RateLimitConfig>,
    ) -> Self {
        // 创建应用发给 PeerManager 的请求通道。
        let (pm_reqs_tx, pm_reqs_rx) = aptos_channel::new(
            QueueStyle::FIFO,
            channel_size,
            Some(&counters::PENDING_PEER_MANAGER_REQUESTS),
        );
        // 创建连接拨号/断连请求通道。
        let (connection_reqs_tx, connection_reqs_rx) =
            aptos_channel::new(QueueStyle::FIFO, channel_size, None);

        Self {
            network_context,
            time_service,
            transport_context: Some(TransportContext {
                chain_id,
                supported_protocols: ProtocolIdSet::empty(),
                authentication_mode,
                peers_and_metadata: peers_and_metadata.clone(),
                enable_proxy_protocol,
            }),
            peer_manager_context: Some(PeerManagerContext::new(
                pm_reqs_tx,
                pm_reqs_rx,
                connection_reqs_tx,
                connection_reqs_rx,
                peers_and_metadata,
                HashMap::new(),
                Vec::new(),
                channel_size,
                max_frame_size,
                max_message_size,
                inbound_connection_limit,
                tcp_buffer_cfg,
                access_control_policy,
                priority_inbound_peers,
                inbound_rate_limit_config,
            )),
            peer_manager: None,
            listen_address,
        }
    }

    pub fn listen_address(&self) -> &NetworkAddress {
        &self.listen_address
    }

    pub fn connection_reqs_tx(&self) -> aptos_channel::Sender<PeerId, ConnectionRequest> {
        self.peer_manager_context
            .as_ref()
            .expect("Cannot access connection_reqs once PeerManager has been built")
            .connection_reqs_tx
            .clone()
    }

    fn transport_context(&mut self) -> &mut TransportContext {
        self.transport_context
            .as_mut()
            .expect("Cannot get TransportContext once PeerManager has been built")
    }

    fn peer_manager_context(&mut self) -> &mut PeerManagerContext {
        self.peer_manager_context
            .as_mut()
            .expect("Cannot get PeerManagerContext once PeerManager has been built")
    }

    /// 创建配置好的 transport 并构建 PeerManager。
    ///
    /// listen_address 会更新为 transport 实际监听并带有 AptosNet trailer 的地址。
    pub fn build(&mut self, executor: &Handle) -> &mut Self {
        use aptos_types::network_address::Protocol::*;

        let transport_context = self
            .transport_context
            .take()
            .expect("PeerManager can only be built once");

        let protos = transport_context.supported_protocols;
        let chain_id = transport_context.chain_id;
        let enable_proxy_protocol = transport_context.enable_proxy_protocol;

        let (key, auth_mode) = match transport_context.authentication_mode {
            AuthenticationMode::MaybeMutual(key) => (
                key,
                HandshakeAuthMode::maybe_mutual(transport_context.peers_and_metadata),
            ),
            AuthenticationMode::Mutual(key) => (
                key,
                HandshakeAuthMode::mutual(transport_context.peers_and_metadata),
            ),
        };

        let mut aptos_tcp_transport = APTOS_TCP_TRANSPORT.clone();
        let tcp_cfg = self.get_tcp_buffers_cfg();
        aptos_tcp_transport.set_tcp_buffers(&tcp_cfg);

        self.peer_manager = match self.listen_address.as_slice() {
            [Ip4(_), Tcp(_)] | [Ip6(_), Tcp(_)] => {
                Some(TransportPeerManager::Tcp(self.build_with_transport(
                    AptosNetTransport::new(
                        aptos_tcp_transport,
                        self.network_context,
                        self.time_service.clone(),
                        key,
                        auth_mode,
                        HANDSHAKE_VERSION,
                        chain_id,
                        protos,
                        enable_proxy_protocol,
                    ),
                    executor,
                )))
            },
            #[cfg(any(test, feature = "testing", feature = "fuzzing"))]
            [Memory(_)] => Some(TransportPeerManager::Memory(self.build_with_transport(
                AptosNetTransport::new(
                    MemoryTransport,
                    self.network_context,
                    self.time_service.clone(),
                    key,
                    auth_mode,
                    HANDSHAKE_VERSION,
                    chain_id,
                    protos,
                    enable_proxy_protocol,
                ),
                executor,
            ))),
            _ => panic!(
                "{} Unsupported listen_address: '{}', expected '/memory/<port>', \
                 '/ip4/<addr>/tcp/<port>', or '/ip6/<addr>/tcp/<port>'.",
                self.network_context, self.listen_address
            ),
        };

        self
    }

    /// 使用给定 transport 构建并返回 PeerManager。
    fn build_with_transport<TTransport, TSocket>(
        &mut self,
        transport: TTransport,
        executor: &Handle,
    ) -> PeerManager<TTransport, TSocket>
    where
        TTransport: Transport<Output = Connection<TSocket>> + Send + 'static,
        TSocket: transport::TSocket,
    {
        let pm_context = self
            .peer_manager_context
            .take()
            .expect("PeerManager can only be built once");
        let peer_mgr = PeerManager::new(
            executor.clone(),
            self.time_service.clone(),
            transport,
            self.network_context,
            // TODO(philiphayes): 后续让 PeerManager 直接接收 `Vec<NetworkAddress>`，避免 builder 在这里折叠地址集合。
            self.listen_address.clone(),
            pm_context.peers_and_metadata,
            pm_context.pm_reqs_rx,
            pm_context.connection_reqs_rx,
            pm_context.upstream_handlers,
            pm_context.connection_event_handlers,
            pm_context.channel_size,
            pm_context.max_frame_size,
            pm_context.max_message_size,
            pm_context.inbound_connection_limit,
            pm_context.access_control_policy,
            pm_context.priority_inbound_peers,
            pm_context.inbound_rate_limit_config,
        );
        // PeerManager 构造后会把本节点公钥等协议 trailer 附加到 listen address。
        self.listen_address = peer_mgr.listen_addr().clone();

        peer_mgr
    }

    fn start_peer_manager<TTransport, TSocket>(
        &mut self,
        peer_manager: PeerManager<TTransport, TSocket>,
        executor: &Handle,
    ) where
        TTransport: Transport<Output = Connection<TSocket>> + Send + 'static,
        TSocket: transport::TSocket,
    {
        executor.spawn(peer_manager.start());
        debug!("{} Started peer manager", self.network_context);
    }

    pub fn start(&mut self, executor: &Handle) {
        debug!("{} Starting Peer manager", self.network_context);
        match self
            .peer_manager
            .take()
            .expect("Can only start PeerManager once")
        {
            #[cfg(any(test, feature = "testing", feature = "fuzzing"))]
            TransportPeerManager::Memory(pm) => self.start_peer_manager(pm, executor),
            TransportPeerManager::Tcp(pm) => self.start_peer_manager(pm, executor),
        }
    }

    pub fn add_connection_event_listener(&mut self) -> conn_notifs_channel::Receiver {
        self.peer_manager_context
            .as_mut()
            .expect("Cannot add an event listener if PeerManager has already been built.")
            .add_connection_event_listener()
    }

    pub fn get_tcp_buffers_cfg(&self) -> TCPBufferCfg {
        self.peer_manager_context
            .as_ref()
            .expect("Cannot add an event listener if PeerManager has already been built.")
            .tcp_buffer_cfg
    }

    /// 注册只需要出站能力的网络客户端，并返回请求 sender。
    pub fn add_client(
        &mut self,
        config: &NetworkClientConfig,
    ) -> (PeerManagerRequestSender, ConnectionRequestSender) {
        // 注册客户端需要使用的 direct-send 和 RPC 协议。
        self.transport_context()
            .add_protocols(&config.direct_send_protocols_and_preferences);
        self.transport_context()
            .add_protocols(&config.rpc_protocols_and_preferences);
        // 返回 PeerManager 请求通道和连接管理请求通道的轻量封装。
        let pm_context = self.peer_manager_context();
        (
            PeerManagerRequestSender::new(pm_context.pm_reqs_tx.clone()),
            ConnectionRequestSender::new(pm_context.connection_reqs_tx.clone()),
        )
    }

    /// 注册处理入站协议的服务端，并返回应用接收入站事件的 receiver。
    pub fn add_service(
        &mut self,
        config: &NetworkServiceConfig,
    ) -> aptos_channel::Receiver<(PeerId, ProtocolId), ReceivedMessage> {
        // 注册服务端需要处理的 direct-send 和 RPC 协议。
        self.transport_context()
            .add_protocols(&config.direct_send_protocols_and_preferences);
        self.transport_context()
            .add_protocols(&config.rpc_protocols_and_preferences);
        // 创建应用入站队列，并把每个协议映射到该队列 sender。
        let (network_notifs_tx, network_notifs_rx) = config.inbound_queue_config.build();
        let pm_context = self.peer_manager_context();
        for protocol in config
            .direct_send_protocols_and_preferences
            .iter()
            .chain(&config.rpc_protocols_and_preferences)
        {
            pm_context.add_upstream_handler(*protocol, network_notifs_tx.clone());
        }

        network_notifs_rx
    }
}
