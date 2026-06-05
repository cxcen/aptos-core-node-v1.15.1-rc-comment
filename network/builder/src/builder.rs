// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 远端认证与非认证网络端点：
//! ---------------------------------------------------
//! 如果一个网络端点只接受来自已知 peer 集合（`trusted_peers`）的连接，并用网络身份
//! key 识别对端，就称为启用了远端认证。这并不要求连接另一端也必须以同样方式运行；
//! 只要对端在 trusted peers 集合中，启用远端认证的端点仍可主动连接或接受该对端。
use aptos_config::{
    config::{
        AccessControlPolicy, BaseConfig, DiscoveryMethod, NetworkConfig, NodeType, Peer, PeerRole,
        PeerSet, RateLimitConfig, RoleType, CONNECTION_BACKOFF_BASE,
        CONNECTIVITY_CHECK_INTERVAL_MS, MAX_CONNECTION_DELAY_MS, MAX_FRAME_SIZE,
        MAX_FULLNODE_OUTBOUND_CONNECTIONS, MAX_INBOUND_CONNECTIONS, NETWORK_CHANNEL_SIZE,
    },
    network_id::NetworkContext,
};
use aptos_event_notifications::{DbBackedOnChainConfig, EventSubscriptionService};
use aptos_logger::prelude::*;
use aptos_netcore::transport::tcp::TCPBufferCfg;
use aptos_network::{
    application::storage::PeersAndMetadata,
    connectivity_manager::{builder::ConnectivityManagerBuilder, ConnectivityRequest},
    constants::MAX_MESSAGE_SIZE,
    logging::NetworkSchema,
    peer_manager::{
        builder::{AuthenticationMode, PeerManagerBuilder},
        ConnectionRequestSender,
    },
    protocols::{
        health_checker::{self, builder::HealthCheckerBuilder},
        network::{
            NetworkApplicationConfig, NetworkClientConfig, NetworkServiceConfig, NewNetworkEvents,
            NewNetworkSender,
        },
    },
};
use aptos_network_discovery::DiscoveryChangeListener;
use aptos_time_service::TimeService;
use aptos_types::{chain_id::ChainId, network_address::NetworkAddress, PeerId};
use std::{clone::Clone, collections::HashSet, sync::Arc, time::Duration};
use tokio::runtime::Handle;

#[derive(Debug, PartialEq, PartialOrd)]
enum State {
    CREATED,
    BUILT,
    STARTED,
}

/// 使用自定义配置组装 Network 模块。
///
/// `NetworkBuilder` 先收集 PeerManager、ConnectivityManager、HealthChecker、
/// discovery listener 和各应用协议的 sender/event 接口；调用 [`NetworkBuilder::build`]
/// 后把构造好的组件绑定到给定 runtime handle，调用 [`NetworkBuilder::start`] 后才把
/// 后台 actor 投递到该 runtime。应用（例如 mempool、consensus）通过
/// [`NetworkBuilder::add_client_and_service`] 注册 direct send/RPC 协议，并拿到发送端
/// 和事件端。
pub struct NetworkBuilder {
    state: State,
    executor: Option<Handle>,
    time_service: TimeService,
    network_context: NetworkContext,
    discovery_listeners: Option<Vec<DiscoveryChangeListener<DbBackedOnChainConfig>>>,
    connectivity_manager_builder: Option<ConnectivityManagerBuilder>,
    health_checker_builder: Option<HealthCheckerBuilder>,
    peer_manager_builder: PeerManagerBuilder,
    peers_and_metadata: Arc<PeersAndMetadata>,
}

impl NetworkBuilder {
    /// 返回用默认组件状态初始化的新 `NetworkBuilder`。
    ///
    /// 这里会立即创建 PeerManager builder，因为网络没有 PeerManager 无法收发任何连接；
    /// 其他组件则按配置逐步添加。
    // TODO: 移除 `pub`。`NetworkBuilder` 应只通过 `::create()` 创建。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        chain_id: ChainId,
        peers_and_metadata: Arc<PeersAndMetadata>,
        network_context: NetworkContext,
        time_service: TimeService,
        listen_address: NetworkAddress,
        authentication_mode: AuthenticationMode,
        max_frame_size: usize,
        max_message_size: usize,
        enable_proxy_protocol: bool,
        network_channel_size: usize,
        inbound_connection_limit: usize,
        tcp_buffer_cfg: TCPBufferCfg,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
        priority_inbound_peers: Vec<PeerId>,
        inbound_rate_limit_config: Option<RateLimitConfig>,
    ) -> Self {
        // 网络不能脱离 PeerManager 存在。
        // TODO: 在 create 中构造并作为参数传给 new()。难点是多个测试会手动构造 NetworkBuilder。
        let peer_manager_builder = PeerManagerBuilder::create(
            chain_id,
            network_context,
            time_service.clone(),
            listen_address,
            peers_and_metadata.clone(),
            authentication_mode,
            network_channel_size,
            max_frame_size,
            max_message_size,
            enable_proxy_protocol,
            inbound_connection_limit,
            tcp_buffer_cfg,
            access_control_policy,
            priority_inbound_peers,
            inbound_rate_limit_config,
        );

        NetworkBuilder {
            state: State::CREATED,
            executor: None,
            time_service,
            network_context,
            discovery_listeners: None,
            connectivity_manager_builder: None,
            health_checker_builder: None,
            peer_manager_builder,
            peers_and_metadata,
        }
    }

    pub fn new_for_test(
        chain_id: ChainId,
        seeds: PeerSet,
        network_context: NetworkContext,
        time_service: TimeService,
        listen_address: NetworkAddress,
        authentication_mode: AuthenticationMode,
        peers_and_metadata: Arc<PeersAndMetadata>,
    ) -> NetworkBuilder {
        let mutual_authentication = matches!(authentication_mode, AuthenticationMode::Mutual(_));

        let mut builder = NetworkBuilder::new(
            chain_id,
            peers_and_metadata.clone(),
            network_context,
            time_service,
            listen_address,
            authentication_mode,
            MAX_FRAME_SIZE,
            MAX_MESSAGE_SIZE,
            false, /* 禁用 proxy protocol */
            NETWORK_CHANNEL_SIZE,
            MAX_INBOUND_CONNECTIONS,
            TCPBufferCfg::default(),
            None,       /* access_control_policy */
            Vec::new(), /* priority_inbound_peers */
            None,       /* inbound_rate_limit_config */
        );

        builder.add_connectivity_manager(
            seeds,
            peers_and_metadata,
            MAX_FULLNODE_OUTBOUND_CONNECTIONS,
            CONNECTION_BACKOFF_BASE,
            MAX_CONNECTION_DELAY_MS,
            CONNECTIVITY_CHECK_INTERVAL_MS,
            NETWORK_CHANNEL_SIZE,
            mutual_authentication,
            true, /* enable_latency_aware_dialing */
            None, /* access_control_policy */
        );

        builder
    }

    /// 基于节点配置创建新的 `NetworkBuilder`。
    ///
    /// 该函数决定认证模式、listen 地址、frame/message 大小、TCP buffer、访问控制和
    /// discovery 源。它只完成注册和 builder 组装，不启动任何网络任务。
    pub fn create(
        chain_id: ChainId,
        role: RoleType,
        config: &NetworkConfig,
        time_service: TimeService,
        reconfig_subscription_service: Option<&mut EventSubscriptionService>,
        peers_and_metadata: Arc<PeersAndMetadata>,
        node_type: NodeType,
        base_config: &BaseConfig,
    ) -> NetworkBuilder {
        let peer_id = config.peer_id();
        let identity_key = config.identity_key();

        let authentication_mode = if config.mutual_authentication {
            AuthenticationMode::Mutual(identity_key)
        } else {
            AuthenticationMode::MaybeMutual(identity_key)
        };

        let network_context = NetworkContext::new(role, config.network_id, peer_id);

        // 访问控制策略会被 PeerManager 和 ConnectivityManager 共享，因此放入 Arc。
        let access_control_policy = config.access_control_policy.clone().map(Arc::new);

        let mut network_builder = NetworkBuilder::new(
            chain_id,
            peers_and_metadata.clone(),
            network_context,
            time_service,
            config.listen_address.clone(),
            authentication_mode,
            config.max_frame_size,
            config.max_message_size,
            config.enable_proxy_protocol,
            config.network_channel_size,
            config.max_inbound_connections,
            TCPBufferCfg::new_configs(
                config.inbound_rx_buffer_size_bytes,
                config.inbound_tx_buffer_size_bytes,
                config.outbound_rx_buffer_size_bytes,
                config.outbound_tx_buffer_size_bytes,
            ),
            access_control_policy.clone(),
            config.priority_inbound_peers.clone(),
            config.inbound_rate_limit_config.clone(),
        );

        network_builder.add_connection_monitoring(
            config.ping_interval_ms,
            config.ping_timeout_ms,
            config.ping_failures_tolerated,
            config.disconnect_on_health_check_failure,
            config.max_parallel_deserialization_tasks,
        );

        // 始终添加 connectivity manager，用来维护已知 peer 集合和连接请求。
        let seeds = merge_seeds(config);

        network_builder.add_connectivity_manager(
            seeds,
            peers_and_metadata,
            config.max_outbound_connections,
            config.connection_backoff_base,
            config.max_connection_delay_ms,
            config.connectivity_check_interval_ms,
            config.network_channel_size,
            config.mutual_authentication,
            config.enable_latency_aware_dialing,
            access_control_policy,
        );

        network_builder.discovery_listeners = Some(Vec::new());
        network_builder.setup_discovery(
            config,
            reconfig_subscription_service,
            node_type,
            base_config,
        );

        // 同一个网络中不允许重复注册相同 discovery source，否则更新会互相覆盖语义。
        let set: HashSet<_> = network_builder
            .discovery_listeners
            .as_ref()
            .unwrap()
            .iter()
            .map(|listener| listener.discovery_source())
            .collect();
        assert_eq!(
            set.len(),
            network_builder.discovery_listeners.as_ref().unwrap().len()
        );

        network_builder
    }

    /// 构造已配置的网络组件，并记录用于后续启动的 runtime handle。
    ///
    /// `build` 会推进 PeerManager builder 的内部构造，但不会 spawn 后台任务。调用顺序由
    /// `state` 保护：必须先注册所有应用协议和 discovery，再 build，最后 start。
    pub fn build(&mut self, executor: Handle) -> &mut Self {
        assert_eq!(self.state, State::CREATED);
        self.state = State::BUILT;
        self.executor = Some(executor);
        self.peer_manager_builder
            .build(self.executor.as_mut().expect("Executor must exist"));
        self
    }

    /// 启动已 build 的网络组件。
    ///
    /// 所有 actor 都投递到 [`NetworkBuilder::build`] 传入的 runtime。PeerManager 先启动，
    /// 然后是 ConnectivityManager、HealthChecker 和 discovery listener。listener 通过
    /// `take()` 消耗，避免同一 discovery 源被重复启动。
    pub fn start(&mut self) -> &mut Self {
        assert_eq!(self.state, State::BUILT);
        self.state = State::STARTED;

        let executor = self.executor.as_mut().expect("Executor must exist");
        self.peer_manager_builder.start(executor);
        debug!(
            NetworkSchema::new(&self.network_context),
            "{} Started peer manager", self.network_context
        );

        if let Some(conn_mgr_builder) = self.connectivity_manager_builder.as_mut() {
            conn_mgr_builder.start(executor);
            debug!(
                NetworkSchema::new(&self.network_context),
                "{} Started conn manager", self.network_context
            );
        }

        if let Some(health_checker_builder) = self.health_checker_builder.as_mut() {
            health_checker_builder.start(executor);
            debug!(
                NetworkSchema::new(&self.network_context),
                "{} Started health checker", self.network_context
            );
        }

        if let Some(discovery_listeners) = self.discovery_listeners.take() {
            discovery_listeners
                .into_iter()
                .for_each(|listener| listener.start(executor))
        }
        self
    }

    pub fn network_context(&self) -> NetworkContext {
        self.network_context
    }

    pub fn conn_mgr_reqs_tx(&self) -> Option<aptos_channels::Sender<ConnectivityRequest>> {
        self.connectivity_manager_builder
            .as_ref()
            .map(|conn_mgr_builder| conn_mgr_builder.conn_mgr_reqs_tx())
    }

    pub fn listen_address(&self) -> &NetworkAddress {
        self.peer_manager_builder.listen_address()
    }

    /// 向网络添加 `network::connectivity_manager::ConnectivityManager`。
    ///
    /// ConnectivityManager 根据 seed 和 discovery 更新维护“哪些 peer 应该保持连接”的集合，
    /// 并通过 PeerManager 的 connection request channel 发起或撤销连接。它只负责连接策略；
    /// 实际的 transport、握手和连接元数据仍由 PeerManager 处理。
    ///
    /// 注意：只有 permissioned 网络才应添加 connectivity manager。
    pub fn add_connectivity_manager(
        &mut self,
        seeds: PeerSet,
        peers_and_metadata: Arc<PeersAndMetadata>,
        max_outbound_connections: usize,
        connection_backoff_base: u64,
        max_connection_delay_ms: u64,
        connectivity_check_interval_ms: u64,
        channel_size: usize,
        mutual_authentication: bool,
        enable_latency_aware_dialing: bool,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
    ) -> &mut Self {
        let pm_conn_mgr_notifs_rx = self.peer_manager_builder.add_connection_event_listener();
        let outbound_connection_limit = if !self.network_context.network_id().is_validator_network()
        {
            Some(max_outbound_connections)
        } else {
            None
        };

        self.connectivity_manager_builder = Some(ConnectivityManagerBuilder::create(
            self.network_context(),
            self.time_service.clone(),
            peers_and_metadata,
            seeds,
            connectivity_check_interval_ms,
            connection_backoff_base,
            max_connection_delay_ms,
            channel_size,
            ConnectionRequestSender::new(self.peer_manager_builder.connection_reqs_tx()),
            pm_conn_mgr_notifs_rx,
            outbound_connection_limit,
            mutual_authentication,
            enable_latency_aware_dialing,
            access_control_policy,
        ));
        self
    }

    fn setup_discovery(
        &mut self,
        config: &NetworkConfig,
        mut reconfig_subscription_service: Option<&mut EventSubscriptionService>,
        node_type: NodeType,
        base_config: &BaseConfig,
    ) {
        let conn_mgr_reqs_tx = self
            .conn_mgr_reqs_tx()
            .expect("ConnectivityManager must exist");
        for discovery_method in config.discovery_methods() {
            let listener = match discovery_method {
                DiscoveryMethod::Onchain => {
                    let reconfig_events = reconfig_subscription_service
                        .as_mut()
                        .expect("An event subscription service is required for on-chain discovery!")
                        .subscribe_to_reconfigurations()
                        .expect("On-chain discovery is unable to subscribe to reconfigurations!");
                    let identity_key = config.identity_key();
                    let pubkey = identity_key.public_key();
                    DiscoveryChangeListener::validator_set(
                        self.network_context,
                        conn_mgr_reqs_tx.clone(),
                        pubkey,
                        reconfig_events,
                        node_type,
                        base_config.clone(),
                    )
                },
                DiscoveryMethod::File(file_discovery) => DiscoveryChangeListener::file(
                    self.network_context,
                    conn_mgr_reqs_tx.clone(),
                    file_discovery.path.as_path(),
                    Duration::from_secs(file_discovery.interval_secs),
                    self.time_service.clone(),
                ),
                DiscoveryMethod::Rest(rest_discovery) => DiscoveryChangeListener::rest(
                    self.network_context,
                    conn_mgr_reqs_tx.clone(),
                    rest_discovery.url.clone(),
                    Duration::from_secs(rest_discovery.interval_secs),
                    self.time_service.clone(),
                    node_type,
                    base_config.clone(),
                ),
                DiscoveryMethod::None => {
                    continue;
                },
            };
            self.discovery_listeners
                .as_mut()
                .expect("Can only add listeners before starting")
                .push(listener);
        }
    }

    /// 向网络添加 HealthChecker。
    fn add_connection_monitoring(
        &mut self,
        ping_interval_ms: u64,
        ping_timeout_ms: u64,
        ping_failures_tolerated: u64,
        disconnect_on_failure: bool,
        max_parallel_deserialization_tasks: Option<usize>,
    ) -> &mut Self {
        // 注册 health checker 使用的网络协议，并把事件端交给 HealthChecker builder。
        let (hc_network_tx, hc_network_rx) = self.add_client_and_service(
            &health_checker::health_checker_network_config(),
            max_parallel_deserialization_tasks,
            true,
        );
        self.health_checker_builder = Some(HealthCheckerBuilder::new(
            self.network_context(),
            self.time_service.clone(),
            ping_interval_ms,
            ping_timeout_ms,
            ping_failures_tolerated,
            disconnect_on_failure,
            hc_network_tx,
            hc_network_rx,
            self.peers_and_metadata.clone(),
        ));
        debug!(
            NetworkSchema::new(&self.network_context),
            "{} Created health checker", self.network_context
        );
        self
    }

    /// 注册新的 client/service 应用协议，并返回发送接口与事件接口。
    ///
    /// `NetworkApplicationConfig` 同时描述客户端可发送的 direct send/RPC 协议，以及服务端
    /// 愿意接收的协议和队列配置。注册动作会把协议映射写入 PeerManager builder；真正的
    /// channel task 在 `build/start` 之后随 PeerManager 一起运行。
    pub fn add_client_and_service<SenderT: NewNetworkSender, EventsT: NewNetworkEvents>(
        &mut self,
        config: &NetworkApplicationConfig,
        max_parallel_deserialization_tasks: Option<usize>,
        allow_out_of_order_delivery: bool,
    ) -> (SenderT, EventsT) {
        (
            self.add_client(&config.network_client_config),
            self.add_service(
                &config.network_service_config,
                max_parallel_deserialization_tasks,
                allow_out_of_order_delivery,
            ),
        )
    }

    /// 注册客户端应用协议，并返回发送消息所需的 client 接口。
    fn add_client<SenderT: NewNetworkSender>(&mut self, config: &NetworkClientConfig) -> SenderT {
        let (peer_mgr_reqs_tx, connection_reqs_tx) = self.peer_manager_builder.add_client(config);
        SenderT::new(peer_mgr_reqs_tx, connection_reqs_tx)
    }

    /// 注册服务端应用协议，并返回处理网络请求的事件接口。
    ///
    /// `allow_out_of_order_delivery` 和反序列化并发度只影响事件端处理方式，不改变 wire
    /// protocol 或 PeerManager 的连接行为。
    // TODO(philiphayes): 返回新的 NetworkService（名称待定）接口？
    fn add_service<EventsT: NewNetworkEvents>(
        &mut self,
        config: &NetworkServiceConfig,
        max_parallel_deserialization_tasks: Option<usize>,
        allow_out_of_order_delivery: bool,
    ) -> EventsT {
        let peer_mgr_reqs_rx = self.peer_manager_builder.add_service(config);
        EventsT::new(
            peer_mgr_reqs_rx,
            max_parallel_deserialization_tasks,
            allow_out_of_order_delivery,
        )
    }
}

/// 读取并合并 seed 配置，确保地址中的 Noise 公钥也进入 peer key 集合。
fn merge_seeds(config: &NetworkConfig) -> PeerSet {
    config.verify_seeds().expect("Seeds must be well formed");
    let mut seeds = config.seeds.clone();

    // 合并旧 seed 配置与新 seed 配置。
    // TODO(gnazario): 完全迁移后移除 `seed_addrs`。
    config
        .seed_addrs
        .iter()
        .map(|(peer_id, addrs)| {
            (
                peer_id,
                Peer::from_addrs(PeerRole::ValidatorFullNode, addrs.clone()),
            )
        })
        .for_each(|(peer_id, peer)| {
            seeds
                .entry(*peer_id)
                // 这里 clone 是为了满足借用检查器；两个路径在逻辑上彼此独立。
                .and_modify(|seed| seed.extend(peer.clone()).unwrap())
                .or_insert(peer);
        });

    // 从地址协议栈中提取 Noise 公钥，补齐 trusted peer key 集合。
    seeds.values_mut().for_each(
        |Peer {
             addresses, keys, ..
         }| {
            addresses
                .iter()
                .filter_map(NetworkAddress::find_noise_proto)
                .for_each(|pubkey| {
                    keys.insert(pubkey);
                });
        },
    );
    seeds
}
