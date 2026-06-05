// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_channels::{self, aptos_channel, message_queues::QueueStyle};
use aptos_config::{
    config::{NetworkConfig, NodeConfig, NodeType},
    network_id::NetworkId,
};
use aptos_consensus::{
    consensus_observer, consensus_observer::network::observer_message::ConsensusObserverMessage,
    network_interface::ConsensusMsg,
};
use aptos_dkg_runtime::DKGMessage;
use aptos_event_notifications::EventSubscriptionService;
use aptos_jwk_consensus::types::JWKConsensusMsg;
use aptos_logger::debug;
use aptos_mempool::network::MempoolSyncMsg;
use aptos_network::{
    application::{
        interface::{NetworkClient, NetworkServiceEvents},
        storage::PeersAndMetadata,
    },
    protocols::network::{
        NetworkApplicationConfig, NetworkClientConfig, NetworkEvents, NetworkSender,
        NetworkServiceConfig,
    },
    ProtocolId,
};
use aptos_network_builder::builder::NetworkBuilder;
use aptos_peer_monitoring_service_types::PeerMonitoringServiceMessage;
use aptos_storage_service_types::StorageServiceMessage;
use aptos_time_service::TimeService;
use aptos_types::chain_id::ChainId;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};
use tokio::runtime::Runtime;

/// 单个上层应用看到的网络入口。
///
/// `network_client` 用于主动发送 direct-send 或 RPC；`network_service_events` 用于接收
/// 网络层投递给该应用的入站消息。二者由同一组底层 network handle 拆分而来，必须成对
/// 交给应用，否则应用只能发送或只能接收。
pub struct ApplicationNetworkInterfaces<T> {
    pub network_client: NetworkClient<T>,
    pub network_service_events: NetworkServiceEvents<T>,
}

/// 某个应用在某条具体网络上的底层 handle。
///
/// 节点可能同时有 validator network 和多个 fullnode network。注册应用时先按网络创建
/// `ApplicationNetworkHandle`，最后再合并成跨网络的 `NetworkClient` 和
/// `NetworkServiceEvents`。
struct ApplicationNetworkHandle<T> {
    pub network_id: NetworkId,
    pub network_sender: NetworkSender<T>,
    pub network_events: NetworkEvents<T>,
}

/// TODO：后续可把压缩等协议偏好做成配置项。
///
/// 返回 consensus client/server 的网络应用配置。
///
/// consensus 同时使用 direct-send 和 RPC，并要求 FIFO 队列保持事件顺序。队列容量来自
/// consensus 配置，pending 指标用于暴露网络层到共识层之间的背压。
pub fn consensus_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols: Vec<ProtocolId> =
        aptos_consensus::network_interface::DIRECT_SEND.into();
    let rpc_protocols: Vec<ProtocolId> = aptos_consensus::network_interface::RPC.into();

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(node_config.consensus.max_network_channel_size)
            .queue_style(QueueStyle::FIFO)
            .counters(&aptos_consensus::counters::PENDING_CONSENSUS_NETWORK_EVENTS),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 DKG client/server 的网络应用配置。
///
/// DKG 只注册在 validator network 上。这里保留 direct-send 与 RPC 协议集合，让 DKG
/// runtime 在 epoch 内完成密钥份额交换；队列使用 FIFO，避免同一 peer 的 DKG 消息被
/// 网络层重排。
pub fn dkg_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols: Vec<ProtocolId> =
        aptos_dkg_runtime::network_interface::DIRECT_SEND.into();
    let rpc_protocols: Vec<ProtocolId> = aptos_dkg_runtime::network_interface::RPC.into();

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(node_config.dkg.max_network_channel_size)
            .queue_style(QueueStyle::FIFO),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 JWK consensus client/server 的网络应用配置。
///
/// JWK consensus 与 validator 身份绑定，只在 validator network 注册。配置中的 channel
/// 上限限制链上 keyless/JWK 相关共识消息在网络和应用之间的排队量。
pub fn jwk_consensus_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols: Vec<ProtocolId> =
        aptos_jwk_consensus::network_interface::DIRECT_SEND.into();
    let rpc_protocols: Vec<ProtocolId> = aptos_jwk_consensus::network_interface::RPC.into();

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(node_config.jwk_consensus.max_network_channel_size)
            .queue_style(QueueStyle::FIFO),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 mempool client/server 的网络应用配置。
///
/// mempool 只使用 direct-send 广播交易，不使用 RPC。队列采用 `QueueStyle::KLAST`，
/// 当接收端落后时优先保留较新的广播事件，降低旧交易广播占满通道导致新交易无法传播
/// 的风险。
pub fn mempool_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols = vec![ProtocolId::MempoolDirectSend];
    let rpc_protocols = vec![]; // mempool 广播路径不使用 RPC。

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(node_config.mempool.max_network_channel_size)
            .queue_style(QueueStyle::KLAST)
            .counters(&aptos_mempool::counters::PENDING_MEMPOOL_NETWORK_EVENTS),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 peer monitoring client/server 的网络应用配置。
///
/// peer monitoring 只使用 RPC：client 主动请求远端健康信息，server 响应远端请求，不需要
/// direct-send。队列使用 FIFO，避免监控请求响应在应用层被重排。
pub fn peer_monitoring_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols = vec![]; // peer monitoring service 不使用 direct send。
    let rpc_protocols = vec![ProtocolId::PeerMonitoringServiceRpc];
    let max_network_channel_size =
        node_config.peer_monitoring_service.max_network_channel_size as usize;

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(max_network_channel_size)
            .queue_style(QueueStyle::FIFO)
            .counters(
                &aptos_peer_monitoring_service_server::metrics::PENDING_PEER_MONITORING_SERVER_NETWORK_EVENTS,
            ),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 storage service client/server 的网络应用配置。
///
/// storage service 为 state sync 和 data client 提供按需数据读取，只使用 RPC。队列容量
/// 来自 state sync storage service 配置，pending 指标用于定位远端取数或本地读盘背压。
pub fn storage_service_network_configuration(node_config: &NodeConfig) -> NetworkApplicationConfig {
    let direct_send_protocols = vec![]; // storage service 不使用 direct send。
    let rpc_protocols = vec![ProtocolId::StorageServiceRpc];
    let max_network_channel_size = node_config
        .state_sync
        .storage_service
        .max_network_channel_size as usize;

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(max_network_channel_size)
            .queue_style(QueueStyle::FIFO)
            .counters(
                &aptos_storage_service_server::metrics::PENDING_STORAGE_SERVER_NETWORK_EVENTS,
            ),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 返回 consensus observer client/server 的网络应用配置。
///
/// observer 同时使用 direct-send 和 RPC：publisher 可以把观察到的共识数据推送出去，
/// observer 也可以通过 RPC 拉取缺失数据。该配置只在 observer 或 publisher 开启时注册。
pub fn consensus_observer_network_configuration(
    node_config: &NodeConfig,
) -> NetworkApplicationConfig {
    let direct_send_protocols = vec![ProtocolId::ConsensusObserver];
    let rpc_protocols = vec![ProtocolId::ConsensusObserverRpc];
    let max_network_channel_size = node_config.consensus_observer.max_network_channel_size as usize;

    let network_client_config =
        NetworkClientConfig::new(direct_send_protocols.clone(), rpc_protocols.clone());
    let network_service_config = NetworkServiceConfig::new(
        direct_send_protocols,
        rpc_protocols,
        aptos_channel::Config::new(max_network_channel_size)
            .queue_style(QueueStyle::FIFO)
            .counters(
                &consensus_observer::common::metrics::PENDING_CONSENSUS_OBSERVER_NETWORK_EVENTS,
            ),
    );
    NetworkApplicationConfig::new(network_client_config, network_service_config)
}

/// 从节点配置中提取需要启动的所有网络配置。
///
/// fullnode 网络可以有多条；validator 网络最多一条且必须启用 mutual authentication。
/// 如果 validator 网络关闭互认证，节点会在启动阶段 panic，避免未认证 peer 进入共识、
/// DKG 或 JWK consensus 消息路径。
fn extract_network_configs(node_config: &NodeConfig) -> Vec<NetworkConfig> {
    let mut network_configs: Vec<NetworkConfig> = node_config.full_node_networks.to_vec();
    if let Some(network_config) = node_config.validator_network.as_ref() {
        // validator 网络承载共识安全消息，必须默认启用双向认证。
        if !network_config.mutual_authentication {
            panic!("Validator networks must always have mutual_authentication enabled!");
        }
        network_configs.push(network_config.clone());
    }
    network_configs
}

/// 提取所有网络 id，用于初始化全局 peer metadata 存储。
fn extract_network_ids(node_config: &NodeConfig) -> Vec<NetworkId> {
    extract_network_configs(node_config)
        .into_iter()
        .map(|network_config| network_config.network_id)
        .collect()
}

/// 创建跨网络共享的 peer metadata 存储。
///
/// 网络层、mempool、peer monitoring、storage service 和 state sync 都会通过该结构观察
/// peer 连接状态、延迟和元数据。返回 `Arc` 是为了让各组件共享同一份视图。
pub fn create_peers_and_metadata(node_config: &NodeConfig) -> Arc<PeersAndMetadata> {
    let network_ids = extract_network_ids(node_config);
    PeersAndMetadata::new(&network_ids)
}

/// 启动所有配置的网络，并返回各应用可使用的网络接口。
///
/// 每条网络会拥有独立 runtime 和 `NetworkBuilder`。validator-only 应用
/// （consensus、DKG、JWK consensus）只在 validator network 注册；mempool、peer
/// monitoring 和 storage service 会在所有网络上注册；consensus observer 按配置在可用
/// 网络上注册。返回的 runtime 必须被外层持有以保持网络任务存活。
pub fn setup_networks_and_get_interfaces(
    node_config: &NodeConfig,
    chain_id: ChainId,
    peers_and_metadata: Arc<PeersAndMetadata>,
    event_subscription_service: &mut EventSubscriptionService,
) -> (
    Vec<Runtime>,
    Option<ApplicationNetworkInterfaces<ConsensusMsg>>,
    Option<ApplicationNetworkInterfaces<ConsensusObserverMessage>>,
    Option<ApplicationNetworkInterfaces<DKGMessage>>,
    Option<ApplicationNetworkInterfaces<JWKConsensusMsg>>,
    ApplicationNetworkInterfaces<MempoolSyncMsg>,
    ApplicationNetworkInterfaces<PeerMonitoringServiceMessage>,
    ApplicationNetworkInterfaces<StorageServiceMessage>,
) {
    // 先收集网络配置和节点类型，后续注册逻辑会根据 network id 决定哪些应用可挂载。
    let network_configs = extract_network_configs(node_config);
    let node_type = NodeType::extract_from_config(node_config);

    // 逐条网络创建 runtime 和 builder，并收集每个应用在该网络上的 handle。
    let mut network_runtimes = vec![];
    let mut consensus_network_handle = None;
    let mut consensus_observer_network_handles: Option<
        Vec<ApplicationNetworkHandle<ConsensusObserverMessage>>,
    > = None;
    let mut dkg_network_handle = None;
    let mut jwk_consensus_network_handle = None;
    let mut mempool_network_handles = vec![];
    let mut peer_monitoring_service_network_handles = vec![];
    let mut storage_service_network_handles = vec![];
    for network_config in network_configs.into_iter() {
        // 每条网络使用独立 runtime，使网络 IO、反序列化和应用投递的背压彼此隔离。
        let runtime = create_network_runtime(&network_config);

        // 在 runtime 上下文中创建 builder，确保内部 tokio 资源绑定到对应网络 runtime。
        let _enter = runtime.enter();

        // builder 持有网络角色、链 ID、peer metadata 和 event subscription service，
        // 后续 add_client_and_service 会把应用协议挂到该网络。
        let mut network_builder = NetworkBuilder::create(
            chain_id,
            node_config.base.role,
            &network_config,
            TimeService::real(),
            Some(event_subscription_service),
            peers_and_metadata.clone(),
            node_type,
            &node_config.base,
        );

        // consensus、DKG 和 JWK consensus 只允许注册在 validator network 上。
        let network_id = network_config.network_id;
        if network_id.is_validator_network() {
            // validator 节点最多只能有一个共识网络 handle，否则共识消息来源无法唯一归因。
            if consensus_network_handle.is_some() {
                panic!("There can be at most one validator network!");
            } else {
                let network_handle = register_client_and_service_with_network(
                    &mut network_builder,
                    network_id,
                    &network_config,
                    consensus_network_configuration(node_config),
                    true,
                );
                consensus_network_handle = Some(network_handle);
            }

            if dkg_network_handle.is_some() {
                panic!("There can be at most one validator network!");
            } else {
                let network_handle = register_client_and_service_with_network(
                    &mut network_builder,
                    network_id,
                    &network_config,
                    dkg_network_configuration(node_config),
                    true,
                );
                dkg_network_handle = Some(network_handle);
            }

            if jwk_consensus_network_handle.is_some() {
                panic!("There can be at most one validator network!");
            } else {
                let network_handle = register_client_and_service_with_network(
                    &mut network_builder,
                    network_id,
                    &network_config,
                    jwk_consensus_network_configuration(node_config),
                    true,
                );
                jwk_consensus_network_handle = Some(network_handle);
            }
        }

        // consensus observer/publisher 开启时会在当前网络注册。它不是 validator-only，
        // 因为 fullnode 也可以观察或发布共识数据。
        if node_config
            .consensus_observer
            .is_observer_or_publisher_enabled()
        {
            // 为当前网络创建 observer handle，稍后统一合并成跨网络接口。
            let network_handle = register_client_and_service_with_network(
                &mut network_builder,
                network_id,
                &network_config,
                consensus_observer_network_configuration(node_config),
                false,
            );

            // observer 可能注册到多条网络，因此这里收集为列表。
            if let Some(consensus_observer_network_handles) =
                &mut consensus_observer_network_handles
            {
                consensus_observer_network_handles.push(network_handle);
            } else {
                consensus_observer_network_handles = Some(vec![network_handle]);
            }
        }

        // mempool 在每条网络上都注册 direct-send，用于 validator、VFN 或 PFN 之间传播交易。
        let mempool_network_handle = register_client_and_service_with_network(
            &mut network_builder,
            network_id,
            &network_config,
            mempool_network_configuration(node_config),
            true,
        );
        mempool_network_handles.push(mempool_network_handle);

        // peer monitoring 在每条网络上注册 RPC，用于健康检查和 peer 质量反馈。
        let peer_monitoring_service_network_handle = register_client_and_service_with_network(
            &mut network_builder,
            network_id,
            &network_config,
            peer_monitoring_network_configuration(node_config),
            true,
        );
        peer_monitoring_service_network_handles.push(peer_monitoring_service_network_handle);

        // storage service 在每条网络上注册 RPC，供 state sync 和 data client 拉取数据。
        let storage_service_network_handle = register_client_and_service_with_network(
            &mut network_builder,
            network_id,
            &network_config,
            storage_service_network_configuration(node_config),
            true,
        );
        storage_service_network_handles.push(storage_service_network_handle);

        // build 会完成 transport、协议和应用通道装配；start 后网络任务开始运行。
        network_builder.build(runtime.handle().clone());
        network_builder.start();
        network_runtimes.push(runtime);
        debug!(
            "Network built for the network context: {}",
            network_builder.network_context()
        );
    }

    // 将按网络收集的 handle 合并为应用视角的跨网络接口。
    let (
        consensus_interfaces,
        consensus_observer_interfaces,
        dkg_interfaces,
        jwk_consensus_interfaces,
        mempool_interfaces,
        peer_monitoring_service_interfaces,
        storage_service_interfaces,
    ) = transform_network_handles_into_interfaces(
        node_config,
        consensus_network_handle,
        consensus_observer_network_handles,
        dkg_network_handle,
        jwk_consensus_network_handle,
        mempool_network_handles,
        peer_monitoring_service_network_handles,
        storage_service_network_handles,
        peers_and_metadata.clone(),
    );

    (
        network_runtimes,
        consensus_interfaces,
        consensus_observer_interfaces,
        dkg_interfaces,
        jwk_consensus_interfaces,
        mempool_interfaces,
        peer_monitoring_service_interfaces,
        storage_service_interfaces,
    )
}

/// 为单条网络创建 runtime。
///
/// runtime 线程名包含 network id 前缀，便于日志和 profiler 区分不同网络。线程数由网络
/// 配置控制，drop runtime 会停止该网络上的所有 IO 和应用投递任务。
fn create_network_runtime(network_config: &NetworkConfig) -> Runtime {
    let network_id = network_config.network_id;
    debug!("Creating runtime for network ID: {}", network_id);

    // 用 network id 前缀命名线程，方便排查多网络节点上的阻塞来源。
    let thread_name = format!(
        "network-{}",
        network_id.as_str().chars().take(3).collect::<String>()
    );
    aptos_runtimes::spawn_named_runtime(thread_name, network_config.runtime_threads)
}

/// 在当前 network builder 上注册一个应用的 client 和 service。
///
/// 返回值仍按单条网络组织；调用方稍后会把多条网络的 sender/events 合并。参数
/// `allow_out_of_order_delivery` 只影响网络层投递给应用的反序列化并发顺序，不改变
/// 应用协议自身对消息顺序的校验责任。
fn register_client_and_service_with_network<
    T: Serialize + for<'de> Deserialize<'de> + Send + Sync + 'static,
>(
    network_builder: &mut NetworkBuilder,
    network_id: NetworkId,
    network_config: &NetworkConfig,
    application_config: NetworkApplicationConfig,
    allow_out_of_order_delivery: bool,
) -> ApplicationNetworkHandle<T> {
    let (network_sender, network_events) = network_builder.add_client_and_service(
        &application_config,
        network_config.max_parallel_deserialization_tasks,
        allow_out_of_order_delivery,
    );
    ApplicationNetworkHandle {
        network_id,
        network_sender,
        network_events,
    }
}

/// 把按网络收集的 handle 转换为应用可直接持有的接口。
///
/// validator-only 应用如果没有对应网络会返回 `None`；mempool、peer monitoring 和
/// storage service 必须至少有 fullnode 或 validator 网络，因此返回非可选接口。
fn transform_network_handles_into_interfaces(
    node_config: &NodeConfig,
    consensus_network_handle: Option<ApplicationNetworkHandle<ConsensusMsg>>,
    consensus_observer_network_handles: Option<
        Vec<ApplicationNetworkHandle<ConsensusObserverMessage>>,
    >,
    dkg_network_handle: Option<ApplicationNetworkHandle<DKGMessage>>,
    jwk_consensus_network_handle: Option<ApplicationNetworkHandle<JWKConsensusMsg>>,
    mempool_network_handles: Vec<ApplicationNetworkHandle<MempoolSyncMsg>>,
    peer_monitoring_service_network_handles: Vec<
        ApplicationNetworkHandle<PeerMonitoringServiceMessage>,
    >,
    storage_service_network_handles: Vec<ApplicationNetworkHandle<StorageServiceMessage>>,
    peers_and_metadata: Arc<PeersAndMetadata>,
) -> (
    Option<ApplicationNetworkInterfaces<ConsensusMsg>>,
    Option<ApplicationNetworkInterfaces<ConsensusObserverMessage>>,
    Option<ApplicationNetworkInterfaces<DKGMessage>>,
    Option<ApplicationNetworkInterfaces<JWKConsensusMsg>>,
    ApplicationNetworkInterfaces<MempoolSyncMsg>,
    ApplicationNetworkInterfaces<PeerMonitoringServiceMessage>,
    ApplicationNetworkInterfaces<StorageServiceMessage>,
) {
    let consensus_interfaces = consensus_network_handle.map(|consensus_network_handle| {
        create_network_interfaces(
            vec![consensus_network_handle],
            consensus_network_configuration(node_config),
            peers_and_metadata.clone(),
        )
    });

    let consensus_observer_interfaces =
        consensus_observer_network_handles.map(|consensus_observer_network_handles| {
            create_network_interfaces(
                consensus_observer_network_handles,
                consensus_observer_network_configuration(node_config),
                peers_and_metadata.clone(),
            )
        });

    let dkg_interfaces = dkg_network_handle.map(|handle| {
        create_network_interfaces(
            vec![handle],
            dkg_network_configuration(node_config),
            peers_and_metadata.clone(),
        )
    });

    let jwk_consensus_interfaces = jwk_consensus_network_handle.map(|handle| {
        create_network_interfaces(
            vec![handle],
            jwk_consensus_network_configuration(node_config),
            peers_and_metadata.clone(),
        )
    });

    let mempool_interfaces = create_network_interfaces(
        mempool_network_handles,
        mempool_network_configuration(node_config),
        peers_and_metadata.clone(),
    );

    let peer_monitoring_service_interfaces = create_network_interfaces(
        peer_monitoring_service_network_handles,
        peer_monitoring_network_configuration(node_config),
        peers_and_metadata.clone(),
    );

    let storage_service_interfaces = create_network_interfaces(
        storage_service_network_handles,
        storage_service_network_configuration(node_config),
        peers_and_metadata.clone(),
    );

    (
        consensus_interfaces,
        consensus_observer_interfaces,
        dkg_interfaces,
        jwk_consensus_interfaces,
        mempool_interfaces,
        peer_monitoring_service_interfaces,
        storage_service_interfaces,
    )
}

/// 使用多个网络 handle 创建单个应用的跨网络接口。
///
/// sender map 按 `NetworkId` 分发主动请求，events map 按 `NetworkId` 汇聚入站消息。
/// `peers_and_metadata` 作为共享 peer 视图注入 `NetworkClient`，让上层应用在发送前可
/// 根据连接状态和 peer metadata 做路由决策。
fn create_network_interfaces<
    T: Serialize + for<'de> Deserialize<'de> + Send + Sync + Clone + 'static,
>(
    network_handles: Vec<ApplicationNetworkHandle<T>>,
    network_application_config: NetworkApplicationConfig,
    peers_and_metadata: Arc<PeersAndMetadata>,
) -> ApplicationNetworkInterfaces<T> {
    // 收集每条网络的 sender 和 event stream，保留 network id 以便上层感知来源网络。
    let mut network_senders = HashMap::new();
    let mut network_and_events = HashMap::new();
    for network_handle in network_handles {
        let network_id = network_handle.network_id;
        network_senders.insert(network_id, network_handle.network_sender);
        network_and_events.insert(network_id, network_handle.network_events);
    }

    // client 负责主动发送 direct-send/RPC，并根据协议偏好和 peer metadata 选择网络。
    let network_client_config = network_application_config.network_client_config;
    let network_client = NetworkClient::new(
        network_client_config.direct_send_protocols_and_preferences,
        network_client_config.rpc_protocols_and_preferences,
        network_senders,
        peers_and_metadata,
    );

    // service events 汇聚入站消息，应用消费时仍能看到消息来自哪条网络。
    let network_service_events = NetworkServiceEvents::new(network_and_events);

    // 返回成对接口，确保应用同时具备发送和接收能力。
    ApplicationNetworkInterfaces {
        network_client,
        network_service_events,
    }
}
