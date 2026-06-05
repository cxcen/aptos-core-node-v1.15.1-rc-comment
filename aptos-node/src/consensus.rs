// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{network::ApplicationNetworkInterfaces, services};
use aptos_admin_service::AdminService;
use aptos_channels::aptos_channel::Receiver;
use aptos_config::config::NodeConfig;
use aptos_consensus::{
    consensus_observer::{
        network::{
            network_events::ConsensusObserverNetworkEvents,
            network_handler::{
                ConsensusObserverNetworkHandler, ConsensusObserverNetworkMessage,
                ConsensusPublisherNetworkMessage,
            },
            observer_client::ConsensusObserverClient,
            observer_message::ConsensusObserverMessage,
        },
        publisher::consensus_publisher::ConsensusPublisher,
    },
    consensus_provider::start_consensus_observer,
    network_interface::ConsensusMsg,
};
use aptos_consensus_notifications::ConsensusNotifier;
use aptos_dkg_runtime::{start_dkg_runtime, DKGMessage};
use aptos_event_notifications::{
    DbBackedOnChainConfig, EventNotificationListener, ReconfigNotificationListener,
};
use aptos_jwk_consensus::{start_jwk_consensus_runtime, types::JWKConsensusMsg};
use aptos_mempool::QuorumStoreRequest;
use aptos_network::application::interface::{NetworkClient, NetworkServiceEvents};
use aptos_storage_interface::DbReaderWriter;
use aptos_validator_transaction_pool::VTxnPoolState;
use futures::channel::mpsc::Sender;
use std::sync::Arc;
use tokio::runtime::Runtime;

/// 在 validator 路径创建并启动 consensus runtime。
///
/// `consensus_network_interfaces` 为 `None` 时说明当前节点没有注册 consensus 网络应用，
/// 通常是 fullnode 或禁用共识的配置，此时不启动 runtime。启动成功后会把 consensus DB
/// 和 Quorum Store DB 注入 AdminService，便于管理接口读取共识内部状态。
pub fn create_consensus_runtime(
    node_config: &NodeConfig,
    db_rw: DbReaderWriter,
    consensus_reconfig_subscription: Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
    consensus_network_interfaces: Option<ApplicationNetworkInterfaces<ConsensusMsg>>,
    consensus_notifier: ConsensusNotifier,
    consensus_to_mempool_sender: Sender<QuorumStoreRequest>,
    vtxn_pool: VTxnPoolState,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    admin_service: &mut AdminService,
) -> Option<Runtime> {
    consensus_network_interfaces.map(|consensus_network_interfaces| {
        let (consensus_runtime, consensus_db, quorum_store_db) = services::start_consensus_runtime(
            node_config,
            db_rw.clone(),
            consensus_reconfig_subscription,
            consensus_network_interfaces,
            consensus_notifier.clone(),
            consensus_to_mempool_sender.clone(),
            vtxn_pool,
            consensus_publisher.clone(),
        );
        admin_service.set_consensus_dbs(consensus_db, quorum_store_db);

        consensus_runtime
    })
}

/// 创建 DKG runtime，并返回与 consensus 共享的 validator transaction pool。
///
/// DKG 只在拥有 validator network 接口时启动。它同时消费 reconfiguration 事件和 DKG
/// start 事件，生成的 validator transaction 不直接提交，而是写入 `VTxnPoolState` 供
/// consensus payload 路径拉取。
pub fn create_dkg_runtime(
    node_config: &mut NodeConfig,
    dkg_subscriptions: Option<(
        ReconfigNotificationListener<DbBackedOnChainConfig>,
        EventNotificationListener,
    )>,
    dkg_network_interfaces: Option<ApplicationNetworkInterfaces<DKGMessage>>,
) -> (VTxnPoolState, Option<Runtime>) {
    let vtxn_pool = VTxnPoolState::default();
    let dkg_runtime = match dkg_network_interfaces {
        Some(interfaces) => {
            let ApplicationNetworkInterfaces {
                network_client,
                network_service_events,
            } = interfaces;
            let (reconfig_events, dkg_start_events) = dkg_subscriptions
                .expect("DKG needs to listen to NewEpochEvents events and DKGStartEvents");
            let my_addr = node_config.validator_network.as_ref().unwrap().peer_id();
            let rb_config = node_config.consensus.rand_rb_config.clone();
            let dkg_runtime = start_dkg_runtime(
                my_addr,
                &node_config.consensus.safety_rules,
                network_client,
                network_service_events,
                reconfig_events,
                dkg_start_events,
                vtxn_pool.clone(),
                rb_config,
                node_config.randomness_override_seq_num,
                node_config.chunky_dkg_override_seq_num,
            );
            Some(dkg_runtime)
        },
        _ => None,
    };

    (vtxn_pool, dkg_runtime)
}

/// 创建 JWK consensus runtime。
///
/// JWK consensus 与 DKG 一样只在 validator 路径启动，监听 reconfiguration 和链上 JWK
/// 更新事件，并把 keyless/JWK 相关 validator transaction 写入共享的 `VTxnPoolState`。
pub fn create_jwk_consensus_runtime(
    node_config: &mut NodeConfig,
    jwk_consensus_subscriptions: Option<(
        ReconfigNotificationListener<DbBackedOnChainConfig>,
        EventNotificationListener,
    )>,
    jwk_consensus_network_interfaces: Option<ApplicationNetworkInterfaces<JWKConsensusMsg>>,
    vtxn_pool: &VTxnPoolState,
) -> Option<Runtime> {
    match jwk_consensus_network_interfaces {
        Some(interfaces) => {
            let ApplicationNetworkInterfaces {
                network_client,
                network_service_events,
            } = interfaces;
            let (reconfig_events, onchain_jwk_updated_events) = jwk_consensus_subscriptions.expect(
                "JWK consensus needs to listen to NewEpochEvents and OnChainJWKMapUpdated events.",
            );
            let my_addr = node_config.validator_network.as_ref().unwrap().peer_id();
            let jwk_consensus_runtime = start_jwk_consensus_runtime(
                my_addr,
                &node_config.consensus.safety_rules,
                network_client,
                network_service_events,
                reconfig_events,
                onchain_jwk_updated_events,
                vtxn_pool.clone(),
            );
            Some(jwk_consensus_runtime)
        },
        _ => None,
    }
}

/// 按配置创建 consensus observer 和 publisher。
///
/// observer 用于 fullnode 跟随 validator consensus 数据，publisher 用于 validator 对外
/// 发布 observer 所需消息。二者共享 consensus observer 网络应用，但分别由独立 runtime
/// 或任务持有，关闭其中一个不应隐式代表另一个已启用。
pub fn create_consensus_observer_and_publisher(
    node_config: &NodeConfig,
    consensus_observer_interfaces: Option<ApplicationNetworkInterfaces<ConsensusObserverMessage>>,
    consensus_notifier: ConsensusNotifier,
    consensus_to_mempool_sender: Sender<QuorumStoreRequest>,
    db_rw: DbReaderWriter,
    consensus_observer_reconfig_subscription: Option<
        ReconfigNotificationListener<DbBackedOnChainConfig>,
    >,
) -> (
    Option<Runtime>,
    Option<Runtime>,
    Option<Arc<ConsensusPublisher>>,
) {
    // observer 和 publisher 都未启用时，不需要占用网络接口或 runtime。
    if !node_config
        .consensus_observer
        .is_observer_or_publisher_enabled()
    {
        return (None, None, None);
    }

    // 启用任一功能时必须已经由 network builder 注册 consensus observer 应用接口。
    let consensus_observer_interfaces = consensus_observer_interfaces
        .expect("Consensus observer is enabled, but the network interfaces are missing!");
    let consensus_observer_client = consensus_observer_interfaces.network_client;
    let consensus_observer_events = consensus_observer_interfaces.network_service_events;

    // network handler 负责把入站网络消息拆分成 observer 消费流和 publisher 消费流。
    let consensus_observer_client =
        Arc::new(ConsensusObserverClient::new(consensus_observer_client));
    let (
        consensus_observer_runtime,
        consensus_observer_message_receiver,
        consensus_publisher_message_receiver,
    ) = create_observer_network_handler(node_config, consensus_observer_events);

    // publisher 需要先创建，这样 observer 启动时可以拿到可选 publisher 句柄用于本地转发。
    let (consensus_publisher_runtime, consensus_publisher) = create_consensus_publisher(
        node_config,
        consensus_observer_client.clone(),
        consensus_publisher_message_receiver,
    );

    // observer 依赖 state sync notifier、mempool sender 和 DB，用于把观察到的共识数据
    // 转成执行/同步路径可以消费的通知。
    create_consensus_observer(
        node_config,
        &consensus_observer_runtime,
        consensus_observer_client,
        consensus_observer_message_receiver,
        consensus_publisher.clone(),
        consensus_notifier,
        consensus_to_mempool_sender,
        db_rw,
        consensus_observer_reconfig_subscription,
    );

    (
        Some(consensus_observer_runtime),
        consensus_publisher_runtime,
        consensus_publisher,
    )
}

/// 在 observer 模式下启动 consensus observer 任务。
///
/// observer 不参与 validator 投票安全性，它通过 observer 网络接收数据，并通过 state sync
/// notifier 与 mempool sender 接入本地同步和交易池流程。
fn create_consensus_observer(
    node_config: &NodeConfig,
    consensus_observer_runtime: &Runtime,
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    consensus_observer_message_receiver: Receiver<(), ConsensusObserverNetworkMessage>,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
    state_sync_notifier: ConsensusNotifier,
    consensus_to_mempool_sender: Sender<QuorumStoreRequest>,
    db_rw: DbReaderWriter,
    observer_reconfig_subscription: Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
) {
    // 只启用 publisher 时不应启动 observer 任务。
    if !node_config.consensus_observer.observer_enabled {
        return;
    }

    // `start_consensus_observer` 在传入 runtime 上 spawn 后台任务；runtime 的生命周期由
    // 外层 `AptosHandle` 持有。
    start_consensus_observer(
        node_config,
        consensus_observer_runtime,
        consensus_observer_client,
        consensus_observer_message_receiver,
        consensus_publisher,
        Arc::new(state_sync_notifier),
        consensus_to_mempool_sender,
        db_rw,
        observer_reconfig_subscription,
    );
}

/// 创建 consensus publisher 及其 runtime。
///
/// publisher 持有 outbound receiver 和网络客户端，把 validator consensus 产生的 observer
/// 消息发布给订阅方。返回的 `Arc<ConsensusPublisher>` 可传给 consensus runtime 使用；
/// 返回的 runtime 必须由外层持有以保持发布任务存活。
fn create_consensus_publisher(
    node_config: &NodeConfig,
    consensus_observer_client: Arc<
        ConsensusObserverClient<NetworkClient<ConsensusObserverMessage>>,
    >,
    publisher_message_receiver: Receiver<(), ConsensusPublisherNetworkMessage>,
) -> (Option<Runtime>, Option<Arc<ConsensusPublisher>>) {
    // 只启用 observer 时不需要 publisher runtime。
    if !node_config.consensus_observer.publisher_enabled {
        return (None, None);
    }

    // publisher 使用独立 runtime，避免发布路径阻塞 observer 网络 handler。
    let runtime = aptos_runtimes::spawn_named_runtime("publisher".into(), None);

    // publisher 内部返回 outbound receiver，供其异步任务消费待发送消息。
    let (consensus_publisher, outbound_message_receiver) =
        ConsensusPublisher::new(node_config.consensus_observer, consensus_observer_client);

    // 任务同时消费本地 outbound 消息和来自网络 handler 的 publisher 相关入站消息。
    runtime.spawn(
        consensus_publisher
            .clone()
            .start(outbound_message_receiver, publisher_message_receiver),
    );

    // `Arc` 句柄交给 consensus runtime，runtime 交给 `AptosHandle` 保活。
    (Some(runtime), Some(Arc::new(consensus_publisher)))
}

/// 创建 consensus observer 网络 handler。
///
/// handler 独占 `NetworkServiceEvents`，把原始网络事件转换为 observer 与 publisher 各自的
/// 内部消息通道。返回的两个 receiver 分别交给 observer 和 publisher，runtime 则负责
/// 驱动网络 handler 的事件循环。
fn create_observer_network_handler(
    node_config: &NodeConfig,
    consensus_observer_events: NetworkServiceEvents<ConsensusObserverMessage>,
) -> (
    Runtime,
    Receiver<(), ConsensusObserverNetworkMessage>,
    Receiver<(), ConsensusPublisherNetworkMessage>,
) {
    // observer 网络 handler 使用独立 runtime，隔离网络解码和内部消息分发。
    let consensus_observer_runtime = aptos_runtimes::spawn_named_runtime("observer".into(), None);

    // 先把 framework 层的网络事件包装为 observer 子系统理解的事件类型。
    let consensus_observer_events = ConsensusObserverNetworkEvents::new(consensus_observer_events);

    // handler 构造时创建 observer/publisher 两条内部接收队列。
    let (
        consensus_observer_network_handler,
        consensus_observer_message_receiver,
        consensus_publisher_message_receiver,
    ) = ConsensusObserverNetworkHandler::new(
        node_config.consensus_observer,
        consensus_observer_events,
    );

    // spawn 后任务由 runtime 保活；receiver 关闭会让下游组件停止消费，但不改变这里的
    // 网络协议注册状态。
    consensus_observer_runtime.spawn(consensus_observer_network_handler.start());

    (
        consensus_observer_runtime,
        consensus_observer_message_receiver,
        consensus_publisher_message_receiver,
    )
}
