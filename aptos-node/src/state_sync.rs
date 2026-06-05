// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::network::ApplicationNetworkInterfaces;
use aptos_config::config::{NodeConfig, StateSyncConfig};
use aptos_consensus_notifications::ConsensusNotifier;
use aptos_data_client::{client::AptosDataClient, poller};
use aptos_data_streaming_service::{
    streaming_client::{new_streaming_service_client_listener_pair, StreamingServiceClient},
    streaming_service::DataStreamingService,
};
use aptos_event_notifications::{
    DbBackedOnChainConfig, EventNotificationListener, EventSubscriptionService,
    ReconfigNotificationListener,
};
use aptos_executor::chunk_executor::ChunkExecutor;
use aptos_infallible::RwLock;
use aptos_mempool_notifications::MempoolNotificationListener;
use aptos_network::application::{
    interface::{NetworkClient, NetworkClientInterface, NetworkServiceEvents},
    storage::PeersAndMetadata,
};
use aptos_state_sync_driver::{
    driver_factory::{DriverFactory, StateSyncRuntime},
    metadata_storage::PersistentMetadataStorage,
};
use aptos_storage_interface::{DbReader, DbReaderWriter};
use aptos_storage_service_client::StorageServiceClient;
use aptos_storage_service_notifications::StorageServiceNotificationListener;
use aptos_storage_service_server::{
    network::StorageServiceNetworkEvents, storage::StorageReader, StorageServiceServer,
};
use aptos_storage_service_types::StorageServiceMessage;
use aptos_time_service::TimeService;
use aptos_types::waypoint::Waypoint;
use aptos_vm::aptos_vm::AptosVMBlockExecutor;
use std::sync::Arc;
use tokio::runtime::Handle;

/// 创建事件订阅服务，并为需要感知链上配置变化的组件分配 listener。
///
/// `EventSubscriptionService` 背后持有可替换的 `DbReaderWriter`，state sync 提交新版本后
/// 会通过它把 reconfiguration 和特定链上事件分发给 mempool、consensus、observer、
/// DKG 和 JWK consensus。每个 listener 都是组件专属消费端，避免一个组件消费事件后
/// 影响其他组件。
pub fn create_event_subscription_service(
    node_config: &NodeConfig,
    db_rw: &DbReaderWriter,
) -> (
    EventSubscriptionService,
    ReconfigNotificationListener<DbBackedOnChainConfig>,
    Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
    Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
    Option<(
        ReconfigNotificationListener<DbBackedOnChainConfig>,
        EventNotificationListener,
    )>, // DKG 使用的 `(reconfig_events, dkg_start_events)`。
    Option<(
        ReconfigNotificationListener<DbBackedOnChainConfig>,
        EventNotificationListener,
    )>, // JWK consensus 使用的 `(reconfig_events, jwk_updated_events)`。
) {
    // 事件订阅服务共享 DB 句柄，用于在提交版本推进后读取链上配置和事件。
    let mut event_subscription_service =
        EventSubscriptionService::new(Arc::new(RwLock::new(db_rw.clone())));

    // mempool 必须感知 reconfiguration，以便刷新交易校验器和广播策略。
    let mempool_reconfig_subscription = event_subscription_service
        .subscribe_to_reconfigurations()
        .expect("Mempool must subscribe to reconfigurations");

    // consensus observer 只有在启用 observer 模式时才需要跟随 epoch/config 变化。
    let consensus_observer_reconfig_subscription =
        if node_config.consensus_observer.observer_enabled {
            Some(
                event_subscription_service
                    .subscribe_to_reconfigurations()
                    .expect("Consensus observer must subscribe to reconfigurations"),
            )
        } else {
            None
        };

    // 只有 validator 运行 consensus；fullnode 不创建 consensus reconfig listener。
    let consensus_reconfig_subscription = if node_config.base.role.is_validator() {
        Some(
            event_subscription_service
                .subscribe_to_reconfigurations()
                .expect("Consensus must subscribe to reconfigurations"),
        )
    } else {
        None
    };

    // DKG 需要同时接收 reconfiguration 和 DKG start 事件；二者共同决定 epoch 内密钥
    // 生成任务何时启动和何时结束。
    let dkg_subscriptions = if node_config.base.role.is_validator() {
        let reconfig_events = event_subscription_service
            .subscribe_to_reconfigurations()
            .expect("DKG must subscribe to reconfigurations");
        let dkg_start_events = event_subscription_service
            .subscribe_to_events(vec![], vec![
                "0x1::dkg::DKGStartEvent".to_string(),
                "0x1::chunky_dkg::ChunkyDKGStartEvent".to_string(),
            ])
            .expect("Consensus must subscribe to DKG events");
        Some((reconfig_events, dkg_start_events))
    } else {
        None
    };

    // JWK consensus 需要 reconfiguration 和 ObservedJWKsUpdated 事件，前者切换 epoch，
    // 后者触发 keyless/JWK 相关共识输入更新。
    let jwk_consensus_subscriptions = if node_config.base.role.is_validator() {
        let reconfig_events = event_subscription_service
            .subscribe_to_reconfigurations()
            .expect("JWK consensus must subscribe to reconfigurations");
        let jwk_updated_events = event_subscription_service
            .subscribe_to_events(vec![], vec!["0x1::jwks::ObservedJWKsUpdated".to_string()])
            .expect("JWK consensus must subscribe to DKG events");
        Some((reconfig_events, jwk_updated_events))
    } else {
        None
    };

    (
        event_subscription_service,
        mempool_reconfig_subscription,
        consensus_observer_reconfig_subscription,
        consensus_reconfig_subscription,
        dkg_subscriptions,
        jwk_consensus_subscriptions,
    )
}

/// 启动 state sync 相关 runtime，并返回跨组件 notification 端点。
///
/// state sync 共享一个 runtime 承载 data client、data streaming service、storage service
/// server 和 driver。driver 持有 `ChunkExecutor` 提交同步数据，并通过返回的 listener
/// 或 notifier 与 mempool、consensus 和 storage service 交接提交进度。
pub fn start_state_sync_and_get_notification_handles(
    node_config: &NodeConfig,
    storage_network_interfaces: ApplicationNetworkInterfaces<StorageServiceMessage>,
    waypoint: Waypoint,
    event_subscription_service: EventSubscriptionService,
    db_rw: DbReaderWriter,
) -> anyhow::Result<(
    AptosDataClient,
    StateSyncRuntime,
    MempoolNotificationListener,
    ConsensusNotifier,
)> {
    // state sync 子系统共享一个 runtime，避免每个取数/流式/提交组件单独创建线程池。
    let state_sync_config = node_config.state_sync;
    let runtime = aptos_runtimes::spawn_named_runtime(
        "state-sync".into(),
        state_sync_config.num_runtime_threads,
    );
    let handle = runtime.handle().clone();

    // storage service 网络接口同时供本地 data client 主动取数和本地 server 接收入站 RPC。
    let network_client = storage_network_interfaces.network_client;
    let network_service_events = storage_network_interfaces.network_service_events;

    // data client 负责选择 peer、发送 storage service 请求并维护数据摘要。
    let peers_and_metadata = network_client.get_peers_and_metadata();
    let aptos_data_client =
        setup_aptos_data_client(node_config, network_client, db_rw.reader.clone(), &handle)?;

    // streaming service 在 data client 之上提供连续数据流，driver 通过 client 端拉取 chunk。
    let streaming_service_client =
        setup_data_streaming_service(state_sync_config, aptos_data_client.clone(), &handle)?;

    // chunk executor 负责把同步到的 transaction/output chunk 执行并提交到 DB；
    // metadata storage 记录 state sync driver 自己的恢复进度。
    let chunk_executor = Arc::new(ChunkExecutor::<AptosVMBlockExecutor>::new(db_rw.clone()));
    let metadata_storage = PersistentMetadataStorage::new(&node_config.storage.dir());

    // 创建跨组件通知通道：state sync 提交新版本后通知 mempool 清理交易，向 consensus
    // 回复同步请求，并通知 storage service 刷新可服务范围。
    let (mempool_notifier, mempool_listener) =
        aptos_mempool_notifications::new_mempool_notifier_listener_pair(
            state_sync_config
                .state_sync_driver
                .max_pending_mempool_notifications,
        );
    let (consensus_notifier, consensus_listener) =
        aptos_consensus_notifications::new_consensus_notifier_listener_pair(
            state_sync_config
                .state_sync_driver
                .commit_notification_timeout_ms,
        );
    let (storage_service_notifier, storage_service_listener) =
        aptos_storage_service_notifications::new_storage_service_notifier_listener_pair();

    // 先启动 storage service server，使本节点可以响应其他 peer 的取数请求。
    setup_state_sync_storage_service(
        state_sync_config,
        peers_and_metadata,
        network_service_events,
        &db_rw,
        storage_service_listener,
        &handle,
    )?;

    // 创建并启动 driver。driver 会消费 consensus listener、event subscription 和 streaming
    // client，并在必要时通过 chunk executor 推进本地存储版本。
    let state_sync = DriverFactory::create_and_spawn_driver(
        Some(handle),
        node_config,
        waypoint,
        db_rw,
        chunk_executor,
        mempool_notifier,
        storage_service_notifier,
        metadata_storage,
        consensus_listener,
        event_subscription_service,
        aptos_data_client.clone(),
        streaming_service_client,
        TimeService::real(),
    );

    // 用 runtime 和 driver handle 包装成 `StateSyncRuntime`，外层可等待初始化完成。
    let state_sync_runtime = StateSyncRuntime::new(runtime, state_sync);

    Ok((
        aptos_data_client,
        state_sync_runtime,
        mempool_listener,
        consensus_notifier,
    ))
}

/// 在共享 state sync runtime 上启动 data streaming service。
///
/// 返回的 client 是 driver 请求数据流的入口；listener 被 service 任务持有。若 runtime
/// 被 drop，已有流会终止，driver 需要通过错误路径重新决策。
fn setup_data_streaming_service(
    state_sync_config: StateSyncConfig,
    aptos_data_client: AptosDataClient,
    handle: &Handle,
) -> anyhow::Result<StreamingServiceClient> {
    // 创建 client/listener 对：driver 持有 client，service 任务持有 listener。
    let (streaming_service_client, streaming_service_listener) =
        new_streaming_service_client_listener_pair();
    let data_streaming_service = DataStreamingService::new(
        state_sync_config.aptos_data_client,
        state_sync_config.data_streaming_service,
        aptos_data_client,
        streaming_service_listener,
        TimeService::real(),
    );

    // service 在共享 runtime 上运行，内部根据 data client 响应推进各个 stream。
    handle.spawn(data_streaming_service.start_service());

    Ok(streaming_service_client)
}

/// 在共享 state sync runtime 上启动 Aptos data client 和数据摘要 poller。
///
/// data client 封装 storage service client、peer metadata 和本地 storage reader。poller
/// 周期性拉取/刷新 peer 数据摘要，供 streaming service 选择可用数据源。
fn setup_aptos_data_client(
    node_config: &NodeConfig,
    network_client: NetworkClient<StorageServiceMessage>,
    storage: Arc<dyn DbReader>,
    handle: &Handle,
) -> anyhow::Result<AptosDataClient> {
    // storage service client 通过网络 RPC 向 peer 请求 ledger/state 数据。
    let storage_service_client = StorageServiceClient::new(network_client);

    // 创建 data client 后立即启动 poller；poller 生命周期由 state sync runtime 约束。
    let (aptos_data_client, data_summary_poller) = AptosDataClient::new(
        node_config.state_sync.aptos_data_client,
        node_config.base.clone(),
        TimeService::real(),
        storage,
        storage_service_client,
        Some(handle.clone()),
    );
    handle.spawn(poller::start_poller(data_summary_poller));

    Ok(aptos_data_client)
}

/// 在共享 state sync runtime 上启动本地 storage service server。
///
/// server 消费 storage service 网络事件，读取本地 DB，并通过 notification listener 感知
/// 新提交版本。它只服务读取请求，不参与本地 chunk 提交。
fn setup_state_sync_storage_service(
    config: StateSyncConfig,
    peers_and_metadata: Arc<PeersAndMetadata>,
    network_service_events: NetworkServiceEvents<StorageServiceMessage>,
    db_rw: &DbReaderWriter,
    storage_service_listener: StorageServiceNotificationListener,
    handle: &Handle,
) -> anyhow::Result<()> {
    // `StorageReader` 包装 DB reader 和服务配置，用于限制历史读取、压缩和响应大小。
    let storage_reader = StorageReader::new(
        config.storage_service,
        Arc::clone(&db_rw.reader),
        TimeService::real(),
    );
    let service = StorageServiceServer::new(
        config,
        handle.clone(),
        storage_reader,
        TimeService::real(),
        peers_and_metadata,
        StorageServiceNetworkEvents::new(network_service_events),
        storage_service_listener,
    );
    handle.spawn(service.start());

    Ok(())
}
