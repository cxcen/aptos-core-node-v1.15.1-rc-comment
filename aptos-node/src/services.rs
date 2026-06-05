// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{bootstrap_api, mpsc::Receiver, network::ApplicationNetworkInterfaces};
use aptos_admin_service::AdminService;
use aptos_build_info::build_information;
use aptos_config::config::NodeConfig;
use aptos_consensus::{
    consensus_observer::publisher::consensus_publisher::ConsensusPublisher,
    network_interface::ConsensusMsg, persistent_liveness_storage::StorageWriteProxy,
    quorum_store::quorum_store_db::QuorumStoreDB,
};
use aptos_consensus_notifications::ConsensusNotifier;
use aptos_db_indexer::{db_indexer::InternalIndexerDB, indexer_reader::IndexerReaders};
use aptos_event_notifications::{DbBackedOnChainConfig, ReconfigNotificationListener};
use aptos_indexer_grpc_fullnode::runtime::bootstrap as bootstrap_indexer_grpc;
use aptos_indexer_grpc_table_info::runtime::{
    bootstrap as bootstrap_indexer_table_info, bootstrap_internal_indexer_db,
};
use aptos_inspection_service::server::InspectionServiceComponents;
use aptos_logger::{debug, telemetry_log_writer::TelemetryLog, LoggerFilterUpdater};
use aptos_mempool::{
    network::MempoolSyncMsg, MempoolClientRequest, MempoolClientSender, QuorumStoreRequest,
};
use aptos_mempool_notifications::MempoolNotificationListener;
use aptos_network::application::{interface::NetworkClientInterface, storage::PeersAndMetadata};
use aptos_peer_monitoring_service_server::{
    network::PeerMonitoringServiceNetworkEvents, storage::StorageReader,
    PeerMonitoringServiceServer,
};
use aptos_peer_monitoring_service_types::PeerMonitoringServiceMessage;
use aptos_storage_interface::{DbReader, DbReaderWriter};
use aptos_time_service::TimeService;
use aptos_types::{
    chain_id::ChainId, indexer::indexer_db_reader::IndexerReader, transaction::Version,
};
use aptos_validator_transaction_pool::VTxnPoolState;
use futures::channel::{mpsc, mpsc::Sender, oneshot};
use std::{sync::Arc, time::Instant};
use tokio::{runtime::Runtime, sync::watch::Receiver as WatchReceiver};

const AC_SMP_CHANNEL_BUFFER_SIZE: usize = 1_024;
const INTRA_NODE_CHANNEL_BUFFER_SIZE: usize = 1;
const DEFAULT_MAX_NUM_WORKER_THREADS: usize = 32;

/// 启动 API、内部 indexer、indexer gRPC 和交易流相关服务。
///
/// 该函数在 mempool 启动前创建 `MempoolClientSender/Receiver`。API、indexer table info
/// 和 indexer gRPC 持有 sender，用于把提交交易或订阅相关请求送入后续启动的
/// mempool；receiver 会返回给调用方并转交给 mempool runtime。返回的 runtime 需要被
/// `AptosHandle` 持有，否则对应后台任务会随 runtime drop 而停止。
pub fn bootstrap_api_and_streaming(
    node_config: &NodeConfig,
    db_rw: DbReaderWriter,
    chain_id: ChainId,
    internal_indexer_db: Option<InternalIndexerDB>,
    update_receiver: Option<WatchReceiver<(Instant, Version)>>,
    api_port_tx: Option<oneshot::Sender<u16>>,
    indexer_grpc_port_tx: Option<oneshot::Sender<u16>>,
) -> anyhow::Result<(
    Receiver<MempoolClientRequest>,
    Option<Runtime>,
    Option<Runtime>,
    Option<Runtime>,
    Option<Runtime>,
    MempoolClientSender,
)> {
    // 先创建 API/AC 到 mempool 的有界通道。buffer 较大是为了吸收短时间提交峰值；
    // 真正的交易接收、校验和拒绝语义仍由 mempool 消费端决定。
    let (mempool_client_sender, mempool_client_receiver) =
        mpsc::channel(AC_SMP_CHANNEL_BUFFER_SIZE);

    let (indexer_table_info_runtime, indexer_async_v2) = match bootstrap_indexer_table_info(
        node_config,
        chain_id,
        db_rw.clone(),
        mempool_client_sender.clone(),
    ) {
        Some((runtime, indexer_v2)) => (Some(runtime), Some(indexer_v2)),
        None => (None, None),
    };

    let (db_indexer_runtime, txn_event_reader) = match bootstrap_internal_indexer_db(
        node_config,
        db_rw.clone(),
        internal_indexer_db,
        update_receiver,
    ) {
        Some((runtime, db_indexer)) => (Some(runtime), Some(db_indexer)),
        None => (None, None),
    };

    let indexer_readers = IndexerReaders::new(indexer_async_v2, txn_event_reader);

    // 将可用的内部 indexer 组合成统一 reader。API 会共享这个 trait object，但不拥有
    // indexer 后台任务的生命周期；runtime 仍由返回值向外层传递。
    let indexer_reader: Option<Arc<dyn IndexerReader>> = indexer_readers.map(|readers| {
        let trait_object: Arc<dyn IndexerReader> = Arc::new(readers);
        trait_object
    });

    let api_runtime = if node_config.api.enabled {
        Some(bootstrap_api(
            node_config,
            chain_id,
            db_rw.reader.clone(),
            mempool_client_sender.clone(),
            indexer_reader.clone(),
            api_port_tx,
        )?)
    } else {
        None
    };

    // indexer gRPC 与 REST API 共享 DB、mempool sender 和 indexer reader，但独立持有
    // runtime。关闭其中一个 runtime 不应隐式关闭另一个服务。
    let indexer_grpc = bootstrap_indexer_grpc(
        node_config,
        chain_id,
        db_rw.reader.clone(),
        mempool_client_sender.clone(),
        indexer_reader,
        indexer_grpc_port_tx,
    );

    Ok((
        mempool_client_receiver,
        api_runtime,
        indexer_table_info_runtime,
        indexer_grpc,
        db_indexer_runtime,
        mempool_client_sender,
    ))
}

/// 启动 consensus runtime，并返回共识存储代理和 Quorum Store DB。
///
/// 调用方必须只在 validator 路径传入有效的 reconfiguration subscription。共识任务会
/// 持有网络接口、state sync notifier、mempool sender、执行存储句柄和可选 observer
/// publisher；返回的 runtime 与 DB handle 需要被外层持有以保持 epoch manager、
/// round manager 和 Quorum Store 后台任务存活。
pub fn start_consensus_runtime(
    node_config: &NodeConfig,
    db_rw: DbReaderWriter,
    consensus_reconfig_subscription: Option<ReconfigNotificationListener<DbBackedOnChainConfig>>,
    consensus_network_interfaces: ApplicationNetworkInterfaces<ConsensusMsg>,
    consensus_notifier: ConsensusNotifier,
    consensus_to_mempool_sender: Sender<QuorumStoreRequest>,
    vtxn_pool: VTxnPoolState,
    consensus_publisher: Option<Arc<ConsensusPublisher>>,
) -> (Runtime, Arc<StorageWriteProxy>, Arc<QuorumStoreDB>) {
    let instant = Instant::now();

    let reconfig_subscription = consensus_reconfig_subscription
        .expect("Consensus requires a reconfiguration subscription!");

    let num_worker_threads = if node_config.consensus.num_tokio_worker_threads == 0 {
        (num_cpus::get() / 2).clamp(1, DEFAULT_MAX_NUM_WORKER_THREADS)
    } else {
        node_config.consensus.num_tokio_worker_threads as usize
    };

    let consensus = aptos_consensus::consensus_provider::start_consensus(
        node_config,
        consensus_network_interfaces.network_client,
        consensus_network_interfaces.network_service_events,
        Arc::new(consensus_notifier),
        consensus_to_mempool_sender,
        db_rw,
        reconfig_subscription,
        vtxn_pool,
        consensus_publisher,
        num_worker_threads,
    );
    debug!("Consensus started in {} ms", instant.elapsed().as_millis());

    consensus
}

/// 创建 mempool runtime，并返回 consensus/Quorum Store 向 mempool 拉取 batch 的 sender。
///
/// 这里把 API client receiver、网络接口、state sync commit listener 和 reconfig
/// listener 一次性交给 mempool bootstrap。`INTRA_NODE_CHANNEL_BUFFER_SIZE` 为 1，
/// 让 consensus 到 mempool 的 batch 请求保持强背压：如果 mempool 没有及时消费，
/// 共识侧不会无限排队旧请求。
pub fn start_mempool_runtime_and_get_consensus_sender(
    node_config: &mut NodeConfig,
    db_rw: &DbReaderWriter,
    mempool_reconfig_subscription: ReconfigNotificationListener<DbBackedOnChainConfig>,
    network_interfaces: ApplicationNetworkInterfaces<MempoolSyncMsg>,
    mempool_listener: MempoolNotificationListener,
    mempool_client_receiver: Receiver<MempoolClientRequest>,
    peers_and_metadata: Arc<PeersAndMetadata>,
) -> (Runtime, Sender<QuorumStoreRequest>) {
    // consensus/Quorum Store 到 mempool 的内部通道只承载拉取 batch 或拒绝通知，不承载
    // API 提交交易。小 buffer 让请求方观察到 mempool 的处理能力。
    let (consensus_to_mempool_sender, consensus_to_mempool_receiver) =
        mpsc::channel(INTRA_NODE_CHANNEL_BUFFER_SIZE);

    // 启动 mempool 后，核心池状态由 mempool runtime 持有；调用方只保留用于后续装配的
    // consensus sender。
    let instant = Instant::now();
    let mempool = aptos_mempool::bootstrap(
        node_config,
        Arc::clone(&db_rw.reader),
        network_interfaces.network_client,
        network_interfaces.network_service_events,
        mempool_client_receiver,
        consensus_to_mempool_receiver,
        mempool_listener,
        mempool_reconfig_subscription,
        peers_and_metadata,
    );
    debug!("Mempool started in {} ms", instant.elapsed().as_millis());

    (mempool, consensus_to_mempool_sender)
}

/// 启动 admin service。
///
/// admin service 自行管理监听线程或 runtime，返回值必须被外层保存；drop 返回 handle
/// 会触发服务生命周期结束。
pub fn start_admin_service(node_config: &NodeConfig) -> AdminService {
    AdminService::new(node_config)
}

/// 启动 node inspection service 并返回其 runtime。
///
/// 调用方应传入字段初始为 `None` 的 `Arc<InspectionServiceComponents>`。inspection
/// 服务会先启动，但部分 endpoint 在节点其他组件装配完成前只能看到空组件；外层随后
/// 调用 `components.set(...)` 注入 live values，endpoint 才具备完整诊断能力。这个
/// 顺序允许 inspection 端口尽早可见，同时避免在网络、mempool 或 state sync 尚未创建
/// 时构造悬空引用。
pub fn start_node_inspection_service(
    node_config: &NodeConfig,
    components: Arc<InspectionServiceComponents>,
) -> Runtime {
    aptos_inspection_service::start_inspection_service(node_config.clone(), components)
}

/// 启动 peer monitoring service 并返回其 runtime。
///
/// server 侧消费网络事件并读取本地存储生成健康响应；可选 client 侧会周期性向 peer
/// 发起监控 RPC。二者共享同一个 runtime 和 `PeersAndMetadata`，因此 runtime 必须由
/// 外层持有，直到节点关闭。
pub fn start_peer_monitoring_service(
    node_config: &NodeConfig,
    network_interfaces: ApplicationNetworkInterfaces<PeerMonitoringServiceMessage>,
    db_reader: Arc<dyn DbReader>,
) -> Runtime {
    // 拆出网络 client 与 service events：client 用于主动 RPC，events 用于 server 接收请求。
    let network_client = network_interfaces.network_client;
    let network_service_events = network_interfaces.network_service_events;

    // peer monitoring 使用独立 runtime，避免监控 RPC 的阻塞或背压影响共识、mempool
    // 和 state sync 的关键任务调度。
    let peer_monitoring_service_runtime = aptos_runtimes::spawn_named_runtime(
        "peer-mon".into(),
        node_config.peer_monitoring_service.num_threads,
    );

    // server 持有 DB reader 的轻量封装，只读取健康和存储相关信息，不拥有提交路径。
    let peer_monitoring_network_events =
        PeerMonitoringServiceNetworkEvents::new(network_service_events);
    let peer_monitoring_server = PeerMonitoringServiceServer::new(
        node_config.clone(),
        peer_monitoring_service_runtime.handle().clone(),
        peer_monitoring_network_events,
        network_client.get_peers_and_metadata(),
        StorageReader::new(db_reader),
        TimeService::real(),
    );
    peer_monitoring_service_runtime.spawn(peer_monitoring_server.start());

    // client 是可选组件；关闭配置时节点仍可响应其他 peer 的监控请求。
    if node_config
        .peer_monitoring_service
        .enable_peer_monitoring_client
    {
        peer_monitoring_service_runtime.spawn(
            aptos_peer_monitoring_service_client::start_peer_monitor(
                node_config.clone(),
                network_client,
                Some(peer_monitoring_service_runtime.handle().clone()),
            ),
        );
    }

    // 返回 runtime 以延长 server/client task 生命周期。
    peer_monitoring_service_runtime
}

/// 启动 telemetry service，并把构建信息随遥测上报。
///
/// remote log receiver 和 logger filter update job 都是可选输入；service 返回 runtime
/// 后由外层持有。遥测失败不改变节点共识或执行状态，但能影响运维可观测性。
pub fn start_telemetry_service(
    node_config: &NodeConfig,
    remote_log_rx: Option<Receiver<TelemetryLog>>,
    logger_filter_update_job: Option<LoggerFilterUpdater>,
    chain_id: ChainId,
) -> Option<Runtime> {
    let build_info = build_information!();
    aptos_telemetry::service::start_telemetry_service(
        node_config.clone(),
        chain_id,
        build_info,
        remote_log_rx,
        logger_filter_update_job,
    )
}
