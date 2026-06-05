// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! shared mempool runtime 初始化时直接启动的长期协调任务。
//!
//! coordinator 负责把 API 请求、Quorum Store 请求、网络广播、reconfiguration、peer
//! 更新和 state sync commit 通知汇聚到同一个控制面。实际交易校验和插入通常交给
//! `tasks` 中的短生命周期任务执行，避免主循环在 VM 校验或存储读取上阻塞。
use super::types::MempoolClientRequest;
use crate::{
    core_mempool::{CoreMempool, TimelineState},
    counters,
    logging::{LogEntry, LogEvent, LogSchema},
    network::{BroadcastPeerPriority, MempoolSyncMsg},
    shared_mempool::{
        tasks::{self, process_committed_transactions},
        types::{
            notify_subscribers, MempoolMessageId, ScheduledBroadcast, SharedMempool,
            SharedMempoolNotification,
        },
        use_case_history::UseCaseHistory,
    },
    MempoolEventsReceiver, QuorumStoreRequest,
};
use aptos_bounded_executor::BoundedExecutor;
use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_event_notifications::ReconfigNotificationListener;
use aptos_infallible::{Mutex, RwLock};
use aptos_logger::prelude::*;
use aptos_mempool_notifications::{MempoolCommitNotification, MempoolNotificationListener};
use aptos_network::{
    application::{
        interface::{NetworkClientInterface, NetworkServiceEvents},
        storage::PeersAndMetadata,
    },
    protocols::network::Event,
};
use aptos_types::{
    on_chain_config::{OnChainConfigPayload, OnChainConfigProvider},
    transaction::SignedTransaction,
    PeerId,
};
use aptos_vm_validator::vm_validator::TransactionValidation;
use futures::{
    channel::mpsc,
    stream::{select_all, FuturesUnordered},
    FutureExt, StreamExt,
};
use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
};
use tokio::{runtime::Handle, time::interval};
use tokio_stream::wrappers::IntervalStream;

/// shared mempool 主协调循环。
///
/// 该循环同时监听本地客户端请求、Quorum Store 拉取、链上配置变化、已调度广播、
/// 网络消息和 peer metadata 更新。入站交易处理通过 `BoundedExecutor` 限制并发数，
/// 防止远端广播或本地提交峰值耗尽 runtime。`scheduled_broadcasts` 只负责到点唤醒；
/// 是否真正广播还要在执行时重新检查 peer 状态和 mempool 内容。
pub(crate) async fn coordinator<NetworkClient, TransactionValidator, ConfigProvider>(
    mut smp: SharedMempool<NetworkClient, TransactionValidator>,
    executor: Handle,
    network_service_events: NetworkServiceEvents<MempoolSyncMsg>,
    mut client_events: MempoolEventsReceiver,
    mut quorum_store_requests: mpsc::Receiver<QuorumStoreRequest>,
    mempool_listener: MempoolNotificationListener,
    mut mempool_reconfig_events: ReconfigNotificationListener<ConfigProvider>,
    peer_update_interval_ms: u64,
    peers_and_metadata: Arc<PeersAndMetadata>,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
    ConfigProvider: OnChainConfigProvider,
{
    info!(LogSchema::event_log(
        LogEntry::CoordinatorRuntime,
        LogEvent::Start
    ));

    // 网络层按 `NetworkId` 暴露多条 event stream。这里把 network id 合入事件，后续处理
    // ACK、广播和异常消息时才能把状态记到正确的 peer/network 上。
    let network_events: Vec<_> = network_service_events
        .into_network_and_events()
        .into_iter()
        .map(|(network_id, events)| events.map(move |event| (network_id, event)))
        .collect();
    let mut events = select_all(network_events).fuse();
    let mut scheduled_broadcasts = FuturesUnordered::new();
    let mut update_peers_interval =
        tokio::time::interval(Duration::from_millis(peer_update_interval_ms));

    // commit 通知由独立任务处理，避免主 select 循环在 state sync 提交通知密集时阻塞
    // 网络事件或客户端请求。
    spawn_commit_notification_handler(&smp, mempool_listener);

    // 入站交易处理会读取存储并执行 VM 校验，使用有界 executor 控制并发，避免 mempool
    // 被远端广播放大拖垮。
    let workers_available = smp.config.shared_mempool_max_concurrent_inbound_syncs;
    let bounded_executor = BoundedExecutor::new(workers_available, executor.clone());

    let initial_reconfig = mempool_reconfig_events
        .next()
        .await
        .expect("Reconfig sender dropped, unable to start mempool");
    handle_mempool_reconfig_event(
        &mut smp,
        &bounded_executor,
        initial_reconfig.on_chain_configs,
    )
    .await;

    loop {
        let _timer = counters::MAIN_LOOP.start_timer();
        ::futures::select! {
            msg = client_events.select_next_some() => {
                handle_client_request(&mut smp, &bounded_executor, msg).await;
            },
            msg = quorum_store_requests.select_next_some() => {
                tasks::process_quorum_store_request(&smp, msg);
            },
            reconfig_notification = mempool_reconfig_events.select_next_some() => {
                handle_mempool_reconfig_event(&mut smp, &bounded_executor, reconfig_notification.on_chain_configs).await;
            },
            (peer, backoff) = scheduled_broadcasts.select_next_some() => {
                tasks::execute_broadcast(peer, backoff, &mut smp, &mut scheduled_broadcasts, executor.clone()).await;
            },
            (network_id, event) = events.select_next_some() => {
                handle_network_event(&bounded_executor, &mut smp, network_id, event).await;
            },
            _ = update_peers_interval.tick().fuse() => {
                handle_update_peers(peers_and_metadata.clone(), &mut smp, &mut scheduled_broadcasts, executor.clone()).await;
            },
            complete => break,
        }
    }
    error!(LogSchema::event_log(
        LogEntry::CoordinatorRuntime,
        LogEvent::Terminated
    ));
}

/// 启动处理 state sync commit 通知的后台任务。
///
/// 该任务持有核心池、validator 和 use case history 的共享引用。收到提交后会立即从
/// mempool 删除已提交交易，减少后续广播重复发送；随后通知 validator 更新内部缓存。
fn spawn_commit_notification_handler<NetworkClient, TransactionValidator>(
    smp: &SharedMempool<NetworkClient, TransactionValidator>,
    mut mempool_listener: MempoolNotificationListener,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
{
    let mempool = smp.mempool.clone();
    let mempool_validator = smp.validator.clone();
    let use_case_history = smp.use_case_history.clone();
    let num_committed_txns_received_since_peers_updated = smp
        .network_interface
        .num_committed_txns_received_since_peers_updated
        .clone();

    tokio::spawn(async move {
        while let Some(commit_notification) = mempool_listener.next().await {
            handle_commit_notification(
                &mempool,
                &mempool_validator,
                &use_case_history,
                commit_notification,
                &num_committed_txns_received_since_peers_updated,
            );
        }
    });
}

/// 处理 API 等本地客户端发来的 `MempoolClientRequest`。
///
/// 提交交易和按 hash 查询都交给 `BoundedExecutor`，这样主 coordinator 可以继续响应
/// 网络和 reconfig。callback 的所有权随任务移动，任务结束前如果接收端关闭，只记录
/// 指标，不回滚 mempool 状态。
async fn handle_client_request<NetworkClient, TransactionValidator>(
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    bounded_executor: &BoundedExecutor,
    request: MempoolClientRequest,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
{
    match request {
        MempoolClientRequest::SubmitTransaction(txn, callback) => {
            // 该计时器衡量请求进入有界 executor 并排到任务槽位前的调度等待时间。
            let _timer = counters::task_spawn_latency_timer(
                counters::CLIENT_EVENT_LABEL,
                counters::SPAWN_LABEL,
            );
            // 该计时器会随任务移动，衡量从成功调度到任务真正开始执行的延迟。
            let task_start_timer = counters::task_spawn_latency_timer(
                counters::CLIENT_EVENT_LABEL,
                counters::START_LABEL,
            );
            smp.network_interface
                .num_mempool_txns_received_since_peers_updated += 1;
            bounded_executor
                .spawn(tasks::process_client_transaction_submission(
                    smp.clone(),
                    txn,
                    callback,
                    task_start_timer,
                ))
                .await;
        },
        MempoolClientRequest::GetTransactionByHash(hash, callback) => {
            // 查询请求也经过有界 executor，避免大量查询和提交请求绕过同一背压入口。
            let _timer = counters::task_spawn_latency_timer(
                counters::CLIENT_EVENT_GET_TXN_LABEL,
                counters::SPAWN_LABEL,
            );
            // 该计时器在实际查询任务开始时停止，用于观测排队延迟。
            let task_start_timer = counters::task_spawn_latency_timer(
                counters::CLIENT_EVENT_GET_TXN_LABEL,
                counters::START_LABEL,
            );
            bounded_executor
                .spawn(tasks::process_client_get_transaction(
                    smp.clone(),
                    hash,
                    callback,
                    task_start_timer,
                ))
                .await;
        },
        MempoolClientRequest::GetAddressesFromParkingLot(callback) => {
            bounded_executor
                .spawn(tasks::process_parking_lot_addresses(smp.clone(), callback))
                .await;
        },
    }
}

/// 处理 state sync 传来的已提交交易通知。
///
/// 本函数会先从本地 mempool 删除已提交交易并更新 use case history，再通知 validator。
/// 删除必须尽早发生，否则 shared mempool 可能继续向 peer 广播已经上链的交易。
/// `Relaxed` 计数只用于 peer prioritization 的观测输入，不作为交易池状态同步手段。
fn handle_commit_notification<TransactionValidator>(
    mempool: &Arc<Mutex<CoreMempool>>,
    mempool_validator: &Arc<RwLock<TransactionValidator>>,
    use_case_history: &Arc<Mutex<UseCaseHistory>>,
    msg: MempoolCommitNotification,
    num_committed_txns_received_since_peers_updated: &Arc<AtomicU64>,
) where
    TransactionValidator: TransactionValidation,
{
    debug!(
        block_timestamp_usecs = msg.block_timestamp_usecs,
        num_committed_txns = msg.transactions.len(),
        LogSchema::event_log(LogEntry::StateSyncCommit, LogEvent::Received),
    );

    // 删除已提交交易并记录延迟。核心池锁只覆盖 mempool 状态变更；trace finalize 会在
    // `tasks::process_committed_transactions` 中释放锁后执行。
    let start_time = Instant::now();
    counters::mempool_service_transactions(
        counters::COMMIT_STATE_SYNC_LABEL,
        msg.transactions.len(),
    );
    num_committed_txns_received_since_peers_updated
        .fetch_add(msg.transactions.len() as u64, Ordering::Relaxed);
    process_committed_transactions(
        mempool,
        use_case_history,
        msg.transactions,
        msg.block_timestamp_usecs,
    );
    mempool_validator.write().notify_commit();
    let latency = start_time.elapsed();
    counters::mempool_service_latency(
        counters::COMMIT_STATE_SYNC_LABEL,
        counters::REQUEST_SUCCESS_LABEL,
        latency,
    );
}

/// 处理 mempool reconfiguration，并异步重启交易校验器。
///
/// reconfiguration 会刷新 VM validator 使用的链上配置，并可能切换
/// `broadcast_within_validator_network`。该任务通过有界 executor 运行，避免配置读取和
/// validator restart 阻塞主循环。
async fn handle_mempool_reconfig_event<NetworkClient, TransactionValidator, ConfigProvider>(
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    bounded_executor: &BoundedExecutor,
    config_update: OnChainConfigPayload<ConfigProvider>,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
    ConfigProvider: OnChainConfigProvider,
{
    info!(LogSchema::event_log(
        LogEntry::ReconfigUpdate,
        LogEvent::Received
    ));
    let _timer =
        counters::task_spawn_latency_timer(counters::RECONFIG_EVENT_LABEL, counters::SPAWN_LABEL);

    bounded_executor
        .spawn(tasks::process_config_update(
            config_update,
            smp.validator.clone(),
            smp.broadcast_within_validator_network.clone(),
        ))
        .await;
}

async fn process_received_txns<NetworkClient, TransactionValidator>(
    bounded_executor: &BoundedExecutor,
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    network_id: NetworkId,
    message_id: MempoolMessageId,
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    peer_id: PeerId,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
{
    smp.network_interface
        .num_mempool_txns_received_since_peers_updated += transactions.len() as u64;
    let smp_clone = smp.clone();
    let peer = PeerNetworkId::new(network_id, peer_id);
    let ineligible_for_broadcast = (smp.network_interface.is_validator()
        && !smp.broadcast_within_validator_network())
        || smp.network_interface.is_upstream_peer(&peer, None);
    let timeline_state = if ineligible_for_broadcast {
        TimelineState::NonQualified
    } else {
        TimelineState::NotReady
    };
    // 入站广播处理同样进入有界 executor。这里记录从网络事件到成功调度的等待时间。
    let _timer = counters::task_spawn_latency_timer(
        counters::PEER_BROADCAST_EVENT_LABEL,
        counters::SPAWN_LABEL,
    );
    // 任务开始计时器随处理任务移动，便于区分 executor 排队和实际交易处理耗时。
    let task_start_timer = counters::task_spawn_latency_timer(
        counters::PEER_BROADCAST_EVENT_LABEL,
        counters::START_LABEL,
    );
    bounded_executor
        .spawn(tasks::process_transaction_broadcast(
            smp_clone,
            transactions,
            message_id,
            timeline_state,
            peer,
            task_start_timer,
        ))
        .await;
}

/// 处理 mempool 网络消息。
///
/// 当前交易广播通过 DirectSend 承载，并用 request/response 形态模拟 ACK。收到广播请求
/// 时会把交易送入入站处理任务；收到 ACK 时只更新本地发送状态和 backoff/retry 标记。
///
/// TODO：后续可迁移到 RPC，减少在 DirectSend 上手写请求/响应语义。
async fn handle_network_event<NetworkClient, TransactionValidator>(
    bounded_executor: &BoundedExecutor,
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    network_id: NetworkId,
    event: Event<MempoolSyncMsg>,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
{
    match event {
        Event::Message(peer_id, msg) => {
            counters::shared_mempool_event_inc("message");
            match msg {
                MempoolSyncMsg::BroadcastTransactionsRequest {
                    message_id,
                    transactions,
                } => {
                    process_received_txns(
                        bounded_executor,
                        smp,
                        network_id,
                        message_id,
                        transactions.into_iter().map(|t| (t, None, None)).collect(),
                        peer_id,
                    )
                    .await;
                },
                MempoolSyncMsg::BroadcastTransactionsRequestWithReadyTime {
                    message_id,
                    transactions,
                } => {
                    process_received_txns(
                        bounded_executor,
                        smp,
                        network_id,
                        message_id,
                        transactions
                            .into_iter()
                            .map(|t| (t.0, Some(t.1), Some(t.2)))
                            .collect(),
                        peer_id,
                    )
                    .await;
                },
                MempoolSyncMsg::BroadcastTransactionsResponse {
                    message_id,
                    retry,
                    backoff,
                } => {
                    let ack_timestamp = SystemTime::now();
                    smp.network_interface.process_broadcast_ack(
                        PeerNetworkId::new(network_id, peer_id),
                        message_id,
                        retry,
                        backoff,
                        ack_timestamp,
                    );
                },
            }
        },
        Event::RpcRequest(peer_id, _msg, _, _res_tx) => {
            counters::unexpected_msg_count_inc(&network_id);
            sample!(
                SampleRate::Duration(Duration::from_secs(60)),
                warn!(LogSchema::new(LogEntry::UnexpectedNetworkMsg)
                    .peer(&PeerNetworkId::new(network_id, peer_id)))
            );
        },
    }
}

async fn handle_update_peers<NetworkClient, TransactionValidator>(
    peers_and_metadata: Arc<PeersAndMetadata>,
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    scheduled_broadcasts: &mut FuturesUnordered<ScheduledBroadcast>,
    executor: Handle,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg> + 'static,
    TransactionValidator: TransactionValidation + 'static,
{
    if let Ok(connected_peers) = peers_and_metadata.get_connected_peers_and_metadata() {
        let (newly_added_upstream, disabled) = smp.network_interface.update_peers(&connected_peers);
        if !newly_added_upstream.is_empty() || !disabled.is_empty() {
            counters::shared_mempool_event_inc("peer_update");
            notify_subscribers(SharedMempoolNotification::PeerStateChange, &smp.subscribers);
        }
        for peer in &newly_added_upstream {
            debug!(LogSchema::new(LogEntry::NewPeer).peer(peer));
            tasks::execute_broadcast(*peer, false, smp, scheduled_broadcasts, executor.clone())
                .await;
        }
        for peer in &disabled {
            debug!(LogSchema::new(LogEntry::LostPeer).peer(peer));
            smp.inbound_peer_rate_limiters.remove(peer);
        }
    }
}

/// 周期性按 system TTL 清理 core mempool。
///
/// system TTL 不依赖 consensus 是否推进，用于保证长时间没有 commit callback 时旧交易
/// 也不会永久占用容量。该任务持有核心池锁期间只执行索引清理。
pub(crate) async fn gc_coordinator(mempool: Arc<Mutex<CoreMempool>>, gc_interval_ms: u64) {
    debug!(LogSchema::event_log(LogEntry::GCRuntime, LogEvent::Start));
    let mut interval = IntervalStream::new(interval(Duration::from_millis(gc_interval_ms)));
    while let Some(_interval) = interval.next().await {
        sample!(
            SampleRate::Duration(Duration::from_secs(60)),
            debug!(LogSchema::event_log(LogEntry::GCRuntime, LogEvent::Live))
        );
        mempool.lock().gc();
    }

    error!(LogSchema::event_log(
        LogEntry::GCRuntime,
        LogEvent::Terminated
    ));
}

/// 周期性记录 core mempool 快照。
///
/// 目前没有交互式查询核心池内部状态的入口，因此该任务通过 trace 日志提供低侵入的
/// 观测能力。生成快照时短暂持有 mempool 锁，不改变交易状态。
pub(crate) async fn snapshot_job(mempool: Arc<Mutex<CoreMempool>>, snapshot_interval_secs: u64) {
    let mut interval = IntervalStream::new(interval(Duration::from_secs(snapshot_interval_secs)));
    while let Some(_interval) = interval.next().await {
        let snapshot = mempool.lock().gen_snapshot();
        trace!(LogSchema::new(LogEntry::MempoolSnapshot).txns(snapshot));
    }
}
