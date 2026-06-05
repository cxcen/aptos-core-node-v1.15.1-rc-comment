// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! coordinator 派生的短生命周期任务。
//!
//! 这些任务负责执行可能阻塞主循环的工作：广播发送、交易过滤/限流、存储读取、VM 校验、
//! 插入 core mempool、处理 Quorum Store 请求以及清理 commit/reject 交易。长期状态仍由
//! `SharedMempool` 和 `CoreMempool` 持有；任务只在执行期间拥有输入交易和 callback。
use super::types::MempoolMessageId;
use crate::{
    core_mempool::{CoreMempool, TimelineState},
    counters,
    logging::{LogEntry, LogEvent, LogSchema},
    network::{BroadcastError, BroadcastPeerPriority, MempoolSyncMsg},
    shared_mempool::{
        types::{
            notify_subscribers, ScheduledBroadcast, SharedMempool, SharedMempoolNotification,
            SubmissionStatusBundle,
        },
        use_case_history::UseCaseHistory,
    },
    QuorumStoreRequest, QuorumStoreResponse, SubmissionStatus,
};
use anyhow::Result;
use aptos_bounded_executor::par_map_blocking;
use aptos_config::{config::TransactionFilterConfig, network_id::PeerNetworkId};
use aptos_consensus_types::common::RejectedTransactionSummary;
use aptos_crypto::HashValue;
use aptos_infallible::{Mutex, RwLock};
use aptos_logger::prelude::*;
use aptos_mempool_notifications::CommittedTransaction;
use aptos_metrics_core::HistogramTimer;
use aptos_network::application::interface::NetworkClientInterface;
use aptos_storage_interface::state_store::state_view::db_state_view::LatestDbStateCheckpointView;
use aptos_time_service::TimeService;
use aptos_token_bucket::TokenBucket;
use aptos_types::{
    account_address::AccountAddress,
    mempool_status::{MempoolStatus, MempoolStatusCode},
    on_chain_config::{OnChainConfigPayload, OnChainConfigProvider, OnChainConsensusConfig},
    transaction::{ReplayProtector, SignedTransaction},
    vm_status::{DiscardedVMStatus, StatusCode},
};
use aptos_vm_validator::vm_validator::{get_account_sequence_number, TransactionValidation};
use dashmap::DashMap;
use futures::{channel::oneshot, stream::FuturesUnordered};
use std::{
    cmp,
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::runtime::Handle;
// =============================== //
//  broadcast coordinator 相关任务 //
// =============================== //

// 广播事件和错误日志的采样间隔，避免高频 peer 抖动刷屏。
const BROADCAST_ERROR_LOG_SAMPLE_SECS: u64 = 1;
const BROADCAST_EVENT_LOG_SAMPLE_SECS: u64 = 5;

/// 尝试向 `peer` 广播交易，并安排下一次广播。
///
/// 广播执行时会重新检查 peer 是否仍有 sync state，因此被调度的广播 future 到期并不保证
/// 一定发送网络消息。发送失败只更新指标和日志；下一次调度是否采用 backoff 取决于
/// `MempoolNetworkInterface` 当前记录的 peer backoff 状态。
pub(crate) async fn execute_broadcast<NetworkClient, TransactionValidator>(
    peer: PeerNetworkId,
    backoff: bool,
    smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    scheduled_broadcasts: &mut FuturesUnordered<ScheduledBroadcast>,
    executor: Handle,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation,
{
    let network_interface = &smp.network_interface.clone();
    counters::shared_mempool_broadcast_event_inc(counters::RUNNING_LABEL, peer.network_id());

    // peer 已断开或不再是 upstream 时，丢弃本次调度，不读取 mempool，也不创建新调度。
    if network_interface.sync_states_exists(&peer) {
        if let Err(err) = network_interface
            .execute_broadcast(peer, backoff, smp)
            .await
        {
            counters::shared_mempool_broadcast_event_inc(err.get_label(), peer.network_id());
            match err {
                BroadcastError::NoTransactions(_) => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(BROADCAST_EVENT_LOG_SAMPLE_SECS)),
                        debug!("No transactions to broadcast: {:?}", err)
                    );
                },
                BroadcastError::PeerNotPrioritized(_, _) => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(BROADCAST_EVENT_LOG_SAMPLE_SECS)),
                        debug!(
                            "Peer {} not prioritized. Skipping broadcast: {:?}",
                            peer, err
                        )
                    );
                },
                _ => {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(BROADCAST_ERROR_LOG_SAMPLE_SECS)),
                        warn!("Execute broadcast for peer {} failed: {:?}", peer, err)
                    );
                },
            }
        }
    } else {
        // 连接状态已经消失，说明 peer 更新路径会负责后续重建；这里不保留旧广播。
        counters::shared_mempool_broadcast_event_inc(
            counters::DROP_BROADCAST_LABEL,
            peer.network_id(),
        );
        return;
    }
    let schedule_backoff = network_interface.is_backoff_mode(&peer);

    let interval_ms = if schedule_backoff {
        smp.config.shared_mempool_backoff_interval_ms
    } else {
        smp.config.shared_mempool_tick_interval_ms
    };

    // `ScheduledBroadcast` 的 poll/wake 状态由 future 自身维护；这里把它交给
    // `FuturesUnordered` 后，coordinator 只在 ready 时再次尝试该 peer。若期间 peer 断开、
    // future 被 drop，丢失的只是本轮定时唤醒，不会拥有或回滚任何交易状态。
    scheduled_broadcasts.push(ScheduledBroadcast::new(
        Instant::now() + Duration::from_millis(interval_ms),
        peer,
        schedule_backoff,
        executor,
    ))
}

// =============================== //
//  交易提交处理任务              //
// =============================== //

/// 处理本地客户端直接提交的交易。
///
/// 本地提交没有远端 peer，因此成功通过过滤、限流和 VM 校验后会作为本节点交易进入
/// timeline。validator 节点在 Quorum Store/DAG 开启时可能把交易标记为 `NonQualified`，
/// 避免传统 shared mempool 再广播同一批交易。
pub(crate) async fn process_client_transaction_submission<NetworkClient, TransactionValidator>(
    smp: SharedMempool<NetworkClient, TransactionValidator>,
    transaction: SignedTransaction,
    callback: oneshot::Sender<Result<SubmissionStatus>>,
    timer: HistogramTimer,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation + 'static,
{
    timer.stop_and_record();
    let _timer = counters::process_txn_submit_latency_timer_client();
    let ineligible_for_broadcast =
        smp.network_interface.is_validator() && !smp.broadcast_within_validator_network();
    let timeline_state = if ineligible_for_broadcast {
        TimelineState::NonQualified
    } else {
        TimelineState::NotReady
    };
    let statuses: Vec<(SignedTransaction, (MempoolStatus, Option<StatusCode>))> =
        process_incoming_transactions(
            &smp,
            vec![(transaction, None, Some(BroadcastPeerPriority::Primary))],
            timeline_state,
            None,
        )
        .await;
    log_txn_process_results(&statuses, None);

    if let Some(status) = statuses.first() {
        if callback.send(Ok(status.1.clone())).is_err() {
            warn!(LogSchema::event_log(
                LogEntry::JsonRpc,
                LogEvent::CallbackFail
            ));
            counters::CLIENT_CALLBACK_FAIL.inc();
        }
    }
}

/// 查询 parking lot 中存在阻塞交易的账户地址。
///
/// 该请求只读取 core mempool，不改变交易状态。callback 失败表示请求方已放弃结果。
pub(crate) async fn process_parking_lot_addresses<NetworkClient, TransactionValidator>(
    smp: SharedMempool<NetworkClient, TransactionValidator>,
    callback: oneshot::Sender<Vec<(AccountAddress, u64)>>,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation + 'static,
{
    let addresses = smp.mempool.lock().get_parking_lot_addresses();

    if callback.send(addresses).is_err() {
        warn!(LogSchema::event_log(
            LogEntry::JsonRpc,
            LogEvent::CallbackFail
        ));
        counters::CLIENT_CALLBACK_FAIL.inc();
    }
}

/// 按 hash 查询仍在本地 mempool 中的交易。
///
/// 查询路径不会访问 storage；若返回 `None`，调用方仍需自行判断交易是已提交、已过期、
/// 被拒绝还是从未进入本节点 mempool。
pub(crate) async fn process_client_get_transaction<NetworkClient, TransactionValidator>(
    smp: SharedMempool<NetworkClient, TransactionValidator>,
    hash: HashValue,
    callback: oneshot::Sender<Option<SignedTransaction>>,
    timer: HistogramTimer,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation,
{
    timer.stop_and_record();
    let _timer = counters::process_get_txn_latency_timer_client();
    let txn = smp.mempool.lock().get_by_hash(hash);

    if callback.send(txn).is_err() {
        warn!(LogSchema::event_log(
            LogEntry::GetTransaction,
            LogEvent::CallbackFail
        ));
        counters::CLIENT_CALLBACK_FAIL.inc();
    }
}

/// 处理其他节点广播来的交易。
///
/// 远端广播可能携带发送方 ready 时间和本节点在发送方视角下的优先级，用于传播延迟和
/// failover 指标。无论交易最终被接受、拒绝、限流还是过滤，本函数都会尽力返回 ACK，
/// 让发送方更新 pending/retry/backoff 状态。
pub(crate) async fn process_transaction_broadcast<NetworkClient, TransactionValidator>(
    smp: SharedMempool<NetworkClient, TransactionValidator>,
    // 发送方可附带交易在其 mempool 中进入 ready 的时间，以及本节点对发送方的优先级。
    // 这些字段只影响指标和传播策略，不参与 VM 校验或 core mempool 排序。
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    message_id: MempoolMessageId,
    timeline_state: TimelineState,
    peer: PeerNetworkId,
    timer: HistogramTimer,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation + 'static,
{
    timer.stop_and_record();
    let _timer = counters::process_txn_submit_latency_timer(peer.network_id());
    let results =
        process_incoming_transactions(&smp, transactions, timeline_state, Some(peer)).await;
    log_txn_process_results(&results, Some(peer));

    let ack_response = gen_ack_response(message_id, results, &peer);

    // ACK 消息只包含 message id、retry 和 backoff 标志，应当足够小，可以稳定落入最大
    // 网络消息大小。发送 ACK 失败不会回滚已经插入本地 mempool 的交易。
    if let Err(e) = smp
        .network_interface
        .send_message_to_peer(peer, ack_response)
    {
        counters::network_send_fail_inc(counters::ACK_TXNS);
        warn!(
            LogSchema::event_log(LogEntry::BroadcastACK, LogEvent::NetworkSendFail)
                .peer(&peer)
                .error(&e.into())
        );
        return;
    }
    notify_subscribers(SharedMempoolNotification::ACK, &smp.subscribers);
}

/// 根据入站处理结果生成广播 ACK。
///
/// 只要 batch 中任一交易因为 `MempoolIsFull` 或 `RateLimited` 失败，就同时设置 retry 和
/// backoff，要求发送方稍后重试并降低发送节奏。其他拒绝原因通常是交易本身无效，不需要
/// 对 peer 施加背压。
fn gen_ack_response(
    message_id: MempoolMessageId,
    results: Vec<SubmissionStatusBundle>,
    peer: &PeerNetworkId,
) -> MempoolSyncMsg {
    let mut backoff_and_retry = false;
    for (_, (mempool_status, _)) in results.into_iter() {
        if mempool_status.code == MempoolStatusCode::MempoolIsFull
            || mempool_status.code == MempoolStatusCode::RateLimited
        {
            backoff_and_retry = true;
            break;
        }
    }

    update_ack_counter(
        peer,
        counters::SENT_LABEL,
        backoff_and_retry,
        backoff_and_retry,
    );
    MempoolSyncMsg::BroadcastTransactionsResponse {
        message_id,
        retry: backoff_and_retry,
        backoff: backoff_and_retry,
    }
}

pub(crate) fn update_ack_counter(
    peer: &PeerNetworkId,
    direction_label: &str,
    retry: bool,
    backoff: bool,
) {
    if retry {
        counters::shared_mempool_ack_inc(
            peer.network_id(),
            direction_label,
            counters::RETRY_BROADCAST_LABEL,
        );
    }
    if backoff {
        counters::shared_mempool_ack_inc(
            peer.network_id(),
            direction_label,
            counters::BACKPRESSURE_BROADCAST_LABEL,
        );
    }
}

/// 将一批 `SignedTransaction` 送入本地 mempool，并返回逐笔提交状态。
///
/// 处理顺序是：交易过滤、按 peer 限流、读取最新 checkpoint state view、并行获取账户
/// sequence number、VM 校验、加锁插入 core mempool。昂贵的存储读取和 VM 校验发生在
/// core mempool 锁外，只有最终插入和索引更新需要持锁。
pub(crate) async fn process_incoming_transactions<NetworkClient, TransactionValidator>(
    smp: &SharedMempool<NetworkClient, TransactionValidator>,
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    timeline_state: TimelineState,
    peer_network_id: Option<PeerNetworkId>,
) -> Vec<SubmissionStatusBundle>
where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation + 'static,
{
    // 先执行静态交易过滤；被过滤交易会立即得到状态，不再占用后续限流和 VM 校验资源。
    let mut statuses = vec![];
    let transactions =
        filter_transactions(&smp.transaction_filter_config, transactions, &mut statuses);

    // 过滤后为空时直接返回，避免对空 batch 读取 storage 或通知 subscriber。
    if transactions.is_empty() {
        return statuses;
    }

    // 对远端 peer 应用入站限流；本地客户端提交没有 peer id，不走该限流路径。
    let transactions = rate_limit_transactions(
        smp.inbound_peer_rate_limiters.clone(),
        smp.config.inbound_rate_limit_tps_per_peer,
        &peer_network_id,
        TimeService::real(),
        transactions,
        &mut statuses,
    );

    // 限流后为空时同样提前返回，状态列表已经包含逐笔拒绝原因。
    if transactions.is_empty() {
        return statuses;
    }

    let start_storage_read = Instant::now();
    let state_view = smp
        .db
        .latest_state_checkpoint_view()
        .expect("Failed to get latest state checkpoint view.");

    // sequence number 交易需要读取链上账户序列号；nonce/orderless 交易跳过该读取。
    let items: Vec<_> = transactions
        .iter()
        .map(|(t, _, _)| (t.replay_protector(), t.sender()))
        .collect();
    let account_seq_numbers = par_map_blocking(items, num_cpus::get(), {
        let state_view = state_view.clone();
        move |(replay_protector, sender)| match replay_protector {
            ReplayProtector::Nonce(_) => Ok(None),
            ReplayProtector::SequenceNumber(_) => get_account_sequence_number(&state_view, sender)
                .map(Some)
                .inspect_err(|e| {
                    error!(LogSchema::new(LogEntry::DBError).error(e));
                    counters::DB_ERROR.inc();
                }),
        }
    })
    .await;

    // 以单笔平均值记录读取 sequence number 的耗时，便于观察存储读对提交路径的影响。
    let storage_read_latency = start_storage_read.elapsed();
    counters::PROCESS_TXN_BREAKDOWN_LATENCY
        .with_label_values(&[counters::FETCH_SEQ_NUM_LABEL])
        .observe(storage_read_latency.as_secs_f64() / transactions.len() as f64);

    let transactions: Vec<_> = transactions
        .into_iter()
        .enumerate()
        .filter_map(|(idx, (t, ready_time_at_sender, priority))| {
            if let Ok(account_sequence_num) = account_seq_numbers[idx] {
                match account_sequence_num {
                    Some(sequence_num) => {
                        if t.sequence_number() >= sequence_num {
                            return Some((t, Some(sequence_num), ready_time_at_sender, priority));
                        } else {
                            statuses.push((
                                t,
                                (
                                    MempoolStatus::new(MempoolStatusCode::VmError),
                                    Some(DiscardedVMStatus::SEQUENCE_NUMBER_TOO_OLD),
                                ),
                            ));
                        }
                    },
                    None => {
                        return Some((t, None, ready_time_at_sender, priority));
                    },
                }
            } else {
                // 无法读取链上账户序列号时，把交易标记为 VM 错误并阻止进入 core mempool。
                statuses.push((
                    t,
                    (
                        MempoolStatus::new(MempoolStatusCode::VmError),
                        Some(DiscardedVMStatus::RESOURCE_DOES_NOT_EXIST),
                    ),
                ));
            }
            None
        })
        .collect();

    let client_submitted = peer_network_id.is_none();
    validate_and_add_transactions(
        transactions,
        smp,
        timeline_state,
        &mut statuses,
        client_submitted,
    )
    .await;
    notify_subscribers(SharedMempoolNotification::NewTransactions, &smp.subscribers);
    statuses
}

/// 根据交易过滤配置剔除不允许进入 mempool 的交易。
///
/// 被过滤交易会立刻写入 `statuses`，调用方仍能为每笔输入返回确定结果。过滤器未启用时
/// 原样返回输入向量，不复制交易。
fn filter_transactions(
    transaction_filter_config: &TransactionFilterConfig,
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    statuses: &mut Vec<(SignedTransaction, (MempoolStatus, Option<StatusCode>))>,
) -> Vec<(
    SignedTransaction,
    Option<u64>,
    Option<BroadcastPeerPriority>,
)> {
    // 过滤器关闭时保持零成本快路径。
    if !transaction_filter_config.is_enabled() {
        return transactions;
    }

    // 过滤耗时单独计量，避免和 VM 校验或存储读取混在一起。
    let transaction_filter_timer = counters::PROCESS_TXN_BREAKDOWN_LATENCY
        .with_label_values(&[counters::FILTER_TRANSACTIONS_LABEL])
        .start_timer();

    // 对不允许的交易写入 `RejectedByFilter`，允许的交易保留原有 ready_time/priority 元数据。
    let transactions = transactions
        .into_iter()
        .filter_map(|(transaction, account_sequence_number, priority)| {
            if transaction_filter_config
                .transaction_filter()
                .allows_transaction(&transaction)
            {
                Some((transaction, account_sequence_number, priority))
            } else {
                info!(LogSchema::event_log(
                    LogEntry::TransactionFilter,
                    LogEvent::TransactionRejected
                )
                .message(&format!(
                    "Transaction {} rejected by filter",
                    transaction.committed_hash()
                )));

                statuses.push((
                    transaction.clone(),
                    (
                        MempoolStatus::new(MempoolStatusCode::RejectedByFilter),
                        None,
                    ),
                ));
                None
            }
        })
        .collect();

    // 过滤完成后记录耗时；即使全部交易被过滤，也会返回已填充的状态。
    transaction_filter_timer.stop_and_record();

    transactions
}

/// 对一批交易应用按 peer 维度的入站限流。
///
/// 只有配置了限流且请求来自明确 peer 时才生效。超过 token bucket 的交易会被标记为
/// `RateLimited`，但不会影响同一 batch 中已获得 token 的交易，也不会修改 core mempool。
fn rate_limit_transactions(
    inbound_peer_rate_limiters: Arc<DashMap<PeerNetworkId, TokenBucket>>,
    inbound_rate_limit_tps_per_peer: Option<u64>,
    peer_network_id: &Option<PeerNetworkId>,
    time_service: TimeService,
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    statuses: &mut Vec<(SignedTransaction, (MempoolStatus, Option<StatusCode>))>,
) -> Vec<(
    SignedTransaction,
    Option<u64>,
    Option<BroadcastPeerPriority>,
)> {
    // 缺少配置或 peer id 时直接返回原交易集合，本地提交和未配置节点不受该路径影响。
    let (inbound_rate_limit_tps_per_peer, peer_network_id) =
        match (inbound_rate_limit_tps_per_peer, peer_network_id) {
            (Some(inbound_rate_limit), Some(peer)) => (inbound_rate_limit, peer),
            _ => {
                return transactions;
            },
        };

    // 每个 peer 拥有独立 token bucket。peer 断开时 coordinator 会删除对应 limiter，
    // 重连后重新创建，避免旧连接耗尽状态影响新连接。
    let mut inbound_peer_rate_limiter = inbound_peer_rate_limiters
        .entry(*peer_network_id)
        .or_insert_with(|| {
            TokenBucket::new(
                inbound_rate_limit_tps_per_peer,
                inbound_rate_limit_tps_per_peer,
                time_service,
            )
        });

    // 逐笔消耗 token；失败交易写入状态并从后续处理链路剔除。
    transactions
        .into_iter()
        .filter_map(|(txn, ready_time, priority)| {
            if inbound_peer_rate_limiter.try_acquire_all(1).is_ok() {
                Some((txn, ready_time, priority))
            } else {
                // 限流指标只用于观测，不改变 peer 连接状态。
                counters::INBOUND_TRANSACTIONS_RATE_LIMITED.inc();

                // 为被限流交易返回确定状态，发送方可据此设置 retry/backoff。
                statuses.push((
                    txn,
                    (MempoolStatus::new(MempoolStatusCode::RateLimited), None),
                ));
                None
            }
        })
        .collect()
}

/// 对交易执行 VM 校验，并把通过校验的交易插入 core mempool。
///
/// VM 校验通过 `par_map_blocking` 在线程池并行执行；只有插入阶段持有 mempool 锁。校验
/// 成功时会预先计算 hash 和字节长度，确保锁内更新索引时不再触发额外缓存填充。
#[cfg(not(feature = "consensus-only-perf-test"))]
async fn validate_and_add_transactions<NetworkClient, TransactionValidator>(
    transactions: Vec<(
        SignedTransaction,
        Option<u64>,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )>,
    smp: &SharedMempool<NetworkClient, TransactionValidator>,
    timeline_state: TimelineState,
    statuses: &mut Vec<(SignedTransaction, (MempoolStatus, Option<StatusCode>))>,
    client_submitted: bool,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation + 'static,
{
    // VM 校验耗时单独计量，是提交路径中最重的 CPU 阶段。
    let vm_validation_timer = counters::PROCESS_TXN_BREAKDOWN_LATENCY
        .with_label_values(&[counters::VM_VALIDATION_LABEL])
        .start_timer();
    let results = par_map_blocking(transactions, num_cpus::get(), {
        let validator = Arc::clone(&smp.validator);
        move |t| {
            let result = validator.read().validate_transaction(t.0.clone());
            // 在加 mempool 锁前预计算 hash 和长度。返回原交易 `t` 可以保留这些缓存值，
            // 减少锁内索引更新的 CPU 工作。
            if result.is_ok() {
                t.0.committed_hash();
                t.0.txn_bytes_len();
            }
            (t, result)
        }
    })
    .await;
    let (transactions, validation_results): (Vec<_>, Vec<_>) = results.into_iter().unzip();
    vm_validation_timer.stop_and_record();
    {
        let mut mempool = smp.mempool.lock();
        for (idx, (transaction, account_sequence_number, ready_time_at_sender, priority)) in
            transactions.into_iter().enumerate()
        {
            if let Ok(validation_result) = &validation_results[idx] {
                match validation_result.status() {
                    None => {
                        let ranking_score = validation_result.score();
                        let mempool_status = mempool.add_txn(
                            transaction.clone(),
                            ranking_score,
                            account_sequence_number,
                            timeline_state,
                            client_submitted,
                            ready_time_at_sender,
                            priority.clone(),
                        );
                        statuses.push((transaction, (mempool_status, None)));
                    },
                    Some(validation_status) => {
                        statuses.push((
                            transaction.clone(),
                            (
                                MempoolStatus::new(MempoolStatusCode::VmError),
                                Some(validation_status),
                            ),
                        ));
                    },
                }
            } else {
                statuses.push((
                    transaction.clone(),
                    (
                        MempoolStatus::new(MempoolStatusCode::VmError),
                        Some(DiscardedVMStatus::UNKNOWN_STATUS),
                    ),
                ));
            }
        }
    }
}

/// consensus-only 模式下跳过 VM 校验，直接把交易插入 mempool。
///
/// 该模式用于共识性能测试，目标是尽快填充 mempool。VM validator 会引入额外 CPU 成本并
/// 限制 outstanding sequence number 数量，因此这里刻意绕过它。该路径不具备生产交易
/// 接收语义，只能在 `consensus-only-perf-test` feature 下使用。
#[cfg(feature = "consensus-only-perf-test")]
async fn validate_and_add_transactions<NetworkClient, TransactionValidator>(
    transactions: Vec<(SignedTransaction, Option<u64>, Option<u64>)>,
    smp: &SharedMempool<NetworkClient, TransactionValidator>,
    timeline_state: TimelineState,
    statuses: &mut Vec<(
        SignedTransaction,
        (
            MempoolStatus,
            Option<StatusCode>,
            Option<BroadcastPeerPriority>,
        ),
    )>,
    client_submitted: bool,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation,
{
    use super::priority;

    let mut mempool = smp.mempool.lock();
    for (transaction, account_sequence_number, ready_time_at_sender, priority) in
        transactions.into_iter()
    {
        let mempool_status = mempool.add_txn(
            transaction.clone(),
            0,
            account_sequence_number,
            timeline_state,
            client_submitted,
            read_time_at_sender,
            priority,
        );
        statuses.push((transaction, (mempool_status, None)));
    }
}

fn log_txn_process_results(results: &[SubmissionStatusBundle], sender: Option<PeerNetworkId>) {
    let network = match sender {
        Some(peer) => peer.network_id().to_string(),
        None => counters::CLIENT_LABEL.to_string(),
    };
    for (txn, (mempool_status, maybe_vm_status)) in results.iter() {
        if let Some(vm_status) = maybe_vm_status {
            trace!(
                SecurityEvent::InvalidTransactionMempool,
                failed_transaction = txn,
                vm_status = vm_status,
                sender = sender,
            );
            counters::shared_mempool_transactions_processed_inc(
                counters::VM_VALIDATION_LABEL,
                &network,
            );
            continue;
        }
        match mempool_status.code {
            MempoolStatusCode::Accepted => counters::shared_mempool_transactions_processed_inc(
                counters::SUCCESS_LABEL,
                &network,
            ),
            _ => counters::shared_mempool_transactions_processed_inc(
                &mempool_status.code.to_string(),
                &network,
            ),
        }
    }
}

// ================= //
// 节点内通信处理器 //
// ================= //

/// 处理 validator 内部 Quorum Store/consensus 到 mempool 的请求。
///
/// `GetBatchRequest` 从 core mempool 拉取候选交易；`RejectNotification` 删除执行层明确
/// 拒绝的交易。请求通过 oneshot 回包，callback 失败只表示上游任务已退出，不改变本地
/// 已完成的 mempool 状态变更。
pub(crate) fn process_quorum_store_request<NetworkClient, TransactionValidator>(
    smp: &SharedMempool<NetworkClient, TransactionValidator>,
    req: QuorumStoreRequest,
) where
    NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
    TransactionValidator: TransactionValidation,
{
    // 统计整个内部请求处理耗时，包括取锁、GC、拉取 batch 或 reject 清理。
    let start_time = Instant::now();

    let (resp, callback, counter_label) = match req {
        QuorumStoreRequest::GetBatchRequest(
            max_txns,
            max_bytes,
            return_non_full,
            exclude_transactions,
            callback,
        ) => {
            let txns;
            {
                let lock_timer = counters::mempool_service_start_latency_timer(
                    counters::GET_BLOCK_LOCK_LABEL,
                    counters::REQUEST_SUCCESS_LABEL,
                );
                let mut mempool = smp.mempool.lock();
                lock_timer.observe_duration();

                {
                    let _gc_timer = counters::mempool_service_start_latency_timer(
                        counters::GET_BLOCK_GC_LABEL,
                        counters::REQUEST_SUCCESS_LABEL,
                    );
                    // 拉取 batch 前先按当前时间做一次客户端过期 GC，避免即将过期的交易进入
                    // consensus。这里依赖 consensus 使用系统时间作为 block timestamp。
                    let curr_time = aptos_infallible::duration_since_epoch();
                    mempool.gc_by_expiration_time(curr_time);
                }

                let max_txns = cmp::max(max_txns, 1);
                let _get_batch_timer = counters::mempool_service_start_latency_timer(
                    counters::GET_BLOCK_GET_BATCH_LABEL,
                    counters::REQUEST_SUCCESS_LABEL,
                );
                txns =
                    mempool.get_batch(max_txns, max_bytes, return_non_full, exclude_transactions);
            }

            // `get_batch` 内部已经记录返回交易数量和字节指标。

            (
                QuorumStoreResponse::GetBatchResponse(txns),
                callback,
                counters::GET_BLOCK_LABEL,
            )
        },
        QuorumStoreRequest::RejectNotification(transactions, callback) => {
            counters::mempool_service_transactions(
                counters::COMMIT_CONSENSUS_LABEL,
                transactions.len(),
            );
            process_rejected_transactions(&smp.mempool, transactions);
            (
                QuorumStoreResponse::CommitResponse(),
                callback,
                counters::COMMIT_CONSENSUS_LABEL,
            )
        },
    };
    // 最后通过 callback 返回结果。callback 失败通常说明 epoch/task 已结束。
    let result = if callback.send(Ok(resp)).is_err() {
        debug!(LogSchema::event_log(
            LogEntry::QuorumStore,
            LogEvent::CallbackFail
        ));
        counters::REQUEST_FAIL_LABEL
    } else {
        counters::REQUEST_SUCCESS_LABEL
    };
    let latency = start_time.elapsed();
    counters::mempool_service_latency(counter_label, result, latency);
}

/// 删除已经 committed 的交易，停止后续广播。
///
/// 本函数在持有 mempool 锁时只做 core mempool 状态变更和需要一致观察的日志输入收集。
/// transaction tracing 的 finalize 可能触发额外 GC，因此必须在释放锁后执行，避免锁内
/// 重入或长时间阻塞广播/提交路径。
pub(crate) fn process_committed_transactions(
    mempool: &Mutex<CoreMempool>,
    use_case_history: &Mutex<UseCaseHistory>,
    transactions: Vec<CommittedTransaction>,
    block_timestamp_usecs: u64,
) {
    let mut pool = mempool.lock();
    let block_timestamp = Duration::from_micros(block_timestamp_usecs);
    let prev_block_timestamp = pool.prev_commit_block_timestamp();

    let tracking_usecases = {
        let mut history = use_case_history.lock();
        history.update_usecases(&transactions);
        history.compute_tracking_set()
    };

    // 在锁内收集 trace hash，确保对应交易仍能从索引中找到；真正 finalize 放到锁外。
    let mut traced_commit_hashes = Vec::new();
    let tracing_enabled =
        aptos_transaction_tracing::store::TransactionTraceStore::global().is_enabled();

    for transaction in transactions {
        if tracing_enabled {
            if let Some(hash) = pool
                .transactions
                .get_committed_hash(&transaction.sender, transaction.replay_protector)
            {
                traced_commit_hashes.push(hash);
            }
        }
        pool.log_commit_transaction(
            &transaction.sender,
            transaction.replay_protector,
            tracking_usecases
                .get(&transaction.use_case)
                .map(|name| (transaction.use_case.clone(), name)),
            block_timestamp,
            prev_block_timestamp,
        );
        pool.commit_transaction(&transaction.sender, transaction.replay_protector);
    }

    if block_timestamp_usecs > 0 {
        pool.gc_by_expiration_time(block_timestamp);
        pool.set_prev_commit_block_timestamp(block_timestamp);
    }

    // 释放 mempool 锁后再 finalize trace；finalize 可能触发清理或额外指标路径。
    drop(pool);
    if !traced_commit_hashes.is_empty() {
        let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
        for hash in traced_commit_hashes {
            store.record_stage(
                &hash,
                aptos_transaction_tracing::types::TransactionStage::MempoolCommit,
            );
            store.finalize_trace(&hash);
        }
    }
}

pub(crate) fn process_rejected_transactions(
    mempool: &Mutex<CoreMempool>,
    transactions: Vec<RejectedTransactionSummary>,
) {
    let mut pool = mempool.lock();

    let tracing_enabled =
        aptos_transaction_tracing::store::TransactionTraceStore::global().is_enabled();
    let mut traced_reject_hashes = Vec::new();

    for transaction in transactions {
        pool.reject_transaction(
            &transaction.sender,
            transaction.replay_protector,
            &transaction.hash,
            &transaction.reason,
        );
        if tracing_enabled {
            traced_reject_hashes.push(transaction.hash);
        }
    }

    // 释放 mempool 锁后再 finalize reject trace，避免 tracing 路径阻塞核心池。
    drop(pool);
    if !traced_reject_hashes.is_empty() {
        let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
        for hash in traced_reject_hashes {
            store.record_stage(
                &hash,
                aptos_transaction_tracing::types::TransactionStage::MempoolReject,
            );
            store.finalize_trace(&hash);
        }
    }
}

/// 处理链上 reconfiguration 通知，并用新配置重启交易校验器。
///
/// validator restart 会刷新 VM 校验所需的链上配置。随后读取 consensus config 来决定
/// 是否继续在 validator network 内进行传统 shared mempool 广播；Quorum Store 或 DAG
/// 开启时会关闭该广播路径。
pub(crate) async fn process_config_update<V, P>(
    config_update: OnChainConfigPayload<P>,
    validator: Arc<RwLock<V>>,
    broadcast_within_validator_network: Arc<RwLock<bool>>,
) where
    V: TransactionValidation,
    P: OnChainConfigProvider,
{
    info!(LogSchema::event_log(
        LogEntry::ReconfigUpdate,
        LogEvent::Process
    ));

    if let Err(e) = validator.write().restart() {
        counters::VM_RECONFIG_UPDATE_FAIL_COUNT.inc();
        error!(LogSchema::event_log(LogEntry::ReconfigUpdate, LogEvent::VMUpdateFail).error(&e));
    }

    let consensus_config: anyhow::Result<OnChainConsensusConfig> = config_update.get();
    match consensus_config {
        Ok(consensus_config) => {
            *broadcast_within_validator_network.write() =
                !consensus_config.quorum_store_enabled() && !consensus_config.is_dag_enabled()
        },
        Err(e) => {
            error!(
                "Failed to read on-chain consensus config, keeping value broadcast_within_validator_network={}: {}",
                *broadcast_within_validator_network.read(),
                e
            );
        },
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_crypto::{ed25519::Ed25519PrivateKey, PrivateKey, SigningKey, Uniform};
    use aptos_time_service::MockTimeService;
    use aptos_transaction_filters::transaction_filter::TransactionFilter;
    use aptos_types::{
        chain_id::ChainId,
        transaction::{RawTransaction, Script, TransactionPayload},
    };

    #[test]
    fn test_filter_transactions() {
        // 构造测试交易集合，后续用 sender filter 拒绝首尾两笔。
        let transactions = create_test_transactions(10);

        // 开启过滤配置，并指定第一笔和最后一笔交易的 sender 被拒绝。
        let transaction_filter = TransactionFilter::empty()
            .add_sender_filter(false, transactions[0].0.sender())
            .add_sender_filter(false, transactions[9].0.sender());
        let transaction_filter_config = TransactionFilterConfig::new(true, transaction_filter);

        // 执行过滤，并收集被拒绝交易的状态。
        let mut statuses = vec![];
        let filtered_transactions = filter_transactions(
            &transaction_filter_config,
            transactions.clone(),
            &mut statuses,
        );

        // 验证首尾交易被过滤，其余交易保留原顺序和元数据。
        assert_eq!(filtered_transactions.len(), 8);
        assert!(!filtered_transactions.contains(&transactions[0]));
        assert!(!filtered_transactions.contains(&transactions[9]));

        // 验证状态列表与被过滤交易一一对应。
        assert_eq!(statuses.len(), 2);
        verify_rejected_status(statuses[0].clone(), transactions[0].0.clone());
        verify_rejected_status(statuses[1].clone(), transactions[9].0.clone());
    }

    #[test]
    fn test_filter_transactions_disabled() {
        // 构造测试交易集合。
        let num_transactions = 10;
        let transactions = create_test_transactions(num_transactions);

        // 即使 filter 内容会拒绝全部交易，只要配置关闭，就必须保留所有输入。
        let transaction_filter = TransactionFilter::empty().add_all_filter(false); // 拒绝全部交易。
        let transaction_filter_config = TransactionFilterConfig::new(false, transaction_filter);

        // 执行过滤关闭路径。
        let mut statuses = vec![];
        let filtered_transactions = filter_transactions(
            &transaction_filter_config,
            transactions.clone(),
            &mut statuses,
        );

        // 验证所有交易都被保留，且没有生成拒绝状态。
        assert_eq!(filtered_transactions.len(), num_transactions);
        assert!(statuses.is_empty());
        for transaction in transactions {
            assert!(filtered_transactions.contains(&transaction));
        }
    }

    #[test]
    fn test_filter_transactions_empty() {
        // 构造测试交易集合。
        let num_transactions = 10;
        let transactions = create_test_transactions(num_transactions);

        // 开启过滤但使用空 filter，语义是允许全部交易通过。
        let transaction_filter = TransactionFilter::empty(); // 允许全部交易。
        let transaction_filter_config = TransactionFilterConfig::new(true, transaction_filter);

        // 执行空 filter 路径。
        let mut statuses = vec![];
        let filtered_transactions = filter_transactions(
            &transaction_filter_config,
            transactions.clone(),
            &mut statuses,
        );

        // 验证空 filter 不产生拒绝状态。
        assert_eq!(filtered_transactions.len(), num_transactions);
        assert!(statuses.is_empty());
        for transaction in transactions {
            assert!(filtered_transactions.contains(&transaction));
        }
    }

    #[test]
    fn test_rate_limit_transactions() {
        // 构造超过单 peer 限流容量的交易集合。
        let num_transactions = 10;
        let transactions = create_test_transactions(num_transactions);

        // 配置 5 TPS，因此初始 bucket 只允许前 5 笔通过。
        let inbound_rate_limit_tps_per_peer = Some(5);
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());

        // 对同一个 peer 应用限流。
        let mut statuses = vec![];
        let allowed_transactions = rate_limit_transactions(
            inbound_peer_rate_limiters,
            inbound_rate_limit_tps_per_peer,
            &Some(PeerNetworkId::random()),
            TimeService::real(),
            transactions.clone(),
            &mut statuses,
        );

        // 验证只有前 5 笔获得 token。
        assert_eq!(allowed_transactions.len(), 5);
        for transaction in &transactions[..5] {
            assert!(allowed_transactions.contains(transaction));
        }

        // 验证后 5 笔被标记为 `RateLimited`。
        assert_eq!(statuses.len(), 5);
        for (i, transaction) in transactions[5..].iter().enumerate() {
            verify_rate_limited_status(statuses[i].clone(), transaction.0.clone());
        }
    }

    #[test]
    fn test_rate_limit_transactions_no_limit_configured() {
        // 构造测试交易集合。
        let num_transactions = 10;
        let transactions = create_test_transactions(num_transactions);

        // 不配置限流时应走快路径，所有交易原样返回。
        let inbound_rate_limit_tps_per_peer = None;
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());

        // 执行限流函数，但配置为空。
        let mut statuses = vec![];
        let allowed_transactions = rate_limit_transactions(
            inbound_peer_rate_limiters,
            inbound_rate_limit_tps_per_peer,
            &Some(PeerNetworkId::random()),
            TimeService::real(),
            transactions.clone(),
            &mut statuses,
        );

        // 验证没有任何交易被限流。
        assert_eq!(allowed_transactions.len(), num_transactions);
        assert!(statuses.is_empty());
        for transaction in &transactions {
            assert!(allowed_transactions.contains(transaction));
        }
    }

    #[test]
    fn test_rate_limit_transactions_no_peer() {
        // 构造测试交易集合。
        let num_transactions = 10;
        let transactions = create_test_transactions(num_transactions);

        // 即使配置了限流，没有 peer id 时也不能创建 per-peer bucket。
        let inbound_rate_limit_tps_per_peer = Some(5);
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());

        // 模拟本地提交或缺失 peer 的路径。
        let mut statuses = vec![];
        let allowed_transactions = rate_limit_transactions(
            inbound_peer_rate_limiters,
            inbound_rate_limit_tps_per_peer,
            &None,
            TimeService::real(),
            transactions.clone(),
            &mut statuses,
        );

        // 验证缺少 peer 时所有交易通过。
        assert_eq!(allowed_transactions.len(), num_transactions);
        assert!(statuses.is_empty());
        for transaction in &transactions {
            assert!(allowed_transactions.contains(transaction));
        }
    }

    #[test]
    fn test_rate_limit_transactions_multiple_peers() {
        // 分别为两个 peer 构造交易，验证 token bucket 互不影响。
        let num_transactions = 7;
        let transactions_peer_a = create_test_transactions(num_transactions);
        let transactions_peer_b = create_test_transactions(num_transactions);

        // 每个 peer 独立拥有 5 TPS 限流。
        let inbound_rate_limit_tps_per_peer = Some(5);
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());
        let peer_network_id_a = Some(PeerNetworkId::random());
        let peer_network_id_b = Some(PeerNetworkId::random());

        // 先消耗 peer A 的 bucket。
        let mut statuses_a = vec![];
        let allowed_a = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &peer_network_id_a,
            TimeService::real(),
            transactions_peer_a.clone(),
            &mut statuses_a,
        );

        // 再消耗 peer B 的 bucket，应不受 peer A 影响。
        let mut statuses_b = vec![];
        let allowed_b = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &peer_network_id_b,
            TimeService::real(),
            transactions_peer_b.clone(),
            &mut statuses_b,
        );

        // 验证两个 peer 各自只有 5 笔通过、2 笔限流。
        assert_eq!(allowed_a.len(), 5);
        assert_eq!(statuses_a.len(), 2);
        assert_eq!(allowed_b.len(), 5);
        assert_eq!(statuses_b.len(), 2);

        // 验证为两个 peer 分别创建了 token bucket。
        assert_eq!(inbound_peer_rate_limiters.len(), 2);

        // 验证两个 peer 的限流状态分别对应各自被拒绝的交易。
        for (i, transaction) in transactions_peer_a[5..].iter().enumerate() {
            verify_rate_limited_status(statuses_a[i].clone(), transaction.0.clone());
        }
        for (i, transaction) in transactions_peer_b[5..].iter().enumerate() {
            verify_rate_limited_status(statuses_b[i].clone(), transaction.0.clone());
        }
    }

    #[test]
    fn test_rate_limiter_cleanup_on_peer_disconnect() {
        // 为两个 peer 预先创建并填充 limiter。
        let inbound_rate_limit_tps_per_peer = Some(5);
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());
        let peer_a = PeerNetworkId::random();
        let peer_b = PeerNetworkId::random();

        // 消耗两个 peer 的初始 token。
        for peer in [&peer_a, &peer_b] {
            let allowed = rate_limit_transactions(
                inbound_peer_rate_limiters.clone(),
                inbound_rate_limit_tps_per_peer,
                &Some(*peer),
                TimeService::real(),
                create_test_transactions(5),
                &mut vec![],
            );
            assert_eq!(allowed.len(), 5);
        }
        assert_eq!(inbound_peer_rate_limiters.len(), 2);

        // 模拟 peer A 断连时 coordinator 删除对应 limiter。
        inbound_peer_rate_limiters.remove(&peer_a);

        // 验证只剩 peer B 的 limiter。
        assert_eq!(inbound_peer_rate_limiters.len(), 1);
        assert!(inbound_peer_rate_limiters.contains_key(&peer_b));

        // peer A 重连后应获得新的 token bucket，不继承断连前耗尽的状态。
        let mut statuses = vec![];
        let allowed = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &Some(peer_a),
            TimeService::real(),
            create_test_transactions(5),
            &mut statuses,
        );
        assert_eq!(allowed.len(), 5);
        assert!(statuses.is_empty());
    }

    #[test]
    fn test_rate_limit_transactions_time_based_refill() {
        // 使用 mock time service 手动推进时间，验证 token bucket 按时间补充。
        let mock_time_service = MockTimeService::new();
        let time_service = TimeService::from_mock(mock_time_service.clone());

        // 配置 5 TPS，并固定在同一个 peer 上测试。
        let inbound_rate_limit_tps_per_peer = Some(5);
        let inbound_peer_rate_limiters = Arc::new(DashMap::new());
        let peer_network_id = Some(PeerNetworkId::random());

        // 第一批 5 笔交易应消耗初始 token 并全部通过。
        let transactions = create_test_transactions(5);
        let mut statuses = vec![];
        let allowed = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &peer_network_id,
            time_service.clone(),
            transactions.clone(),
            &mut statuses,
        );
        assert_eq!(allowed.len(), 5);
        assert!(statuses.is_empty());

        // 未推进时间前再次提交 5 笔，应全部被限流。
        let mut statuses = vec![];
        let allowed = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &peer_network_id,
            time_service.clone(),
            transactions.clone(),
            &mut statuses,
        );
        assert!(allowed.is_empty());
        assert_eq!(statuses.len(), 5);

        // 推进 1 秒，让 bucket 按 5 TPS 补充 token。
        mock_time_service.advance_secs(1);

        // 8 笔中只有补充的 5 个 token 可以通过。
        let transactions = create_test_transactions(8);
        let mut statuses = vec![];
        let allowed = rate_limit_transactions(
            inbound_peer_rate_limiters.clone(),
            inbound_rate_limit_tps_per_peer,
            &peer_network_id,
            time_service.clone(),
            transactions,
            &mut statuses,
        );
        assert_eq!(allowed.len(), 5);
        assert_eq!(statuses.len(), 3);
    }

    fn create_raw_transaction() -> RawTransaction {
        RawTransaction::new(
            AccountAddress::random(),
            0,
            TransactionPayload::Script(Script::new(vec![], vec![], vec![])),
            0,
            0,
            0,
            ChainId::new(10),
        )
    }

    fn create_signed_transaction() -> SignedTransaction {
        let raw_transaction = create_raw_transaction();
        let private_key_1 = Ed25519PrivateKey::generate_for_testing();
        let signature = private_key_1.sign(&raw_transaction).unwrap();

        SignedTransaction::new(
            raw_transaction.clone(),
            private_key_1.public_key(),
            signature.clone(),
        )
    }

    fn create_test_transactions(
        num_transactions: usize,
    ) -> Vec<(
        SignedTransaction,
        Option<u64>,
        Option<BroadcastPeerPriority>,
    )> {
        let mut transactions = vec![];
        for _ in 0..num_transactions {
            let transaction = create_signed_transaction();
            transactions.push((transaction, None, Some(BroadcastPeerPriority::Primary)));
        }
        transactions
    }

    fn verify_rejected_status(
        status: (SignedTransaction, (MempoolStatus, Option<StatusCode>)),
        transaction: SignedTransaction,
    ) {
        let rejected_status = MempoolStatus::new(MempoolStatusCode::RejectedByFilter);
        assert_eq!(status, (transaction, (rejected_status, None)));
    }

    fn verify_rate_limited_status(
        status: (SignedTransaction, (MempoolStatus, Option<StatusCode>)),
        transaction: SignedTransaction,
    ) {
        let rate_limited_status = MempoolStatus::new(MempoolStatusCode::RateLimited);
        assert_eq!(status, (transaction, (rate_limited_status, None)));
    }
}
