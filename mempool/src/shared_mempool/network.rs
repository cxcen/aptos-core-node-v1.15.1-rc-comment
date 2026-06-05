// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! mempool 与网络层之间的传播桥接。
//!
//! 本模块维护每个上游 peer 的广播进度、未确认消息、重试集合和 backoff 状态。
//! `SharedMempool` 的主循环在连接视图变化、定时广播、ACK 到达和网络发送时调用这里；
//! 网络层只负责交付 `MempoolSyncMsg`，不会回滚本地 `CoreMempool` 中已经接收的交易。
//!
//! 安全不变量依赖外层锁和消息编号：
//! - `sync_states` 由 `RwLock` 保护，peer 的 linked/unlinked 状态只在连接更新路径改变。
//! - `MempoolMessageId` 编码 timeline 范围，ACK、retry 和过期重发都以该范围重新读取当前池状态。
//! - 网络失败只影响传播进度和指标；交易所有权仍由本地 mempool/调用方持有。

use crate::{
    counters,
    logging::{LogEntry, LogEvent, LogSchema},
    shared_mempool::{
        priority::PrioritizedPeersState,
        tasks,
        types::{
            notify_subscribers, MempoolMessageId, MempoolSenderBucket, PeerSyncState,
            SharedMempool, SharedMempoolNotification,
        },
    },
};
use aptos_config::{
    config::{MempoolConfig, NodeType},
    network_id::PeerNetworkId,
};
use aptos_infallible::RwLock;
use aptos_logger::prelude::*;
use aptos_netcore::transport::ConnectionOrigin;
use aptos_network::{
    application::{error::Error, interface::NetworkClientInterface, metadata::PeerMetadata},
    transport::ConnectionMetadata,
};
use aptos_time_service::TimeService;
use aptos_types::transaction::SignedTransaction;
use aptos_vm_validator::vm_validator::TransactionValidation;
use fail::fail_point;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt::Display,
    ops::Add,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::{Duration, Instant, SystemTime},
};
use thiserror::Error;

/// mempool 节点之间交换交易和 ACK 的网络载荷。
///
/// 该枚举只描述跨节点协议消息，不代表交易已经被远端接受、排序或执行。
/// 发送方需要通过 `message_id` 把 ACK 与本地未确认广播关联起来；接收方可以用
/// `retry` 和 `backoff` 影响后续调度，但不能直接修改发送方的本地交易池。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum MempoolSyncMsg {
    /// 发送方发出的交易广播请求。
    BroadcastTransactionsRequest {
        /// 同步请求的唯一标识。
        ///
        /// 发送方用它定位本次广播覆盖的 timeline 范围，并在 ACK、过期重发和指标中关联同一批交易。
        message_id: MempoolMessageId,
        transactions: Vec<SignedTransaction>,
    },
    /// 接收方返回的广播确认。
    ///
    /// ACK 只确认远端已经处理过这条广播消息；其中的交易可能因为容量、校验或排序状态仍需后续重试。
    BroadcastTransactionsResponse {
        message_id: MempoolMessageId,
        /// 接收方请求发送方稍后重发同一 `message_id` 覆盖的交易。
        ///
        /// 这通常表示交易当前没有进入远端 mempool，但并非永久无效；发送方会把消息放入 retry 集合。
        retry: bool,
        /// 接收方的背压信号。
        ///
        /// 例如远端 mempool 已满或处理不过来时会设置该值。发送方进入 backoff 后，只会执行被显式安排为
        /// backoff 的广播，从而至少让一次降速调度真正生效。
        backoff: bool,
    },
    /// 带本地 ready 时间和 peer 优先级的广播请求。
    ///
    /// 该格式用于观测交易从当前节点进入上游节点的传播延迟，同时保留 fullnode 的 primary/failover
    /// 分配结果，方便接收端和指标区分正常路径与故障转移路径。
    BroadcastTransactionsRequestWithReadyTime {
        /// 同步请求的唯一标识，语义与 `BroadcastTransactionsRequest` 相同。
        message_id: MempoolMessageId,
        /// 每笔交易携带它在当前节点进入可广播状态的毫秒时间戳。
        ///
        /// 上游节点可以用 `SystemTime::now() - ready_time` 估算端到端传播耗时。时间戳只用于观测，
        /// 不参与交易排序、安全校验或重放保护。
        transactions: Vec<(SignedTransaction, u64, BroadcastPeerPriority)>,
    },
}

#[derive(Debug, Error)]
pub enum BroadcastError {
    #[error("Peer {0} NetworkError: '{1}'")]
    NetworkError(PeerNetworkId, anyhow::Error),
    #[error("Peer {0} has no transactions to broadcast")]
    NoTransactions(PeerNetworkId),
    #[error("Peer {0} not found")]
    PeerNotFound(PeerNetworkId),
    #[error("Peer {0} not prioritized, priority: {1}")]
    PeerNotPrioritized(PeerNetworkId, usize),
    #[error("Peer {0} not scheduled for backoff")]
    PeerNotScheduled(PeerNetworkId),
    #[error("Peer {0} is over the limit for pending broadcasts")]
    TooManyPendingBroadcasts(PeerNetworkId),
}

impl BroadcastError {
    /// 返回用于指标聚合的稳定错误标签。
    ///
    /// 标签刻意不包含 peer、message id 或错误文本，避免高基数指标把瞬时网络状态放大成存储压力。
    pub fn get_label(&self) -> &'static str {
        match self {
            Self::NetworkError(_, _) => "network_error",
            Self::NoTransactions(_) => "no_transactions",
            Self::PeerNotFound(_) => "peer_not_found",
            Self::PeerNotPrioritized(_, _) => "peer_not_prioritized",
            Self::PeerNotScheduled(_) => "peer_not_scheduled",
            Self::TooManyPendingBroadcasts(_) => "too_many_pending_broadcasts",
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
pub enum BroadcastPeerPriority {
    Primary,
    Failover,
}

impl Display for BroadcastPeerPriority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            BroadcastPeerPriority::Primary => write!(f, "Primary"),
            BroadcastPeerPriority::Failover => write!(f, "Failover"),
        }
    }
}

#[derive(Clone, Debug)]
pub(crate) struct MempoolNetworkInterface<NetworkClient> {
    network_client: NetworkClient,
    sync_states: Arc<RwLock<HashMap<PeerNetworkId, PeerSyncState>>>,
    node_type: NodeType,
    mempool_config: MempoolConfig,
    prioritized_peers_state: PrioritizedPeersState,
    pub num_mempool_txns_received_since_peers_updated: u64,
    pub num_committed_txns_received_since_peers_updated: Arc<AtomicU64>,
}

impl<NetworkClient: NetworkClientInterface<MempoolSyncMsg>> MempoolNetworkInterface<NetworkClient> {
    pub(crate) fn new(
        network_client: NetworkClient,
        node_type: NodeType,
        mempool_config: MempoolConfig,
    ) -> MempoolNetworkInterface<NetworkClient> {
        let prioritized_peers_state =
            PrioritizedPeersState::new(mempool_config.clone(), node_type, TimeService::real());
        Self {
            network_client,
            sync_states: Arc::new(RwLock::new(HashMap::new())),
            node_type,
            mempool_config,
            prioritized_peers_state,
            num_mempool_txns_received_since_peers_updated: 0,
            num_committed_txns_received_since_peers_updated: Arc::new(AtomicU64::new(0)),
        }
    }

    /// 计算本地广播状态需要新增和移除的上游 peer。
    ///
    /// 这里只持有读锁比较连接快照，不修改 `sync_states`。新增 peer 会携带连接元数据，用于判断它是否是
    /// 当前节点的上游；待移除 peer 只按 `PeerNetworkId` 返回，真正释放状态由写锁路径完成。
    fn get_upstream_peers_to_add_and_disable(
        &self,
        updated_peers: &HashMap<PeerNetworkId, PeerMetadata>,
    ) -> (Vec<(PeerNetworkId, ConnectionMetadata)>, Vec<PeerNetworkId>) {
        let sync_states = self.sync_states.read();
        let to_disable: Vec<_> = sync_states
            .keys()
            .filter(|previous_peer| !updated_peers.contains_key(previous_peer))
            .copied()
            .collect();
        let to_add: Vec<_> = updated_peers
            .iter()
            .filter(|(peer, _)| !sync_states.contains_key(peer))
            .map(|(peer, metadata)| (*peer, metadata.get_connection_metadata()))
            .filter(|(peer, metadata)| self.is_upstream_peer(peer, Some(metadata)))
            .collect();
        (to_add, to_disable)
    }

    /// 应用上游 peer 的新增和移除结果。
    ///
    /// 新增时为每个 peer 初始化独立的 `PeerSyncState`，其中包含每个 sender bucket 的 timeline 游标。
    /// 移除时释放未确认广播和 retry/backoff 状态；这些状态只描述网络传播进度，不拥有交易本体。
    fn add_and_disable_upstream_peers(
        &self,
        to_add: &[(PeerNetworkId, ConnectionMetadata)],
        to_disable: &[PeerNetworkId],
    ) {
        // 没有连接变更时直接返回，避免无意义地获取写锁和刷新 active peer 指标。
        if to_add.is_empty() && to_disable.is_empty() {
            return;
        }

        // 有变更时才写入 `sync_states`，保证 peer 状态的创建/销毁与 active peer 指标同步推进。
        let mut sync_states = self.sync_states.write();
        for (peer, _) in to_add.iter().cloned() {
            counters::active_upstream_peers(&peer.network_id()).inc();
            sync_states.insert(
                peer,
                PeerSyncState::new(
                    self.mempool_config.broadcast_buckets.len(),
                    self.mempool_config.num_sender_buckets,
                ),
            );
        }
        for peer in to_disable {
            // 断开的 peer 后续重新连接时会重新创建状态；这里释放旧的未确认广播，避免把旧连接的 ACK
            // 误关联到新连接上。
            if sync_states.remove(peer).is_some() {
                counters::active_upstream_peers(&peer.network_id()).dec();
            }
        }
    }

    /// 根据最新连接视图更新可广播 peer 集合。
    ///
    /// 返回值中的新增 peer 需要由调用方启动定时广播，移除 peer 需要调用方停止后续调度。
    /// 该函数只改变网络传播状态，不会从 `CoreMempool` 删除交易。
    pub fn update_peers(
        &mut self,
        all_connected_peers: &HashMap<PeerNetworkId, PeerMetadata>,
    ) -> (Vec<PeerNetworkId>, Vec<PeerNetworkId>) {
        // 先用读锁计算差异，缩短后续写锁持有时间。
        let (to_add, to_disable) = self.get_upstream_peers_to_add_and_disable(all_connected_peers);

        if !to_add.is_empty() || !to_disable.is_empty() {
            info!(
                "Mempool peers added: {:?}, Mempool peers disabled: {:?}",
                to_add.iter().map(|(peer, _)| peer).collect::<Vec<_>>(),
                to_disable
            );
        }

        // 真正创建/释放 peer 状态时再进入写锁。
        self.add_and_disable_upstream_peers(&to_add, &to_disable);

        // 使用 peer 优先级比较器刷新 fullnode 的 sender bucket 分配。
        // 即使连接集合没有变化也要调用：peer monitoring 元数据可能已经更新，例如 ping 延迟变化会影响
        // primary/failover 选择。
        let peers_changed = !to_add.is_empty() || !to_disable.is_empty();
        self.update_prioritized_peers(all_connected_peers, peers_changed);

        (to_add.iter().map(|(peer, _)| *peer).collect(), to_disable)
    }

    /// 刷新 fullnode 到上游 peer 的优先级和 sender bucket 分配。
    ///
    /// validator 网络不做该分配：validator 之间所有 peer 都按 primary 传播。fullnode 使用近期 mempool
    /// 收到交易数、已提交交易数和 peer monitoring 元数据来重新评估 primary/failover，避免把所有流量压到
    /// 同一个上游。
    fn update_prioritized_peers(
        &mut self,
        all_connected_peers: &HashMap<PeerNetworkId, PeerMetadata>,
        peers_changed: bool,
    ) {
        // 只有 fullnode 需要为上游排序，例如 VFN 和 PFN；validator 网络所有上游都参与传播。
        if self.node_type.is_validator() {
            return;
        }

        // 优先级状态有自己的更新节流策略；未到更新时间时直接返回，避免频繁重排导致广播路径抖动。
        if !self.prioritized_peers_state.ready_for_update(peers_changed) {
            return;
        }

        // 先复制 peer id，再读取连接快照中的监控元数据，避免在排序逻辑中长时间持有 `sync_states` 锁。
        let peer_network_ids: Vec<_> = self.sync_states.read().keys().cloned().collect();
        let peers_and_metadata: Vec<_> = peer_network_ids
            .iter()
            .map(|peer| {
                // peer monitoring 元数据可能不存在；比较器需要把缺失值当成未知健康度处理。
                let monitoring_metadata = all_connected_peers
                    .get(peer)
                    .map(|metadata| metadata.get_peer_monitoring_metadata());

                // 将 peer 与对应元数据一起交给优先级状态机。
                (*peer, monitoring_metadata)
            })
            .collect();

        // `Relaxed` 读取的提交计数只参与启发式排序和指标，不承担与 mempool 状态的正确性同步。
        self.prioritized_peers_state.update_prioritized_peers(
            peers_and_metadata,
            self.num_mempool_txns_received_since_peers_updated,
            self.num_committed_txns_received_since_peers_updated
                .load(Ordering::Relaxed),
        );

        // 重置窗口计数。`SeqCst` 让跨线程观察到一个保守的全局复位顺序，便于调试和指标解释；
        // 交易可见性仍由 mempool 锁和消息通道保证，而不是由这个原子计数器保证。
        self.num_mempool_txns_received_since_peers_updated = 0;
        self.num_committed_txns_received_since_peers_updated
            .store(0, Ordering::SeqCst);
    }

    pub fn is_validator(&self) -> bool {
        self.node_type.is_validator()
    }

    pub fn is_upstream_peer(
        &self,
        peer: &PeerNetworkId,
        metadata: Option<&ConnectionMetadata>,
    ) -> bool {
        // validator P2P 网络中所有已连接节点都可作为上游。
        if peer.network_id().is_validator_network() {
            return true;
        }

        // 非 P2P 网络只把出站连接视为上游；没有连接元数据时退回到本地是否已经维护同步状态。
        if let Some(metadata) = metadata {
            metadata.origin == ConnectionOrigin::Outbound
        } else {
            self.sync_states_exists(peer)
        }
    }

    pub fn process_broadcast_ack(
        &self,
        peer: PeerNetworkId,
        message_id: MempoolMessageId,
        retry: bool,
        backoff: bool,
        timestamp: SystemTime,
    ) {
        let mut sync_states = self.sync_states.write();

        let sync_state = if let Some(state) = sync_states.get_mut(&peer) {
            state
        } else {
            counters::invalid_ack_inc(peer.network_id(), counters::UNKNOWN_PEER);
            return;
        };

        if let Some(sent_timestamp) = sync_state.broadcast_info.sent_messages.remove(&message_id) {
            let rtt = timestamp
                .duration_since(sent_timestamp)
                .expect("failed to calculate mempool broadcast RTT");

            let network_id = peer.network_id();
            counters::SHARED_MEMPOOL_BROADCAST_RTT
                .with_label_values(&[network_id.as_str()])
                .observe(rtt.as_secs_f64());

            counters::shared_mempool_pending_broadcasts(&peer).dec();
        } else {
            trace!(
                LogSchema::new(LogEntry::ReceiveACK)
                    .peer(&peer)
                    .message_id(&message_id),
                "request ID does not exist or expired"
            );
            return;
        }

        trace!(
            LogSchema::new(LogEntry::ReceiveACK)
                .peer(&peer)
                .message_id(&message_id)
                .backpressure(backoff),
            retry = retry,
        );
        tasks::update_ack_counter(&peer, counters::RECEIVED_LABEL, retry, backoff);

        if retry {
            sync_state.broadcast_info.retry_messages.insert(message_id);
        }

        // backoff 只能由一次“按 backoff 调度”的广播关闭。
        // 这样可以保证远端背压请求至少影响一次实际调度；普通定时广播即使已经排队，也不能绕过该降速。
        if backoff {
            sync_state.broadcast_info.backoff_mode = true;
        }
    }

    pub fn is_backoff_mode(&self, peer: &PeerNetworkId) -> bool {
        if let Some(state) = self.sync_states.write().get(peer) {
            state.broadcast_info.backoff_mode
        } else {
            // 未维护同步状态说明该 peer 当前不可广播；调用方不需要再额外按 backoff 延迟。
            false
        }
    }

    /// 选择下一批要发给指定 peer 的交易。
    ///
    /// 批次优先级分三类：
    /// - `Expired`：之前广播后在配置窗口内没有收到 ACK，需要从当前 mempool 状态重新读取并重发。
    /// - `Retry`：远端 ACK 明确要求稍后重试，说明交易可能在远端临时被拒绝。
    /// - `New`：没有待处理的过期或重试批次时，继续从 peer 对应的 timeline 游标读取新交易。
    ///
    /// 函数会在持有 `sync_states` 写锁期间短暂读取 mempool 锁，以便把未确认消息和 retry 集合与最新提交状态对齐。
    /// 若交易已通过其他 peer 提交，本次广播不会再跟踪该消息。
    fn determine_broadcast_batch<TransactionValidator: TransactionValidation>(
        &self,
        peer: PeerNetworkId,
        scheduled_backoff: bool,
        smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    ) -> Result<
        (
            MempoolMessageId,
            Vec<(SignedTransaction, u64, BroadcastPeerPriority)>,
            Option<&str>,
        ),
        BroadcastError,
    > {
        let mut sync_states = self.sync_states.write();
        // 没有 peer 状态时不能广播；连接可能已经断开，调用方应停止该 peer 的调度任务。
        let state = sync_states
            .get_mut(&peer)
            .ok_or_else(|| BroadcastError::PeerNotFound(peer))?;

        // peer 处于 backoff 时，只允许执行被显式标记为 backoff 的调度。
        // 这处理了竞态：普通广播 future 可能在 ACK 设置 backoff 之前已经排队，但它不应抢先发送并抵消背压。
        if state.broadcast_info.backoff_mode && !scheduled_backoff {
            return Err(BroadcastError::PeerNotScheduled(peer));
        }

        // 将 peer 的未确认广播与最新 mempool 状态对齐。
        // pending 或 retry 批次中的交易可能已经通过其他 peer 被提交；一旦对应 timeline 范围为空，
        // 继续等待 ACK 没有意义，也不应让旧 message id 阻塞后续广播。
        let mempool = smp.mempool.lock();
        state.broadcast_info.sent_messages = state
            .broadcast_info
            .sent_messages
            .clone()
            .into_iter()
            .filter(|(message_id, _batch)| {
                !mempool
                    .timeline_range_of_message(message_id.decode())
                    .is_empty()
            })
            .collect::<BTreeMap<MempoolMessageId, SystemTime>>();
        state.broadcast_info.retry_messages = state
            .broadcast_info
            .retry_messages
            .clone()
            .into_iter()
            .filter(|message_id| {
                !mempool
                    .timeline_range_of_message(message_id.decode())
                    .is_empty()
            })
            .collect::<BTreeSet<MempoolMessageId>>();

        // 优先查找需要重发的批次：
        // 1. 在配置窗口内没有收到 ACK 的批次。
        // 2. 之前 ACK 标记为 retriable 的批次。
        let mut pending_broadcasts = 0;
        let mut expired_message_id = None;

        // 找到 timeline 索引中最早过期的消息。
        // `sent_messages` 按 timeline 索引递减排序；遍历时同时统计尚未过期且未 ACK 的广播数。
        for (message, sent_time) in state.broadcast_info.sent_messages.iter() {
            let deadline = sent_time.add(Duration::from_millis(
                self.mempool_config.shared_mempool_ack_timeout_ms,
            ));
            if SystemTime::now().duration_since(deadline).is_ok() {
                expired_message_id = Some(message);
            } else {
                pending_broadcasts += 1;
            }

            // 单个 peer 同时允许存在的未 ACK 广播上限。
            // 达到上限时停止发送新批次，直到收到 ACK 或已有广播过期。这个限制保护本地网络发送队列和远端
            // mempool，避免在远端慢处理时继续堆积出站流量。
            if pending_broadcasts >= self.mempool_config.max_broadcasts_per_peer {
                return Err(BroadcastError::TooManyPendingBroadcasts(peer));
            }
        }
        let retry_message_id = state.broadcast_info.retry_messages.iter().next_back();

        let (message_id, transactions, metric_label) =
            match std::cmp::max(expired_message_id, retry_message_id) {
                Some(message_id) => {
                    let metric_label = if Some(message_id) == expired_message_id {
                        Some(counters::EXPIRED_BROADCAST_LABEL)
                    } else {
                        Some(counters::RETRY_BROADCAST_LABEL)
                    };

                    let txns = message_id
                        .decode()
                        .into_iter()
                        .flat_map(|(sender_bucket, start_end_pairs)| {
                            if self.node_type.is_validator() {
                                mempool
                                    .timeline_range(sender_bucket, start_end_pairs)
                                    .into_iter()
                                    .map(|(txn, ready_time)| {
                                        (txn, ready_time, BroadcastPeerPriority::Primary)
                                    })
                                    .collect::<Vec<_>>()
                            } else {
                                self.prioritized_peers_state
                                    .get_sender_bucket_priority_for_peer(&peer, sender_bucket)
                                    .map_or_else(Vec::new, |priority| {
                                        mempool
                                            .timeline_range(sender_bucket, start_end_pairs)
                                            .into_iter()
                                            .map(|(txn, ready_time)| {
                                                (txn, ready_time, priority.clone())
                                            })
                                            .collect::<Vec<_>>()
                                    })
                            }
                        })
                        .collect::<Vec<_>>();
                    (message_id.clone(), txns, metric_label)
                },
                None => {
                    // 没有过期/重试批次时，按当前 timeline 游标构造新广播。

                    // fullnode 若没有给该 peer 分配任何 sender bucket，则不能向它发送新交易。
                    let mut sender_buckets: Vec<(MempoolSenderBucket, BroadcastPeerPriority)> =
                        if self.node_type.is_validator() {
                            (0..self.mempool_config.num_sender_buckets)
                                .map(|sender_bucket| {
                                    (sender_bucket, BroadcastPeerPriority::Primary)
                                })
                                .collect()
                        } else {
                            self.prioritized_peers_state
                                .get_sender_buckets_for_peer(&peer)
                                .ok_or_else(|| {
                                    BroadcastError::PeerNotPrioritized(
                                        peer,
                                        self.prioritized_peers_state.get_peer_priority(&peer),
                                    )
                                })?
                                .clone()
                                .into_iter()
                                .collect()
                        };
                    // 按 peer 优先级排序 sender bucket，primary 优先读取；failover 只读取已经超过故障转移延迟的交易。
                    sender_buckets.sort_by(|(_, priority_a), (_, priority_b)| {
                        if priority_a == priority_b {
                            std::cmp::Ordering::Equal
                        } else if *priority_a == BroadcastPeerPriority::Primary {
                            std::cmp::Ordering::Less
                        } else {
                            std::cmp::Ordering::Greater
                        }
                    });
                    let max_txns = self.mempool_config.shared_mempool_batch_size;
                    let mut output_txns = vec![];
                    let mut output_updates = vec![];
                    for (sender_bucket, peer_priority) in sender_buckets {
                        let before = match peer_priority {
                            BroadcastPeerPriority::Primary => None,
                            BroadcastPeerPriority::Failover => Some(
                                Instant::now()
                                    - Duration::from_millis(
                                        self.mempool_config.shared_mempool_failover_delay_ms,
                                    ),
                            ),
                        };
                        if max_txns > 0 {
                            let old_timeline_id = state.timelines.get(&sender_bucket).unwrap();
                            let (txns, new_timeline_id) = mempool.read_timeline(
                                sender_bucket,
                                old_timeline_id,
                                max_txns,
                                before,
                                peer_priority.clone(),
                            );
                            output_txns.extend(
                                txns.into_iter()
                                    .map(|(txn, ready_time)| {
                                        (txn, ready_time, peer_priority.clone())
                                    })
                                    .collect::<Vec<_>>(),
                            );
                            output_updates
                                .push((sender_bucket, (old_timeline_id.clone(), new_timeline_id)));
                        }
                    }
                    (
                        MempoolMessageId::from_timeline_ids(output_updates),
                        output_txns,
                        None,
                    )
                },
            };

        if transactions.is_empty() {
            return Err(BroadcastError::NoTransactions(peer));
        }

        Ok((message_id, transactions, metric_label))
    }

    /// 将选定批次发送给指定 peer。
    ///
    /// 发送失败只返回 `BroadcastError::NetworkError` 并增加失败指标，不会回滚 `determine_broadcast_batch`
    /// 之前读取到的交易，也不会修改本地 mempool 中的交易生命周期。
    async fn send_batch_to_peer(
        &self,
        peer: PeerNetworkId,
        message_id: MempoolMessageId,
        // 每笔交易携带 ready 毫秒时间戳；是否真正写入网络消息由配置开关控制。
        transactions: Vec<(SignedTransaction, u64, BroadcastPeerPriority)>,
    ) -> Result<(), BroadcastError> {
        let request = if self.mempool_config.include_ready_time_in_broadcast {
            MempoolSyncMsg::BroadcastTransactionsRequestWithReadyTime {
                message_id,
                transactions,
            }
        } else {
            MempoolSyncMsg::BroadcastTransactionsRequest {
                message_id,
                transactions: transactions.into_iter().map(|(txn, _, _)| txn).collect(),
            }
        };

        if let Err(e) = self.network_client.send_to_peer(request, peer) {
            counters::network_send_fail_inc(counters::BROADCAST_TXNS);
            return Err(BroadcastError::NetworkError(peer, e.into()));
        }
        Ok(())
    }

    /// 直接向指定 peer 发送一条 mempool 网络消息。
    ///
    /// 该 helper 用于 ACK 和测试注入路径。`fail_point` 只影响发送结果，不改变调用方手中消息的所有权。
    pub fn send_message_to_peer(
        &self,
        peer: PeerNetworkId,
        message: MempoolSyncMsg,
    ) -> Result<(), Error> {
        fail_point!("mempool::send_to", |_| {
            Err(anyhow::anyhow!("Injected error in mempool::send_to").into())
        });
        self.network_client.send_to_peer(message, peer)
    }

    /// 在成功发送后更新本地广播跟踪器。
    ///
    /// 该状态用于把后续 `DirectSend` ACK 与本地 `message_id` 关联起来。只有网络发送成功后才插入
    /// `sent_messages`；如果发送失败，本地不会凭空等待一个永远不会到达的 ACK。
    fn update_broadcast_state(
        &self,
        peer: PeerNetworkId,
        message_id: MempoolMessageId,
        send_time: SystemTime,
    ) -> Result<usize, BroadcastError> {
        let mut sync_states = self.sync_states.write();
        let state = sync_states
            .get_mut(&peer)
            .ok_or_else(|| BroadcastError::PeerNotFound(peer))?;

        // 推进该 peer 各 sender bucket 的 timeline 游标，表示这段范围已经被纳入一次网络广播。
        state.update(&message_id);
        // 每次真正执行广播后关闭 backoff；如果远端仍然拥塞，会在新的 ACK 中再次设置。
        state.broadcast_info.backoff_mode = false;
        state.broadcast_info.retry_messages.remove(&message_id);
        state
            .broadcast_info
            .sent_messages
            .insert(message_id, send_time);
        Ok(state.broadcast_info.sent_messages.len())
    }

    pub async fn execute_broadcast<TransactionValidator: TransactionValidation>(
        &self,
        peer: PeerNetworkId,
        scheduled_backoff: bool,
        smp: &mut SharedMempool<NetworkClient, TransactionValidator>,
    ) -> Result<(), BroadcastError> {
        // 从选择批次开始计时，覆盖读取 mempool、网络发送和本地跟踪器更新的调度耗时。
        let start_time = Instant::now();
        let (message_id, transactions, metric_label) =
            self.determine_broadcast_batch(peer, scheduled_backoff, smp)?;
        let num_txns = transactions.len();
        let send_time = SystemTime::now();
        self.send_batch_to_peer(peer, message_id.clone(), transactions)
            .await?;
        let num_pending_broadcasts =
            self.update_broadcast_state(peer, message_id.clone(), send_time)?;
        notify_subscribers(SharedMempoolNotification::Broadcast, &smp.subscribers);

        // 发送成功后再记录广播指标；失败路径由错误返回方按 `BroadcastError::get_label()` 聚合。
        let latency = start_time.elapsed();
        trace!(
            LogSchema::event_log(LogEntry::BroadcastTransaction, LogEvent::Success)
                .peer(&peer)
                .message_id(&message_id)
                .backpressure(scheduled_backoff)
                .num_txns(num_txns)
        );
        let network_id = peer.network_id();
        counters::shared_mempool_broadcast_size(network_id, num_txns);
        // TODO: 重新评估该 pending 指标是否仍能准确反映传播健康度。
        counters::shared_mempool_pending_broadcasts(&peer).set(num_pending_broadcasts as i64);
        counters::shared_mempool_broadcast_latency(network_id, latency);
        if let Some(label) = metric_label {
            counters::shared_mempool_broadcast_type_inc(network_id, label);
        }
        if scheduled_backoff {
            counters::shared_mempool_broadcast_type_inc(
                network_id,
                counters::BACKPRESSURE_BROADCAST_LABEL,
            );
        }
        Ok(())
    }

    pub fn sync_states_exists(&self, peer: &PeerNetworkId) -> bool {
        self.sync_states.read().get(peer).is_some()
    }
}
