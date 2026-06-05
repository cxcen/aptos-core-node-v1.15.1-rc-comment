// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! shared mempool 运行时使用的控制消息、同步状态和共享依赖。
//!
//! 本模块只定义数据结构，不直接执行网络 IO 或 VM 校验。`coordinator`、`tasks` 和
//! `network` 模块会持有这些类型，并通过 channel、锁和 future wakeup 在 API、mempool、
//! Quorum Store 与网络任务之间传递所有权。
use crate::{
    core_mempool::{CoreMempool, TimelineId},
    network::{MempoolNetworkInterface, MempoolSyncMsg},
    shared_mempool::use_case_history::UseCaseHistory,
};
use anyhow::Result;
use aptos_config::{
    config::{MempoolConfig, NodeType, TransactionFilterConfig},
    network_id::PeerNetworkId,
};
use aptos_consensus_types::common::{
    RejectedTransactionSummary, TransactionInProgress, TransactionSummary,
};
use aptos_crypto::HashValue;
use aptos_infallible::{Mutex, RwLock};
use aptos_network::application::interface::NetworkClientInterface;
use aptos_storage_interface::DbReader;
use aptos_token_bucket::TokenBucket;
use aptos_types::{
    account_address::AccountAddress, mempool_status::MempoolStatus, transaction::SignedTransaction,
    vm_status::DiscardedVMStatus,
};
use aptos_vm_validator::vm_validator::TransactionValidation;
use dashmap::DashMap;
use futures::{
    channel::{mpsc, mpsc::UnboundedSender, oneshot},
    future::Future,
    task::{Context, Poll},
};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    collections::{BTreeMap, BTreeSet, HashMap},
    fmt,
    pin::Pin,
    sync::Arc,
    task::Waker,
    time::{Instant, SystemTime},
};
use tokio::runtime::Handle;

pub type MempoolSenderBucket = u8;
pub type TimelineIndexIdentifier = u8;

/// shared mempool 后台任务运行所需依赖的聚合对象。
///
/// 该结构被多个异步任务 clone 后共享使用，因此字段的所有权语义很重要：
///
/// - `mempool` 是唯一的核心交易池状态，外层 `Mutex` 串行保护所有索引更新。
/// - `validator` 会在 reconfiguration 后替换内部校验器，使用 `RwLock` 允许读多写少。
/// - `network_interface` 拥有发送端和网络事件入口，负责把本地状态映射到远端 peer。
/// - `subscribers` 是尽力而为通知，发送失败只表示接收方已退出，不回滚交易池状态。
/// - `broadcast_within_validator_network` 由链上配置切换，用来协调传统 shared mempool
///   广播和 Quorum Store batch 路径。
#[derive(Clone)]
pub(crate) struct SharedMempool<NetworkClient, TransactionValidator> {
    pub mempool: Arc<Mutex<CoreMempool>>,
    pub config: MempoolConfig,
    pub network_interface: MempoolNetworkInterface<NetworkClient>,
    pub db: Arc<dyn DbReader>,
    pub validator: Arc<RwLock<TransactionValidator>>,
    pub subscribers: Vec<UnboundedSender<SharedMempoolNotification>>,
    pub broadcast_within_validator_network: Arc<RwLock<bool>>,
    pub use_case_history: Arc<Mutex<UseCaseHistory>>,
    pub transaction_filter_config: TransactionFilterConfig,
    /// 按 peer 维护的入站限流器。
    ///
    /// 只有启用入站限流配置时才参与校验。限流器放在 `DashMap` 中，避免所有 peer 共享
    /// 一个大锁；限流失败只拒绝当前入站请求，不改变已经进入 `CoreMempool` 的交易。
    pub inbound_peer_rate_limiters: Arc<DashMap<PeerNetworkId, TokenBucket>>,
}

impl<
        NetworkClient: NetworkClientInterface<MempoolSyncMsg>,
        TransactionValidator: TransactionValidation + 'static,
    > SharedMempool<NetworkClient, TransactionValidator>
{
    pub fn new(
        mempool: Arc<Mutex<CoreMempool>>,
        config: MempoolConfig,
        transaction_filter_config: TransactionFilterConfig,
        network_client: NetworkClient,
        db: Arc<dyn DbReader>,
        validator: Arc<RwLock<TransactionValidator>>,
        subscribers: Vec<UnboundedSender<SharedMempoolNotification>>,
        node_type: NodeType,
    ) -> Self {
        let network_interface =
            MempoolNetworkInterface::new(network_client, node_type, config.clone());
        let use_case_history = UseCaseHistory::new(
            config.usecase_stats_num_blocks_to_track,
            config.usecase_stats_num_top_to_track,
        );
        SharedMempool {
            mempool,
            config,
            network_interface,
            db,
            validator,
            subscribers,
            broadcast_within_validator_network: Arc::new(RwLock::new(true)),
            use_case_history: Arc::new(Mutex::new(use_case_history)),
            transaction_filter_config,
            inbound_peer_rate_limiters: Arc::new(DashMap::new()),
        }
    }

    pub fn broadcast_within_validator_network(&self) -> bool {
        // Quorum Store 启用时，链上配置会把该值从 `true` 切到 `false`。
        // `true -> false` 的切换是正常路径：池内交易至少会被传统 mempool 广播或
        // Quorum Store batch 覆盖一次。`false -> true` 只应出现在 Quorum Store
        // 紧急回滚场景；此时已经跳过传统广播、又尚未进入 batch 的交易可能不会被重新传播，
        // 因而该状态不能被当作无损切换。
        *self.broadcast_within_validator_network.read()
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum SharedMempoolNotification {
    PeerStateChange,
    NewTransactions,
    ACK,
    Broadcast,
}

pub(crate) fn notify_subscribers(
    event: SharedMempoolNotification,
    subscribers: &[UnboundedSender<SharedMempoolNotification>],
) {
    for subscriber in subscribers {
        let _ = subscriber.unbounded_send(event);
    }
}

/// 一个等待到指定时间后触发的 mempool 广播 future。
///
/// `ScheduledBroadcast` 不拥有交易，也不会直接修改 peer 状态；它只把“到点可以尝试
/// 广播”的信号交还给 coordinator。内部 sleep task 通过 `waker` 唤醒当前 poller，
/// 因此 future 被 drop 只会丢弃这次唤醒机会，不会把交易标记为已广播，也不会回滚
/// `CoreMempool` 中的任何状态。
pub(crate) struct ScheduledBroadcast {
    /// 计划触发广播的本地单调时间。
    deadline: Instant,
    peer: PeerNetworkId,
    backoff: bool,
    waker: Arc<Mutex<Option<Waker>>>,
}

impl ScheduledBroadcast {
    pub fn new(deadline: Instant, peer: PeerNetworkId, backoff: bool, executor: Handle) -> Self {
        let waker: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_clone = waker.clone();

        if deadline > Instant::now() {
            let tokio_instant = tokio::time::Instant::from_std(deadline);
            executor.spawn(async move {
                tokio::time::sleep_until(tokio_instant).await;
                let mut waker = waker_clone.lock();
                if let Some(waker) = waker.take() {
                    waker.wake()
                }
            });
        }

        Self {
            deadline,
            peer,
            backoff,
            waker,
        }
    }
}

impl Future for ScheduledBroadcast {
    type Output = (PeerNetworkId, bool);

    // 返回值为目标 peer 以及本次是否按 backoff 节奏调度。调用方用该布尔值判断是否
    // 可以解除 peer 的 backoff 状态，而不是用它表示广播已经成功发送。

    fn poll(self: Pin<&mut Self>, context: &mut Context) -> Poll<Self::Output> {
        if Instant::now() < self.deadline {
            let waker_clone = context.waker().clone();
            let mut waker = self.waker.lock();
            *waker = Some(waker_clone);

            Poll::Pending
        } else {
            Poll::Ready((self.peer, self.backoff))
        }
    }
}

/// Quorum Store 发送给 mempool 的请求。
///
/// 请求通过 oneshot 返回结果，所有权在发送时从 consensus/Quorum Store 任务转移到
/// mempool coordinator。接收方如果已经关闭，发送错误只表示该 epoch 的管道结束，
/// 不能推断交易已经提交或被拒绝。
pub enum QuorumStoreRequest {
    GetBatchRequest(
        // batch 中允许返回的最大交易数量。
        u64,
        // batch 中允许返回的最大序列化字节数。
        u64,
        // 是否允许返回未填满数量或字节上限的 batch。
        bool,
        // 调用方已经拉取但尚未提交的交易，mempool 需要在本次候选集中排除它们。
        BTreeMap<TransactionSummary, TransactionInProgress>,
        // 用于把 batch 或错误返回给 Quorum Store 的一次性回调。
        oneshot::Sender<Result<QuorumStoreResponse>>,
    ),
    // TODO：确认真实 Quorum Store 路径是否仍需要该拒绝通知。
    /// 已提交区块中被执行层拒绝的交易通知。
    RejectNotification(
        // consensus 传回的拒绝交易摘要。
        Vec<RejectedTransactionSummary>,
        // 用于确认通知处理完成的一次性回调。
        oneshot::Sender<Result<QuorumStoreResponse>>,
    ),
}

impl fmt::Display for QuorumStoreRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let payload = match self {
            QuorumStoreRequest::GetBatchRequest(
                max_txns,
                max_bytes,
                return_non_full,
                excluded_txns,
                _,
            ) => {
                format!(
                    "GetBatchRequest [max_txns: {}, max_bytes: {}, return_non_full: {}, excluded_txns_length: {}]",
                    max_txns,
                    max_bytes,
                    return_non_full,
                    excluded_txns.len()
                )
            },
            QuorumStoreRequest::RejectNotification(rejected_txns, _) => {
                format!(
                    "RejectNotification [rejected_txns_length: {}]",
                    rejected_txns.len()
                )
            },
        };
        write!(f, "{}", payload)
    }
}

/// mempool 返回给 consensus 或 Quorum Store 的响应。
#[derive(Debug)]
pub enum QuorumStoreResponse {
    /// 可供 Quorum Store 打包或共识提案使用的候选交易。
    GetBatchResponse(Vec<SignedTransaction>),
    CommitResponse(),
}

pub type SubmissionStatus = (MempoolStatus, Option<DiscardedVMStatus>);

pub type SubmissionStatusBundle = (SignedTransaction, SubmissionStatus);

pub enum MempoolClientRequest {
    /// 向 mempool 提交一笔交易，并通过 oneshot 返回接收、拒绝或 VM discard 状态。
    SubmitTransaction(SignedTransaction, oneshot::Sender<Result<SubmissionStatus>>),
    /// 按交易 hash 查询仍停留在 mempool 中的签名交易。
    GetTransactionByHash(HashValue, oneshot::Sender<Option<SignedTransaction>>),
    /// 查询 parking lot 中存在阻塞交易的账户地址及每个账户的交易数量。
    GetAddressesFromParkingLot(oneshot::Sender<Vec<(AccountAddress, u64)>>),
}

pub type MempoolClientSender = mpsc::Sender<MempoolClientRequest>;
pub type MempoolEventsReceiver = mpsc::Receiver<MempoolClientRequest>;

/// 与单个 peer 最近一次 mempool 同步的状态。
///
/// `timelines` 记录每个 sender bucket 在多条 timeline 中已经发送到远端的位置。
/// `broadcast_info` 记录已发送未确认、需要重试和 backoff 状态。该结构只描述本地对
/// peer 的广播进度；连接是否仍然可用由外层网络状态更新决定。
#[derive(Clone, Debug)]
pub(crate) struct PeerSyncState {
    pub timelines: HashMap<MempoolSenderBucket, MultiBucketTimelineIndexIds>,
    pub broadcast_info: BroadcastInfo,
}

impl PeerSyncState {
    pub fn new(num_broadcast_buckets: usize, num_sender_buckets: MempoolSenderBucket) -> Self {
        let mut timelines = HashMap::new();
        for i in 0..num_sender_buckets {
            timelines.insert(
                i as MempoolSenderBucket,
                MultiBucketTimelineIndexIds::new(num_broadcast_buckets),
            );
        }
        PeerSyncState {
            timelines,
            broadcast_info: BroadcastInfo::new(),
        }
    }

    // TODO：这里仍沿用 message id 中的区间信息更新 timeline，后续需要与多 bucket
    // timeline 的真实推进规则重新校准。
    pub(crate) fn update(&mut self, message_id: &MempoolMessageId) {
        let decoded_message = message_id.decode();
        for (sender, batch_id) in decoded_message {
            if let Some(timeline) = self.timelines.get_mut(&sender) {
                timeline.update(batch_id);
            }
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct MultiBucketTimelineIndexIds {
    pub id_per_bucket: Vec<TimelineId>,
}

impl MultiBucketTimelineIndexIds {
    pub(crate) fn new(num_buckets: usize) -> Self {
        Self {
            id_per_bucket: vec![0; num_buckets],
        }
    }

    pub(crate) fn update(
        &mut self,
        start_end_pairs: HashMap<TimelineIndexIdentifier, (TimelineId, TimelineId)>,
    ) {
        if self.id_per_bucket.len() != start_end_pairs.len() {
            return;
        }

        for index_identifier in start_end_pairs.keys() {
            if *index_identifier as usize >= self.id_per_bucket.len() {
                return;
            }
        }

        for (index_identifier, (_start, end)) in start_end_pairs {
            self.id_per_bucket[index_identifier as usize] =
                std::cmp::max(self.id_per_bucket[index_identifier as usize], end);
        }
    }
}

impl From<Vec<u64>> for MultiBucketTimelineIndexIds {
    fn from(timeline_ids: Vec<TimelineId>) -> Self {
        Self {
            id_per_bucket: timeline_ids,
        }
    }
}

// `MempoolMessageId` 标识一次发送给 peer 的 mempool 消息，也就是一组交易对应的
// timeline 区间。每个 `(a, b)` 表示从核心 mempool timeline 读取出的起止位置。
//
// 编码约定如下：
// - 第一个字节表示 sender bucket，也就是 sender address hash 后的桶。
// - 每个 sender bucket 再按费用区间拆成多条 timeline。
// - 第二个字节表示 bucket 内的 timeline index。
// - 剩余字节表示该 timeline 内的 start/end 指针。
//
// 该 id 同时用于 ACK、retry 和 pending broadcast 对齐，因此比较和解码逻辑必须保持
// 总序稳定，否则发送方可能无法判断哪个区间已经被远端确认。
#[derive(Clone, Debug, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct MempoolMessageId(pub Vec<(u64, u64)>);

impl MempoolMessageId {
    pub(crate) fn from_timeline_ids(
        timeline_ids: Vec<(
            MempoolSenderBucket,
            (MultiBucketTimelineIndexIds, MultiBucketTimelineIndexIds),
        )>,
    ) -> Self {
        Self(
            timeline_ids
                .iter()
                .flat_map(|(sender_bucket, (old, new))| {
                    old.id_per_bucket
                        .iter()
                        .cloned()
                        .zip(new.id_per_bucket.iter().cloned())
                        .enumerate()
                        .map(move |(index, (old, new))| {
                            let sender_bucket = *sender_bucket as u64;
                            let timeline_index_identifier = index as u64;
                            assert!(timeline_index_identifier < 128);
                            assert!(sender_bucket < 128);
                            (
                                (sender_bucket << 56) | (timeline_index_identifier << 48) | old,
                                (sender_bucket << 56) | (timeline_index_identifier << 48) | new,
                            )
                        })
                })
                .collect(),
        )
    }

    pub(crate) fn decode(
        &self,
    ) -> HashMap<MempoolSenderBucket, HashMap<TimelineIndexIdentifier, (u64, u64)>> {
        let mut result = HashMap::new();
        for (start, end) in self.0.iter() {
            let sender_bucket = (start >> 56) as MempoolSenderBucket;
            let timeline_index_identifier = ((start >> 48) & 0xFF) as TimelineIndexIdentifier;
            // 去掉前两个编码字节，保留 timeline 内部的指针区间。
            let start = start & 0x0000FFFFFFFFFFFF;
            let end = end & 0x0000FFFFFFFFFFFF;
            result
                .entry(sender_bucket)
                .or_insert_with(HashMap::new)
                .insert(timeline_index_identifier, (start, end));
        }
        result
    }
}

impl PartialOrd for MempoolMessageId {
    fn partial_cmp(&self, other: &MempoolMessageId) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

// 按反向顺序比较可以先检查更高优先级的区间对，保证 `BTreeMap` 中 pending/retry
// message 的顺序与广播推进逻辑一致。
impl Ord for MempoolMessageId {
    fn cmp(&self, other: &MempoolMessageId) -> std::cmp::Ordering {
        for (&self_pair, &other_pair) in self.0.iter().rev().zip(other.0.iter().rev()) {
            let ordering = self_pair.cmp(&other_pair);
            if ordering != Ordering::Equal {
                return ordering;
            }
        }
        // 内容完全相同的前缀仍需要按长度比较，确保 `Ord` 是总序。
        self.0.len().cmp(&other.0.len())
    }
}

#[cfg(test)]
mod test {
    use crate::shared_mempool::types::{
        MempoolMessageId, MultiBucketTimelineIndexIds, TimelineIndexIdentifier,
    };
    use std::collections::HashMap;

    #[test]
    fn test_multi_bucket_timeline_ids_update() {
        let mut timeline_ids = MultiBucketTimelineIndexIds {
            id_per_bucket: vec![1, 2, 3],
        };
        let mut batch_id = HashMap::<TimelineIndexIdentifier, (u64, u64)>::new();
        batch_id.insert(0, (1, 3));
        batch_id.insert(1, (1, 1));
        batch_id.insert(2, (3, 6));
        timeline_ids.update(batch_id);
        assert_eq!(vec![3, 2, 6], timeline_ids.id_per_bucket);
    }

    #[test]
    fn test_message_id_ordering() {
        let left = MempoolMessageId(vec![(0, 3), (1, 4), (2, 5)]);
        let right = MempoolMessageId(vec![(2, 5), (1, 4), (0, 3)]);
        assert!(left > right);

        let left = MempoolMessageId(vec![(0, 3), (1, 4), (2, 5)]);
        let sender = 1 << 56;
        let right = MempoolMessageId(vec![(2, 5), (1, 4), (sender, 3)]);
        assert!(right > left);

        let left = MempoolMessageId(vec![(sender, 3), (1 | sender, 4), (2 | sender, 3)]);
        let right = MempoolMessageId(vec![(2 | sender, 5), (1, 4), (0, 5)]);
        assert!(left > right);

        let left = MempoolMessageId(vec![(sender, 3), (1 | sender, 4), (2, 3)]);
        let right = MempoolMessageId(vec![(2 | sender, 5), (1, 4), (2, 3)]);
        assert!(left > right);

        let left = MempoolMessageId(vec![(sender, 3), (1 | sender, 3), (2, 3)]);
        let right = MempoolMessageId(vec![(2 | sender, 5), (1 | sender, 4), (2, 3)]);
        assert!(right > left);

        // 长度不同但前缀相同的向量也必须有稳定顺序，以满足总序要求。
        let left = MempoolMessageId(vec![(0, 0)]);
        let right = MempoolMessageId(vec![(0, 0), (0, 0)]);
        assert!(left < right);

        let left = MempoolMessageId(vec![(1, 2), (3, 4)]);
        let right = MempoolMessageId(vec![(3, 4)]);
        assert!(left > right);

        let left = MempoolMessageId(vec![]);
        let right = MempoolMessageId(vec![(0, 0)]);
        assert!(left < right);
    }
}

/// 单个远端 peer 的交易广播进度。
///
/// 该结构只跟踪发送侧视角：消息是否已发出、是否收到 retry ACK、以及是否处于
/// backoff 模式。它不表示远端已经把交易加入 mempool，也不表示本地交易仍然未提交；
/// 发送前会再次与最新 mempool 状态对齐，避免继续追踪已提交交易。
#[derive(Clone, Debug)]
pub struct BroadcastInfo {
    // 已发送但尚未收到 ACK 的广播消息，值为发送时间，用于判断超时重发。
    pub sent_messages: BTreeMap<MempoolMessageId, SystemTime>,
    // 远端明确要求稍后重试的消息。
    pub retry_messages: BTreeSet<MempoolMessageId>,
    // 该 peer 是否处于 backoff 模式；开启后只接受按 backoff 调度的广播来解除状态。
    pub backoff_mode: bool,
}

impl BroadcastInfo {
    fn new() -> Self {
        Self {
            sent_messages: BTreeMap::new(),
            retry_messages: BTreeSet::new(),
            backoff_mode: false,
        }
    }
}
