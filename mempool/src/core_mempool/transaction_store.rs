// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    core_mempool::{
        index::{
            AccountTransactions, MultiBucketTimelineIndex, ParkingLotIndex, PriorityIndex,
            PriorityQueueIter, TTLIndex,
        },
        mempool::Mempool,
        transaction::{InsertionInfo, MempoolTransaction, TimelineState},
    },
    counters::{self, BROADCAST_BATCHED_LABEL, BROADCAST_READY_LABEL, CONSENSUS_READY_LABEL},
    logging::{LogEntry, LogEvent, LogSchema, TxnsLog},
    network::BroadcastPeerPriority,
    shared_mempool::types::{
        MempoolSenderBucket, MultiBucketTimelineIndexIds, TimelineIndexIdentifier,
    },
};
use aptos_config::config::MempoolConfig;
use aptos_crypto::HashValue;
use aptos_logger::{prelude::*, Level};
use aptos_types::{
    account_address::AccountAddress,
    mempool_status::{MempoolStatus, MempoolStatusCode},
    transaction::{ReplayProtector, SignedTransaction},
};
use std::{
    cmp::max,
    collections::HashMap,
    mem::size_of,
    ops::Bound,
    time::{Duration, Instant, SystemTime},
};

/// 单笔交易在各个索引中的估算额外内存开销。
///
/// 该值用于容量估算，不是精确 allocator 统计。新增或删除索引时必须同步更新，否则
/// `capacity_bytes` 判断会偏离真实内存压力。
pub const TXN_INDEX_ESTIMATED_BYTES: usize = size_of::<crate::core_mempool::index::OrderedQueueKey>() // `priority_index`
    + size_of::<crate::core_mempool::index::TTLOrderingKey>() * 2 // `expiration_time_index` + `system_ttl_index`
    + (size_of::<u64>() * 3 + size_of::<AccountAddress>()) // `timeline_index`
    + (size_of::<HashValue>() + size_of::<u64>() + size_of::<AccountAddress>()); // `hash_index`

pub fn sender_bucket(
    address: &AccountAddress,
    num_sender_buckets: MempoolSenderBucket,
) -> MempoolSenderBucket {
    address.as_ref()[address.as_ref().len() - 1] as MempoolSenderBucket % num_sender_buckets
}

/// mempool 中所有交易的内存存储和索引集合。
///
/// `TransactionStore` 不自带锁，调用方必须在外层 `CoreMempool` 锁保护下修改它。每笔
/// 交易以 `AccountAddress + ReplayProtector` 作为主键，同时被多个索引用于共识拉取、
/// shared mempool 广播、TTL 清理、parking lot 和 hash 查询。任何插入、删除或状态切换
/// 都必须同步维护所有相关索引，否则会出现广播已删除交易或共识拉取不可执行交易。
pub struct TransactionStore {
    // 主存储：按账户聚合交易。其他索引只保存指针或键，最终交易内容以这里为准。
    pub(crate) transactions: HashMap<AccountAddress, AccountTransactions>,

    // 含 sequence number 交易账户的当前链上序列号缓存，用于判断 ready/parking 状态。
    pub(crate) account_sequence_numbers: HashMap<AccountAddress, u64>,

    // 以下索引由同一把 core mempool 锁保护，不能脱离主存储单独并发修改。

    // 已 ready 且可供 consensus/Quorum Store 拉取的交易队列。
    pub(crate) priority_index: PriorityIndex,
    // 按客户端指定 expiration time 排序的 TTL 索引。
    expiration_time_index: TTLIndex,
    // 按节点本地 system TTL 排序的 TTL 索引。它独立于客户端过期时间，即使长时间没有
    // commit callback，也能防止旧交易永久占满 mempool。
    system_ttl_index: TTLIndex,
    // 已 ready 且可广播给其他 mempool 的交易 timeline。按 sender bucket 和费用区间拆分，
    // 让 fullnode 可以对不同 upstream peer 做负载均衡和 failover。
    timeline_index: HashMap<MempoolSenderBucket, MultiBucketTimelineIndex>,
    // sender bucket 数量。bucket 由 sender address hash 派生，决定 timeline 分片。
    num_sender_buckets: MempoolSenderBucket,
    // 暂不可进入下一个区块的 sequence number 交易。nonce/orderless 交易总是 ready，不会进入
    // parking lot。
    parking_lot_index: ParkingLotIndex,
    // hash 查询索引：committed hash -> `(AccountAddress, ReplayProtector)`。主存储不用 hash
    // 做键，是为了同一账户内按 replay protector 维护顺序；API 查询则需要从用户可见的
    // committed hash 反查交易。
    hash_index: HashMap<HashValue, (AccountAddress, ReplayProtector)>,
    // 估算内存占用，包含交易和索引开销，用于 `capacity_bytes`。
    size_bytes: usize,

    // 容量配置。
    capacity: usize,
    capacity_bytes: usize,
    // 单账户允许保留的最大 sequence number 交易数。
    capacity_per_user: usize,
    // 单账户允许保留的最大 orderless/nonce 交易数。
    orderless_txn_capacity_per_user: usize,
    max_batch_bytes: u64,

    // backlog 较大时用于主动缩短客户端过期边界的配置。
    eager_expire_threshold: Option<Duration>,
    eager_expire_time: Duration,
}

impl TransactionStore {
    pub(crate) fn new(config: &MempoolConfig) -> Self {
        let mut timeline_index = HashMap::new();
        for sender_bucket in 0..config.num_sender_buckets {
            timeline_index.insert(
                sender_bucket,
                MultiBucketTimelineIndex::new(config.broadcast_buckets.clone()).unwrap(),
            );
        }
        Self {
            // 主存储和账户序列号缓存初始化为空。
            transactions: HashMap::new(),
            account_sequence_numbers: HashMap::new(),

            // 各索引必须从空状态一起初始化，后续通过 insert/index_remove 统一维护。
            system_ttl_index: TTLIndex::new(Box::new(|t: &MempoolTransaction| t.expiration_time)),
            expiration_time_index: TTLIndex::new(Box::new(|t: &MempoolTransaction| {
                Duration::from_secs(t.txn.expiration_timestamp_secs())
            })),
            priority_index: PriorityIndex::new(),
            timeline_index,
            num_sender_buckets: config.num_sender_buckets,
            parking_lot_index: ParkingLotIndex::new(),
            hash_index: HashMap::new(),
            // 估算内存占用从 0 开始，插入和删除时按交易估算值增减。
            size_bytes: 0,

            // 固定容量配置来自 `MempoolConfig`，运行中不会在该结构内动态变更。
            capacity: config.capacity,
            capacity_bytes: config.capacity_bytes,
            capacity_per_user: config.capacity_per_user,
            orderless_txn_capacity_per_user: config.orderless_txn_capacity_per_user,
            max_batch_bytes: config.shared_mempool_max_batch_bytes,

            // eager expiration 只影响基于客户端 expiration 的 GC 边界。
            eager_expire_threshold: config.eager_expire_threshold_ms.map(Duration::from_millis),
            eager_expire_time: Duration::from_millis(config.eager_expire_time_ms),
        }
    }

    #[inline]
    fn get_mempool_txn(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<&MempoolTransaction> {
        self.transactions
            .get(address)
            .and_then(|txns| txns.get(&replay_protector))
    }

    /// 在不 clone 完整交易的情况下读取 committed hash。
    ///
    /// 调用方通常在删除交易前收集 trace 信息；返回值只在交易仍存在于主存储时有效。
    pub(crate) fn get_committed_hash(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<HashValue> {
        self.get_mempool_txn(address, replay_protector)
            .map(|txn| txn.txn.committed_hash())
    }

    /// 按账户地址和 replay protector 读取交易副本。
    ///
    /// 这里 clone `SignedTransaction`，调用方获得的是只读副本，不能通过它修改 mempool
    /// 内部索引状态。
    pub(crate) fn get(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<SignedTransaction> {
        if let Some(txn) = self.get_mempool_txn(address, replay_protector) {
            return Some(txn.txn.clone());
        }
        None
    }

    /// 按账户地址和 replay protector 读取交易副本及 ranking score。
    ///
    /// ranking score 用于共识拉取和指标分桶；返回副本不会延长内部借用生命周期。
    pub(crate) fn get_with_ranking_score(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<(SignedTransaction, u64)> {
        if let Some(txn) = self.get_mempool_txn(address, replay_protector) {
            return Some((txn.txn.clone(), txn.ranking_score));
        }
        None
    }

    pub(crate) fn get_by_hash(&self, hash: HashValue) -> Option<SignedTransaction> {
        match self.hash_index.get(&hash) {
            Some((address, replay_protector)) => self.get(address, *replay_protector),
            None => None,
        }
    }

    pub(crate) fn get_insertion_info_and_bucket(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<(&InsertionInfo, String, String)> {
        if let Some(txn) = self.get_mempool_txn(address, replay_protector) {
            return Some((
                &txn.insertion_info,
                self.get_bucket(txn.ranking_score, address),
                txn.priority_of_sender
                    .clone()
                    .map_or_else(|| "Unknown".to_string(), |priority| priority.to_string()),
            ));
        }
        None
    }

    pub(crate) fn get_ranking_score(
        &self,
        address: &AccountAddress,
        replay_protector: ReplayProtector,
    ) -> Option<u64> {
        if let Some(txn) = self.get_mempool_txn(address, replay_protector) {
            return Some(txn.ranking_score);
        }
        None
    }

    #[inline]
    pub(crate) fn get_bucket(&self, ranking_score: u64, sender: &AccountAddress) -> String {
        let sender_bucket = sender_bucket(sender, self.num_sender_buckets);
        let bucket = self
            .timeline_index
            .get(&sender_bucket)
            .unwrap()
            .get_bucket(ranking_score)
            .to_string();
        format!("{}_{}", sender_bucket, bucket)
    }

    pub(crate) fn get_account_sequence_number(&self, address: &AccountAddress) -> Option<&u64> {
        self.account_sequence_numbers.get(address)
    }

    pub(crate) fn num_sender_buckets(&self) -> MempoolSenderBucket {
        self.num_sender_buckets
    }

    /// 插入交易，并同步维护所有 mempool 索引。
    ///
    /// 该函数负责处理重复提交、gas price 升级、容量检查、账户上限、hash 索引、TTL 索引、
    /// priority index、timeline index 和 parking lot。它不执行 VM 校验；调用方必须保证
    /// 交易已经通过前置校验。返回 `Accepted` 只表示本地索引更新成功。
    pub(crate) fn insert(
        &mut self,
        txn: MempoolTransaction,
        // orderless/nonce 交易不需要账户 sequence number；sequence number 交易必须携带
        // 链上账户当前序列号。
        account_sequence_number: Option<u64>,
    ) -> MempoolStatus {
        let address = txn.get_sender();
        let txn_replay_protector = txn.get_replay_protector();

        let account_sequence_number = account_sequence_number.map(|seq_num| {
            max(
                seq_num,
                self.get_account_sequence_number(&address).map_or(0, |v| *v),
            )
        });

        // 已存在同 replay protector 的交易时，只允许提高 gas unit price 以加速；payload、
        // expiration、max gas 等影响执行语义或费用上限的字段必须保持一致。同 raw
        // transaction 重复提交视为幂等，即使签名编码形式不同也不新建索引项。
        if let Some(txns) = self.transactions.get_mut(&address) {
            if let Some(current_version) = txns.get_mut(&txn_replay_protector) {
                if current_version.txn.payload() != txn.txn.payload() {
                    return MempoolStatus::new(MempoolStatusCode::InvalidUpdate).with_message(
                        "Transaction already in mempool with a different payload".to_string(),
                    );
                } else if current_version.txn.expiration_timestamp_secs()
                    != txn.txn.expiration_timestamp_secs()
                {
                    return MempoolStatus::new(MempoolStatusCode::InvalidUpdate).with_message(
                        "Transaction already in mempool with a different expiration timestamp"
                            .to_string(),
                    );
                } else if current_version.txn.max_gas_amount() != txn.txn.max_gas_amount() {
                    return MempoolStatus::new(MempoolStatusCode::InvalidUpdate).with_message(
                        "Transaction already in mempool with a different max gas amount"
                            .to_string(),
                    );
                } else if current_version.get_gas_price() < txn.get_gas_price() {
                    // gas price 更高时先移除旧交易的所有索引，再用新交易重新插入。
                    if let Some(txn) = txns.remove(&txn_replay_protector) {
                        self.index_remove(&txn);
                    };
                    counters::CORE_MEMPOOL_GAS_UPGRADED_TXNS.inc();
                } else if current_version.get_gas_price() > txn.get_gas_price() {
                    return MempoolStatus::new(MempoolStatusCode::InvalidUpdate).with_message(
                        "Transaction already in mempool with a higher gas price".to_string(),
                    );
                } else {
                    // 完全相同的交易是幂等提交。更新 signer 集合不受支持；若需要改变签名者，
                    // 必须等原交易失败或过期后重新提交。
                    counters::CORE_MEMPOOL_IDEMPOTENT_TXNS.inc();
                    if let Some(acc_seq_num) = account_sequence_number {
                        self.process_ready_seq_num_based_transactions(&address, acc_seq_num);
                    }
                    return MempoolStatus::new(MempoolStatusCode::Accepted);
                }
            }
        }

        if let ReplayProtector::SequenceNumber(txn_seq_num) = txn.get_replay_protector() {
            let acc_seq_num = account_sequence_number.expect(
                "Account sequence number is always provided for transactions with sequence number",
            );
            self.clean_committed_transactions_below_account_seq_num(&address, acc_seq_num);
            if txn_seq_num < acc_seq_num {
                return MempoolStatus::new(MempoolStatusCode::InvalidSeqNumber).with_message(
                    format!(
                        "transaction sequence number is {}, current sequence number is  {}",
                        txn_seq_num, acc_seq_num,
                    ),
                );
            }
        }

        if self.check_is_full_after_eviction(&txn, account_sequence_number) {
            return MempoolStatus::new(MempoolStatusCode::MempoolIsFull).with_message(format!(
                "Mempool is full. Mempool size: {}, Capacity: {}",
                self.system_ttl_index.size(),
                self.capacity,
            ));
        }

        self.transactions.entry(address).or_default();
        if let Some(txns) = self.transactions.get_mut(&address) {
            // 单账户容量检查区分 sequence number 和 orderless 交易，避免任一类型挤占无限空间。
            match txn_replay_protector {
                ReplayProtector::SequenceNumber(_) => {
                    if txns.seq_num_txns_len() >= self.capacity_per_user {
                        return MempoolStatus::new(MempoolStatusCode::TooManyTransactions).with_message(
                            format!(
                                "Mempool over capacity for account. Number of seq number transactions from account: {} Capacity per account: {}",
                                txns.seq_num_txns_len() ,
                                self.capacity_per_user,
                            ),
                        );
                    }
                },
                ReplayProtector::Nonce(_) => {
                    if txns.orderless_txns_len() >= self.orderless_txn_capacity_per_user {
                        return MempoolStatus::new(MempoolStatusCode::TooManyTransactions).with_message(
                            format!(
                                "Mempool over capacity for account. Number of orderless transactions from account: {} Capacity per account: {}",
                                txns.orderless_txns_len(),
                                self.orderless_txn_capacity_per_user,
                            ),
                        );
                    }
                },
            }
            // 先写入 TTL/hash/size 等全局索引，再把交易放入主存储；ready/parking 状态随后
            // 由 `process_ready_*` 统一计算。
            self.system_ttl_index.insert(&txn);
            self.expiration_time_index.insert(&txn);
            self.hash_index
                .insert(txn.get_committed_hash(), (address, txn_replay_protector));
            if let Some(acc_seq_num) = account_sequence_number {
                self.account_sequence_numbers.insert(address, acc_seq_num);
            }
            self.size_bytes += txn.get_estimated_bytes();
            txns.insert(txn);
            self.track_indices();
        }

        match txn_replay_protector {
            ReplayProtector::SequenceNumber(_) => {
                self.process_ready_seq_num_based_transactions(&address, account_sequence_number.expect("Account sequence number is always provided for transactions with sequence number"));
            },
            ReplayProtector::Nonce(_) => {
                self.process_ready_transaction(&address, txn_replay_protector);
            },
        }
        MempoolStatus::new(MempoolStatusCode::Accepted)
    }

    fn track_indices(&self) {
        counters::core_mempool_index_size(
            counters::SYSTEM_TTL_INDEX_LABEL,
            self.system_ttl_index.size(),
        );
        counters::core_mempool_index_size(
            counters::EXPIRATION_TIME_INDEX_LABEL,
            self.expiration_time_index.size(),
        );
        counters::core_mempool_index_size(
            counters::PRIORITY_INDEX_LABEL,
            self.priority_index.size(),
        );
        counters::core_mempool_index_size(
            counters::PARKING_LOT_INDEX_LABEL,
            self.parking_lot_index.size(),
        );
        counters::core_mempool_index_size(
            counters::TIMELINE_INDEX_LABEL,
            self.timeline_index
                .values()
                .map(|timelines| timelines.size())
                .sum(),
        );

        let mut bucket_min_size_pairs = vec![];
        for (sender_bucket, timelines) in self.timeline_index.iter() {
            for (timeline_index_identifier, size) in timelines.get_sizes() {
                bucket_min_size_pairs.push((
                    format!("{}_{}", sender_bucket, timeline_index_identifier),
                    size,
                ));
            }
        }
        counters::core_mempool_timeline_index_size(bucket_min_size_pairs);
        counters::core_mempool_index_size(
            counters::TRANSACTION_HASH_INDEX_LABEL,
            self.hash_index.len(),
        );
        counters::core_mempool_index_size(counters::SIZE_BYTES_LABEL, self.size_bytes);
    }

    /// 检查 mempool 是否已满，并在必要时尝试从 parking lot 驱逐交易腾出空间。
    ///
    /// 只有即将插入的交易本身会 ready 时才驱逐 parking lot，因为 ready 交易有机会马上被
    /// consensus/Quorum Store 拉走；用不可执行交易驱逐另一个不可执行交易只会造成抖动。
    fn check_is_full_after_eviction(
        &mut self,
        txn: &MempoolTransaction,
        account_sequence_number: Option<u64>,
    ) -> bool {
        if self.is_full() && self.check_txn_ready(txn, account_sequence_number) {
            let now = Instant::now();
            // 从 parking lot 逐笔弹出不可 ready 的交易，并同步移除所有索引。
            let mut evicted_txns = 0;
            let mut evicted_bytes = 0;
            while let Some(txn_pointer) = self.parking_lot_index.get_poppable() {
                if let Some(txn) = self
                    .transactions
                    .get_mut(&txn_pointer.sender)
                    .and_then(|txns| txns.remove(&txn_pointer.replay_protector))
                {
                    debug!(
                        LogSchema::new(LogEntry::MempoolFullEvictedTxn).txns(TxnsLog::new_txn(
                            txn.get_sender(),
                            txn.get_replay_protector()
                        ))
                    );
                    evicted_bytes += txn.get_estimated_bytes() as u64;
                    evicted_txns += 1;
                    self.index_remove(&txn);
                    if !self.is_full() {
                        break;
                    }
                } else {
                    error!("Transaction not found in mempool while evicting from parking lot");
                    break;
                }
            }
            if evicted_txns > 0 {
                counters::CORE_MEMPOOL_PARKING_LOT_EVICTED_COUNT.observe(evicted_txns as f64);
                counters::CORE_MEMPOOL_PARKING_LOT_EVICTED_BYTES.observe(evicted_bytes as f64);
                counters::CORE_MEMPOOL_PARKING_LOT_EVICTED_LATENCY
                    .observe(now.elapsed().as_secs_f64());
            }
        }
        self.is_full()
    }

    fn is_full(&self) -> bool {
        self.system_ttl_index.size() >= self.capacity || self.size_bytes >= self.capacity_bytes
    }

    /// 在不插入交易的前提下判断它插入后是否会 ready。
    ///
    /// sequence number 交易 ready 的条件有两种：自身序列号等于链上账户当前序列号，或前
    /// 一笔同账户交易已经在 mempool 中 ready 但尚未提交。nonce/orderless 交易不依赖账户
    /// 序列，始终可广播。
    fn check_txn_ready(
        &self,
        txn: &MempoolTransaction,
        account_sequence_number: Option<u64>,
    ) -> bool {
        let tx_replay_protector = txn.get_replay_protector();
        match tx_replay_protector {
            ReplayProtector::SequenceNumber(tx_sequence_number) => {
                let account_sequence_number = account_sequence_number.expect("Account sequence number is always provided for transactions with sequence number");
                if tx_sequence_number == account_sequence_number {
                    return true;
                } else if tx_sequence_number == 0 {
                    // 旧 sequence number 正常应在 shared mempool 前置流程中过滤掉。
                    unreachable!("[mempool] already committed txn detected, cannot be checked for readiness upon insertion");
                }

                // 检查同账户前一笔 sequence number 交易是否已经 ready。
                if let Some(account_txns) = self.transactions.get(&txn.get_sender()) {
                    let prev_seq_number = ReplayProtector::SequenceNumber(tx_sequence_number - 1);
                    if let Some(prev_txn) = account_txns.get(&prev_seq_number) {
                        if let TimelineState::Ready(_) = prev_txn.timeline_state {
                            return true;
                        }
                    }
                }
                false
            },
            ReplayProtector::Nonce(_) => {
                // nonce/orderless 交易不受账户 sequence number 约束，插入即可 ready。
                true
            },
        }
    }

    fn log_ready_transaction(
        ranking_score: u64,
        bucket: &str,
        insertion_info: &mut InsertionInfo,
        ready_for_mempool_broadcast: bool,
        priority: &str,
    ) {
        insertion_info.ready_time = SystemTime::now();
        if let Ok(time_delta) = SystemTime::now().duration_since(insertion_info.insertion_time) {
            let submitted_by = insertion_info.submitted_by_label();
            let pull_count = insertion_info
                .consensus_pulled_counter
                .load(std::sync::atomic::Ordering::Relaxed);
            counters::core_mempool_txn_commit_latency(
                CONSENSUS_READY_LABEL,
                submitted_by,
                bucket,
                time_delta,
                priority,
                pull_count,
            );

            if ready_for_mempool_broadcast {
                counters::core_mempool_txn_commit_latency(
                    BROADCAST_READY_LABEL,
                    submitted_by,
                    bucket,
                    time_delta,
                    priority,
                    pull_count,
                );
            }
        }

        if ready_for_mempool_broadcast {
            counters::core_mempool_txn_ranking_score(
                BROADCAST_READY_LABEL,
                BROADCAST_READY_LABEL,
                bucket,
                ranking_score,
            );
        }
        counters::core_mempool_txn_ranking_score(
            CONSENSUS_READY_LABEL,
            CONSENSUS_READY_LABEL,
            bucket,
            ranking_score,
        );
    }

    fn process_ready_transaction(
        &mut self,
        address: &AccountAddress,
        txn_replay_protector: ReplayProtector,
    ) -> bool {
        if let Some(txns) = self.transactions.get_mut(address) {
            if let Some(txn) = txns.get_mut(&txn_replay_protector) {
                let sender_bucket = sender_bucket(address, self.num_sender_buckets);
                let ready_for_quorum_store = !self.priority_index.contains(txn);

                self.priority_index.insert(txn);

                // `NonQualified` 交易仍可进入 priority index 供 Quorum Store/consensus 拉取，
                // 但不会进入 shared mempool timeline，也不会被传统广播传播。
                let ready_for_mempool_broadcast = txn.timeline_state == TimelineState::NotReady;
                if ready_for_mempool_broadcast {
                    self.timeline_index
                        .get_mut(&sender_bucket)
                        .unwrap()
                        .insert(txn);
                }

                if ready_for_quorum_store {
                    let bucket = self
                        .timeline_index
                        .get(&sender_bucket)
                        .unwrap()
                        .get_bucket(txn.ranking_score);
                    let bucket = format!("{}_{}", sender_bucket, bucket);

                    Self::log_ready_transaction(
                        txn.ranking_score,
                        bucket.as_str(),
                        &mut txn.insertion_info,
                        ready_for_mempool_broadcast,
                        txn.priority_of_sender
                            .clone()
                            .map_or_else(|| "Unknown".to_string(), |priority| priority.to_string())
                            .as_str(),
                    );
                }
                // 交易已经晋升到 ready 索引后，需要从 parking lot 删除，保持 ready 与 parked
                // 状态互斥。
                self.parking_lot_index.remove(txn);

                return true;
            }
        }
        false
    }

    /// 维护同账户 sequence number 交易的 ready/parking lot 不变量。
    ///
    /// 从当前链上账户 sequence number 开始，连续存在的交易应进入 `PriorityIndex`，并在
    /// timeline 允许时进入 `TimelineIndex`。出现缺口后的后续交易必须留在
    /// `ParkingLotIndex`，直到缺口被提交或补齐。
    fn process_ready_seq_num_based_transactions(
        &mut self,
        address: &AccountAddress,
        account_sequence_num: u64,
    ) {
        let mut min_seq = account_sequence_num;
        while self.process_ready_transaction(address, ReplayProtector::SequenceNumber(min_seq)) {
            min_seq += 1;
        }

        if let Some(txns) = self.transactions.get_mut(address) {
            let mut parking_lot_txns = 0;
            for (_, txn) in txns.seq_num_range_mut((Bound::Excluded(min_seq), Bound::Unbounded)) {
                match txn.timeline_state {
                    TimelineState::Ready(_) => {},
                    _ => {
                        self.parking_lot_index.insert(txn);
                        parking_lot_txns += 1;
                    },
                }
            }

            trace!(
                LogSchema::new(LogEntry::ProcessReadyTxns).account(*address),
                first_ready_seq_num = account_sequence_num,
                last_ready_seq_num = min_seq,
                num_parked_txns = parking_lot_txns,
            );
            self.track_indices();
        }
    }

    fn clean_committed_transactions_below_account_seq_num(
        &mut self,
        address: &AccountAddress,
        account_sequence_number: u64,
    ) {
        // 删除该账户所有低于链上 sequence number 的旧交易。常见场景是交易被提交到其他
        // 节点并进入共识，而本节点仍保留了同一账户的旧交易。
        if let Some(txns) = self.transactions.get_mut(address) {
            let mut active = txns.seq_num_split_off(account_sequence_number);
            let txns_for_removal = txns.clone();
            txns.clear();
            txns.append(&mut active);

            let mut rm_txns = match aptos_logger::enabled!(Level::Trace) {
                true => TxnsLog::new(),
                false => TxnsLog::new_with_max(10),
            };
            for transaction in txns_for_removal.values() {
                rm_txns.add(transaction.get_sender(), transaction.get_replay_protector());
                self.index_remove(transaction);
            }
            trace!(
                LogSchema::new(LogEntry::CleanCommittedTxn).txns(rm_txns),
                "txns cleaned with committing tx {}:{}",
                address,
                account_sequence_number
            );
        }
    }

    /// 处理单笔交易提交。
    ///
    /// nonce/orderless 交易只删除精确匹配项。sequence number 交易会把账户缓存序列号推进到
    /// 已提交交易之后，删除所有不再可执行的旧序列号，并尝试把后续连续交易从 parking lot
    /// 晋升到 ready 索引。
    pub fn commit_transaction(
        &mut self,
        account: &AccountAddress,
        replay_protector: ReplayProtector,
    ) {
        match replay_protector {
            ReplayProtector::SequenceNumber(txn_sequence_number) => {
                let current_account_seq_number =
                    self.get_account_sequence_number(account).map_or(0, |v| *v);
                let new_account_seq_number =
                    max(current_account_seq_number, txn_sequence_number + 1);
                self.account_sequence_numbers
                    .insert(*account, new_account_seq_number);
                self.clean_committed_transactions_below_account_seq_num(
                    account,
                    new_account_seq_number,
                );
                self.process_ready_seq_num_based_transactions(account, new_account_seq_number);
            },
            ReplayProtector::Nonce(nonce) => {
                if let Some(txns) = self.transactions.get_mut(account) {
                    if let Some(txn) = txns.remove(&ReplayProtector::Nonce(nonce)) {
                        self.index_remove(&txn);
                        trace!(
                            LogSchema::new(LogEntry::CleanCommittedTxn).txns(TxnsLog::new_txn(
                                txn.get_sender(),
                                txn.get_replay_protector()
                            )),
                            "txns cleaned with committing tx {}:{:?}",
                            txn.get_sender(),
                            txn.get_replay_protector()
                        );
                    }
                }
            },
        }
    }

    pub fn reject_transaction(
        &mut self,
        account: &AccountAddress,
        replay_protector: ReplayProtector,
        hash: &HashValue,
    ) {
        let mut txn_to_remove = None;
        if let Some((indexed_account, indexed_replay_protector)) = self.hash_index.get(hash) {
            if account == indexed_account && replay_protector == *indexed_replay_protector {
                txn_to_remove = self.get_mempool_txn(account, replay_protector).cloned();
            }
        }
        if let Some(txn_to_remove) = txn_to_remove {
            if let Some(txns) = self.transactions.get_mut(account) {
                txns.remove(&replay_protector);
            }
            self.index_remove(&txn_to_remove);

            if aptos_logger::enabled!(Level::Trace) {
                let mut txns_log = TxnsLog::new();
                txns_log.add(
                    txn_to_remove.get_sender(),
                    txn_to_remove.get_replay_protector(),
                );
                trace!(LogSchema::new(LogEntry::CleanRejectedTxn).txns(txns_log));
            }
        }
    }

    /// 从所有辅助索引中移除交易。
    ///
    /// 调用方必须先从主 `transactions` 结构移除交易，再调用本函数清理 TTL、priority、
    /// timeline、parking lot、hash 和 size 计数。顺序反过来会导致索引短暂指向已不存在的
    /// 主存储项。
    fn index_remove(&mut self, txn: &MempoolTransaction) {
        counters::CORE_MEMPOOL_REMOVED_TXNS.inc();
        self.system_ttl_index.remove(txn);
        self.expiration_time_index.remove(txn);
        self.priority_index.remove(txn);
        let sender_bucket = sender_bucket(&txn.get_sender(), self.num_sender_buckets);
        self.timeline_index
            .get_mut(&sender_bucket)
            .unwrap_or_else(|| {
                panic!(
                    "Unable to get the timeline index for the sender bucket {}",
                    sender_bucket
                )
            })
            .remove(txn);
        self.parking_lot_index.remove(txn);
        self.hash_index.remove(&txn.get_committed_hash());
        self.size_bytes -= txn.get_estimated_bytes();

        // 账户下没有剩余交易时，删除账户级主存储和 sequence number 缓存。
        let address = &txn.get_sender();
        if let Some(txns) = self.transactions.get(address) {
            if txns.len() == 0 {
                self.transactions.remove(address);
                self.account_sequence_numbers.remove(address);
            }
        }

        self.track_indices();
    }

    /// 从指定 sender bucket 的 timeline 中读取最多 `count` 笔可广播交易。
    ///
    /// 读取同时受 `max_batch_bytes` 限制，返回交易及其 ready 时间，并给出新的
    /// last timeline id。该方法不修改 peer sync state；调用方只有在网络发送成功后才应
    /// 用返回的 timeline id 推进 peer 进度。
    pub(crate) fn read_timeline(
        &self,
        sender_bucket: MempoolSenderBucket,
        timeline_id: &MultiBucketTimelineIndexIds,
        count: usize,
        before: Option<Instant>,
        // 接收方在发送方视角下的优先级，用于记录 primary/failover 广播指标。
        priority_of_receiver: BroadcastPeerPriority,
    ) -> (Vec<(SignedTransaction, u64)>, MultiBucketTimelineIndexIds) {
        let mut batch = vec![];
        let mut batch_total_bytes: u64 = 0;
        let mut last_timeline_id = timeline_id.id_per_bucket.clone();

        // 从高优先级 bucket 向低优先级 bucket 读取，直到数量或字节上限被触发。
        for (i, bucket) in self
            .timeline_index
            .get(&sender_bucket)
            .unwrap_or_else(|| {
                panic!(
                    "Unable to get the timeline index for the sender bucket {}",
                    sender_bucket
                )
            })
            .read_timeline(timeline_id, count, before)
            .iter()
            .enumerate()
            .rev()
        {
            for (address, replay_protector) in bucket {
                if let Some(txn) = self.get_mempool_txn(address, *replay_protector) {
                    let transaction_bytes = txn.txn.raw_txn_bytes_len() as u64;
                    if batch_total_bytes.saturating_add(transaction_bytes) > self.max_batch_bytes {
                        break; // batch 已达到字节上限。
                    } else {
                        batch.push((
                            txn.txn.clone(),
                            aptos_infallible::duration_since_epoch_at(
                                &txn.insertion_info.ready_time,
                            )
                            .as_millis() as u64,
                        ));
                        batch_total_bytes = batch_total_bytes.saturating_add(transaction_bytes);
                        if let TimelineState::Ready(timeline_id) = txn.timeline_state {
                            last_timeline_id[i] = timeline_id;
                        }
                        let bucket = self.get_bucket(txn.ranking_score, &txn.get_sender());
                        Mempool::log_txn_latency(
                            &txn.insertion_info,
                            bucket.as_str(),
                            BROADCAST_BATCHED_LABEL,
                            priority_of_receiver.to_string().as_str(),
                        );
                        counters::core_mempool_txn_ranking_score(
                            BROADCAST_BATCHED_LABEL,
                            BROADCAST_BATCHED_LABEL,
                            bucket.as_str(),
                            txn.ranking_score,
                        );
                    }
                }
            }
        }

        (batch, last_timeline_id.into())
    }

    pub(crate) fn timeline_range(
        &self,
        sender_bucket: MempoolSenderBucket,
        start_end_pairs: HashMap<TimelineIndexIdentifier, (u64, u64)>,
    ) -> Vec<(SignedTransaction, u64)> {
        let Some(index) = self.timeline_index.get(&sender_bucket) else {
            return Vec::new();
        };
        index
            .timeline_range(start_end_pairs)
            .iter()
            .filter_map(|(account, replay_protector)| {
                self.transactions
                    .get(account)
                    .and_then(|txns| txns.get(replay_protector))
                    .map(|txn| {
                        (
                            txn.txn.clone(),
                            aptos_infallible::duration_since_epoch_at(
                                &txn.insertion_info.ready_time,
                            )
                            .as_millis() as u64,
                        )
                    })
            })
            .collect()
    }

    /// 在 ready backlog 明显堆积时提前推进客户端过期边界。
    ///
    /// 如果最老的、从未进入 parking lot 的交易年龄超过阈值，说明 ready 队列长期无法被
    /// 共识消费。此时把 GC 时间向前推进 `eager_expire_time`，更积极地清理客户端过期交易。
    fn eager_expire_time(&self, gc_time: Duration) -> Duration {
        let eager_expire_threshold = match self.eager_expire_threshold {
            None => {
                return gc_time;
            },
            Some(v) => v,
        };

        let mut oldest_insertion_time = None;
        // 限制最坏线性扫描为 20 个 TTL 项，避免 GC 前置判断本身成为长尾。
        for key in self.system_ttl_index.iter().take(20) {
            if let Some(txn) = self.get_mempool_txn(&key.address, key.replay_protector) {
                if !txn.was_parked {
                    oldest_insertion_time = Some(txn.insertion_info.insertion_time);
                    break;
                }
            }
        }
        if let Some(insertion_time) = oldest_insertion_time {
            if let Ok(age) = SystemTime::now().duration_since(insertion_time) {
                if age > eager_expire_threshold {
                    counters::CORE_MEMPOOL_GC_EAGER_EXPIRE_EVENT_COUNT.inc();
                    return gc_time.saturating_add(self.eager_expire_time);
                }
            }
        }
        gc_time
    }

    /// 按 system TTL 清理旧交易。
    pub(crate) fn gc_by_system_ttl(&mut self, gc_time: Duration) {
        self.gc(gc_time, true);
    }

    /// 按客户端 expiration time 清理旧交易。
    pub(crate) fn gc_by_expiration_time(&mut self, block_time: Duration) {
        self.gc(self.eager_expire_time(block_time), false);
    }

    fn gc(&mut self, now: Duration, by_system_ttl: bool) {
        let (metric_label, index, log_event) = if by_system_ttl {
            (
                counters::GC_SYSTEM_TTL_LABEL,
                &mut self.system_ttl_index,
                LogEvent::SystemTTLExpiration,
            )
        } else {
            (
                counters::GC_CLIENT_EXP_LABEL,
                &mut self.expiration_time_index,
                LogEvent::ClientExpiration,
            )
        };
        counters::CORE_MEMPOOL_GC_EVENT_COUNT
            .with_label_values(&[metric_label])
            .inc();

        let mut gc_txns = index.gc(now);
        // 按账户和 replay protector 排序，便于一次 GC 中正确处理同账户后续交易降级。
        gc_txns.sort_by_key(|key| (key.address, key.replay_protector));
        let mut gc_iter = gc_txns.iter().peekable();

        let mut gc_txns_log = match aptos_logger::enabled!(Level::Trace) {
            true => TxnsLog::new(),
            false => TxnsLog::new_with_max(10),
        };
        while let Some(key) = gc_iter.next() {
            if let Some(txns) = self.transactions.get_mut(&key.address) {
                // sequence number 交易被 GC 后，同账户后续交易失去连续前缀，必须从 ready
                // 索引降级回 parking lot。nonce/orderless 交易始终 ready，不受该规则影响。
                if let ReplayProtector::SequenceNumber(seq_num) = key.replay_protector {
                    let park_range_start = Bound::Excluded(seq_num);
                    let park_range_end = gc_iter
                        .peek()
                        .filter(|next_key| key.address == next_key.address)
                        .map_or(Bound::Unbounded, |next_key| {
                            match next_key.replay_protector {
                                ReplayProtector::SequenceNumber(next_seq_num) => {
                                    Bound::Excluded(next_seq_num)
                                },
                                ReplayProtector::Nonce(_) => Bound::Unbounded,
                            }
                        });
                    // 将后续 sequence number 交易标记为 non-ready，并从广播/共识 ready 索引移除。
                    for (_, t) in txns.seq_num_range_mut((park_range_start, park_range_end)) {
                        self.parking_lot_index.insert(t);
                        self.priority_index.remove(t);
                        let sender_bucket = sender_bucket(&t.get_sender(), self.num_sender_buckets);
                        self.timeline_index
                            .get_mut(&sender_bucket)
                            .unwrap_or_else(|| {
                                panic!(
                                    "Unable to get the timeline index for the sender bucket {}",
                                    sender_bucket
                                )
                            })
                            .remove(t);
                        if let TimelineState::Ready(_) = t.timeline_state {
                            t.timeline_state = TimelineState::NotReady;
                        }
                    }
                }

                if let Some(txn) = txns.remove(&key.replay_protector) {
                    let is_active = self.priority_index.contains(&txn);
                    let status = if is_active {
                        counters::GC_ACTIVE_TXN_LABEL
                    } else {
                        counters::GC_PARKED_TXN_LABEL
                    };
                    let account = txn.get_sender();
                    gc_txns_log.add_with_status(account, txn.get_replay_protector(), status);
                    if let Ok(time_delta) =
                        SystemTime::now().duration_since(txn.insertion_info.insertion_time)
                    {
                        counters::CORE_MEMPOOL_GC_LATENCY
                            .with_label_values(&[metric_label, status])
                            .observe(time_delta.as_secs_f64());
                    }

                    // 删除本次过期交易的所有索引项。
                    self.index_remove(&txn);
                }
            }
        }

        if !gc_txns_log.is_empty() {
            debug!(LogSchema::event_log(LogEntry::GCRemoveTxns, log_event).txns(gc_txns_log));
        } else {
            trace!(LogSchema::event_log(LogEntry::GCRemoveTxns, log_event).txns(gc_txns_log));
        }
        self.track_indices();
    }

    pub(crate) fn iter_queue(&self) -> PriorityQueueIter<'_> {
        self.priority_index.iter()
    }

    pub(crate) fn gen_snapshot(&self) -> TxnsLog {
        let mut txns_log = TxnsLog::new();
        for (account, txns) in self.transactions.iter() {
            for txn in txns.values() {
                let status = match txn.get_replay_protector() {
                    ReplayProtector::SequenceNumber(_) => {
                        if self.parking_lot_index.contains(
                            account,
                            txn.get_replay_protector(),
                            txn.get_committed_hash(),
                        ) {
                            "parked"
                        } else {
                            "ready"
                        }
                    },
                    ReplayProtector::Nonce(_) => "ready",
                };
                txns_log.add_full_metadata(
                    *account,
                    txn.get_replay_protector(),
                    status,
                    txn.insertion_info.insertion_time,
                );
            }
        }
        txns_log
    }

    #[cfg(test)]
    pub(crate) fn get_parking_lot_size(&self) -> usize {
        self.parking_lot_index.size()
    }

    #[cfg(test)]
    pub(crate) fn get_transactions(&self) -> &HashMap<AccountAddress, AccountTransactions> {
        &self.transactions
    }

    pub(crate) fn get_parking_lot_addresses(&self) -> Vec<(AccountAddress, u64)> {
        self.parking_lot_index.get_addresses()
    }
}
