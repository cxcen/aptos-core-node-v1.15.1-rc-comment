// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! core mempool 跟踪已提交到本节点、但尚未被 consensus 确认并写入 storage 的交易。
//!
//! 本模块封装 `TransactionStore` 的主要业务入口：插入交易、按共识/Quorum Store 拉取
//! batch、处理 commit/reject、按 TTL 清理以及读取 shared mempool timeline。所有方法
//! 预期由外层 `Arc<Mutex<CoreMempool>>` 串行调用，因此内部索引不再单独加锁。
use crate::{
    core_mempool::{
        index::TxnPointer,
        transaction::{InsertionInfo, MempoolTransaction, TimelineState},
        transaction_store::{sender_bucket, TransactionStore},
    },
    counters,
    logging::{LogEntry, LogSchema, TxnsLog},
    network::BroadcastPeerPriority,
    shared_mempool::types::{
        MempoolSenderBucket, MultiBucketTimelineIndexIds, TimelineIndexIdentifier,
    },
};
use aptos_config::config::NodeConfig;
use aptos_consensus_types::common::{TransactionInProgress, TransactionSummary};
use aptos_crypto::HashValue;
use aptos_logger::prelude::*;
use aptos_types::{
    account_address::AccountAddress,
    mempool_status::{MempoolStatus, MempoolStatusCode},
    transaction::{use_case::UseCaseKey, ReplayProtector, SignedTransaction},
    vm_status::DiscardedVMStatus,
};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    sync::atomic::Ordering,
    time::{Duration, Instant, SystemTime},
};

pub struct Mempool {
    // 保存 mempool 中所有状态的交易及其索引。该字段只能在外层 mempool 锁保护下修改。
    pub(crate) transactions: TransactionStore,

    pub system_transaction_timeout: Duration,

    // 最近一次观察到的 committed block 时间戳，用于下一次 commit 通知计算
    // `commit_accepted_prev_block` 延迟。该值只随 state sync commit 通知单调推进。
    prev_commit_block_timestamp: Option<Duration>,
}

impl Mempool {
    pub fn new(config: &NodeConfig) -> Self {
        Mempool {
            transactions: TransactionStore::new(&config.mempool),
            system_transaction_timeout: Duration::from_secs(
                config.mempool.system_transaction_timeout_secs,
            ),
            prev_commit_block_timestamp: None,
        }
    }

    pub(crate) fn prev_commit_block_timestamp(&self) -> Option<Duration> {
        self.prev_commit_block_timestamp
    }

    pub(crate) fn set_prev_commit_block_timestamp(&mut self, block_timestamp: Duration) {
        if self
            .prev_commit_block_timestamp
            .is_none_or(|prev| block_timestamp > prev)
        {
            self.prev_commit_block_timestamp = Some(block_timestamp);
        }
    }

    /// 在交易已经写入 storage 后，从 mempool 中删除对应交易并推进账户 ready 状态。
    ///
    /// 对 sequence number 交易，提交某个序列号会使同账户后续连续交易可能从 parking lot
    /// 晋升到 ready 队列；对 nonce 交易，只删除精确匹配的交易。
    pub(crate) fn commit_transaction(
        &mut self,
        sender: &AccountAddress,
        replay_protector: ReplayProtector,
    ) {
        self.transactions
            .commit_transaction(sender, replay_protector);
    }

    pub(crate) fn log_commit_transaction(
        &self,
        sender: &AccountAddress,
        replay_protector: ReplayProtector,
        tracked_use_case: Option<(UseCaseKey, &String)>,
        block_timestamp: Duration,
        prev_block_timestamp: Option<Duration>,
    ) {
        trace!(
            LogSchema::new(LogEntry::RemoveTxn).txns(TxnsLog::new_txn(*sender, replay_protector)),
            is_rejected = false
        );
        self.log_commit_latency(
            *sender,
            replay_protector,
            tracked_use_case,
            block_timestamp,
            prev_block_timestamp,
        );
        if let Some(ranking_score) = self
            .transactions
            .get_ranking_score(sender, replay_protector)
        {
            counters::core_mempool_txn_ranking_score(
                counters::REMOVE_LABEL,
                counters::COMMIT_ACCEPTED_LABEL,
                self.transactions.get_bucket(ranking_score, sender).as_str(),
                ranking_score,
            );
        }
    }

    fn log_reject_transaction(
        &self,
        sender: &AccountAddress,
        replay_protector: ReplayProtector,
        reason_label: &'static str,
    ) {
        trace!(
            LogSchema::new(LogEntry::RemoveTxn).txns(TxnsLog::new_txn(*sender, replay_protector)),
            is_rejected = true,
            label = reason_label,
        );
        self.log_commit_rejected_latency(*sender, replay_protector, reason_label);
        if let Some(ranking_score) = self
            .transactions
            .get_ranking_score(sender, replay_protector)
        {
            counters::core_mempool_txn_ranking_score(
                counters::REMOVE_LABEL,
                reason_label,
                self.transactions.get_bucket(ranking_score, sender).as_str(),
                ranking_score,
            );
        }
    }

    pub(crate) fn reject_transaction(
        &mut self,
        sender: &AccountAddress,
        replay_protector: ReplayProtector,
        hash: &HashValue,
        reason: &DiscardedVMStatus,
    ) {
        if *reason == DiscardedVMStatus::SEQUENCE_NUMBER_TOO_NEW {
            self.log_reject_transaction(sender, replay_protector, counters::COMMIT_IGNORED_LABEL);
            // `SEQUENCE_NUMBER_TOO_NEW` 表示执行时账户序列号仍未到达该交易，不应从
            // mempool 删除；它未来可能在前序交易提交后变为可执行。
            return;
        }

        let label = if *reason == DiscardedVMStatus::SEQUENCE_NUMBER_TOO_OLD {
            counters::COMMIT_REJECTED_DUPLICATE_LABEL
        } else {
            counters::COMMIT_REJECTED_LABEL
        };
        self.log_reject_transaction(sender, replay_protector, label);
        self.transactions
            .reject_transaction(sender, replay_protector, hash);
    }

    pub(crate) fn log_txn_latency(
        insertion_info: &InsertionInfo,
        bucket: &str,
        stage: &'static str,
        priority: &str,
    ) {
        if let Ok(time_delta) = SystemTime::now().duration_since(insertion_info.insertion_time) {
            counters::core_mempool_txn_commit_latency(
                stage,
                insertion_info.submitted_by_label(),
                bucket,
                time_delta,
                priority,
                insertion_info
                    .consensus_pulled_counter
                    .load(Ordering::Relaxed),
            );
        }
    }

    fn log_consensus_pulled_latency(
        &self,
        account: AccountAddress,
        replay_protector: ReplayProtector,
    ) {
        if let Some((insertion_info, bucket, priority)) = self
            .transactions
            .get_insertion_info_and_bucket(&account, replay_protector)
        {
            let prev_count = insertion_info
                .consensus_pulled_counter
                .fetch_add(1, Ordering::Relaxed);
            Self::log_txn_latency(
                insertion_info,
                bucket.as_str(),
                counters::CONSENSUS_PULLED_LABEL,
                priority.as_str(),
            );
            counters::CORE_MEMPOOL_TXN_CONSENSUS_PULLED_BY_BUCKET
                .with_label_values(&[bucket.as_str()])
                .observe((prev_count + 1) as f64);
        }
    }

    fn log_commit_rejected_latency(
        &self,
        account: AccountAddress,
        replay_protector: ReplayProtector,
        stage: &'static str,
    ) {
        if let Some((insertion_info, bucket, priority)) = self
            .transactions
            .get_insertion_info_and_bucket(&account, replay_protector)
        {
            Self::log_txn_latency(insertion_info, bucket.as_str(), stage, priority.as_str());
        }
    }

    fn log_commit_and_parked_latency(
        insertion_info: &InsertionInfo,
        bucket: &str,
        priority: &str,
        tracked_use_case: Option<(UseCaseKey, &String)>,
    ) {
        let pull_count = insertion_info
            .consensus_pulled_counter
            .load(Ordering::Relaxed);
        let parked_duration = if let Some(park_time) = insertion_info.park_time {
            let parked_duration = insertion_info
                .ready_time
                .duration_since(park_time)
                .unwrap_or(Duration::ZERO);
            counters::core_mempool_txn_commit_latency(
                counters::PARKED_TIME_LABEL,
                insertion_info.submitted_by_label(),
                bucket,
                parked_duration,
                priority,
                pull_count,
            );
            parked_duration
        } else {
            Duration::ZERO
        };

        if let Ok(commit_duration) = SystemTime::now().duration_since(insertion_info.insertion_time)
        {
            let commit_minus_parked = commit_duration
                .checked_sub(parked_duration)
                .unwrap_or(Duration::ZERO);
            counters::core_mempool_txn_commit_latency(
                counters::NON_PARKED_COMMIT_ACCEPTED_LABEL,
                insertion_info.submitted_by_label(),
                bucket,
                commit_minus_parked,
                priority,
                pull_count,
            );

            if insertion_info.park_time.is_none() {
                let use_case_label = tracked_use_case
                    .as_ref()
                    .map_or("entry_user_other", |(_, use_case_name)| {
                        use_case_name.as_str()
                    });

                counters::TXN_E2E_USE_CASE_COMMIT_LATENCY
                    .with_label_values(&[
                        use_case_label,
                        insertion_info.submitted_by_label(),
                        bucket,
                    ])
                    .observe(commit_duration.as_secs_f64());
            }
        }
    }

    fn log_commit_latency(
        &self,
        account: AccountAddress,
        replay_protector: ReplayProtector,
        tracked_use_case: Option<(UseCaseKey, &String)>,
        block_timestamp: Duration,
        prev_block_timestamp: Option<Duration>,
    ) {
        if let Some((insertion_info, bucket, priority)) = self
            .transactions
            .get_insertion_info_and_bucket(&account, replay_protector)
        {
            Self::log_txn_latency(
                insertion_info,
                bucket.as_str(),
                counters::COMMIT_ACCEPTED_LABEL,
                priority.as_str(),
            );
            Self::log_commit_and_parked_latency(
                insertion_info,
                bucket.as_str(),
                priority.as_str(),
                tracked_use_case,
            );

            let insertion_timestamp =
                aptos_infallible::duration_since_epoch_at(&insertion_info.insertion_time);
            let pull_count = insertion_info
                .consensus_pulled_counter
                .load(Ordering::Relaxed);
            let submitted_by = insertion_info.submitted_by_label();
            let priority_str = priority.to_string();
            for (stage, latency) in [
                (
                    counters::COMMIT_ACCEPTED_BLOCK_LABEL,
                    block_timestamp.checked_sub(insertion_timestamp),
                ),
                (
                    counters::COMMIT_ACCEPTED_PREV_BLOCK_LABEL,
                    prev_block_timestamp.and_then(|prev| prev.checked_sub(insertion_timestamp)),
                ),
            ] {
                if let Some(latency) = latency {
                    counters::core_mempool_txn_commit_latency(
                        stage,
                        submitted_by,
                        bucket.as_str(),
                        latency,
                        priority_str.as_str(),
                        pull_count,
                    );
                }
            }
        }
    }

    pub(crate) fn get_by_hash(&self, hash: HashValue) -> Option<SignedTransaction> {
        self.transactions.get_by_hash(hash)
    }

    /// 将交易加入 mempool，并执行核心池层面的基础校验。
    ///
    /// VM 校验和过滤已在 shared mempool task 中完成；这里重点检查账户序列号、过期时间、
    /// 容量、重复提交和索引更新。成功插入后交易可能进入 ready 队列，也可能因为序列号
    /// 缺口进入 parking lot。返回状态只表示是否进入本地 mempool，不代表会被共识采纳。
    pub(crate) fn add_txn(
        &mut self,
        txn: SignedTransaction,
        ranking_score: u64,
        // orderless 交易不读取账户 sequence number，因此这里为 `None`；sequence number
        // 交易必须传入链上账户当前序列号。
        account_sequence_number: Option<u64>,
        timeline_state: TimelineState,
        client_submitted: bool,
        // 远端发送方把交易放入其 mempool 的 ready 时间，单位为 Unix epoch 毫秒；本节点
        // 用它计算广播传播延迟，不参与排序正确性。
        ready_time_at_sender: Option<u64>,
        // 发送方视角下本节点的广播优先级，仅用于指标和传播调度分析。
        priority: Option<BroadcastPeerPriority>,
    ) -> MempoolStatus {
        trace!(
            LogSchema::new(LogEntry::AddTxn)
                .txns(TxnsLog::new_txn(txn.sender(), txn.replay_protector())),
            committed_seq_number = account_sequence_number
        );

        if let ReplayProtector::SequenceNumber(txn_seq_num) = txn.replay_protector() {
            // 不接收已经低于链上账户 sequence number 的旧交易，否则会占用容量且永远无法执行。
            match &account_sequence_number {
                Some(account_sequence_number) => {
                    if txn_seq_num < *account_sequence_number {
                        return MempoolStatus::new(MempoolStatusCode::InvalidSeqNumber)
                            .with_message(format!(
                                "transaction sequence number is {}, current sequence number is  {}",
                                txn_seq_num, account_sequence_number,
                            ));
                    }
                },
                None => {
                    return MempoolStatus::new(MempoolStatusCode::InvalidSeqNumber).with_message(
                        format!(
                            "transaction has sequence number {}, but not sequence number provided for sender's account",
                            txn_seq_num,
                        ),
                    );
                },
            }
        };

        let now = SystemTime::now();
        let expiration_time =
            aptos_infallible::duration_since_epoch_at(&now) + self.system_transaction_timeout;

        let sender = txn.sender();
        let txn_info = MempoolTransaction::new(
            txn.clone(),
            expiration_time,
            ranking_score,
            timeline_state,
            now,
            client_submitted,
            priority.clone(),
        );

        let submitted_by_label = txn_info.insertion_info.submitted_by_label();
        let status = self.transactions.insert(txn_info, account_sequence_number);
        let now = aptos_infallible::duration_since_epoch().as_millis() as u64;

        if status.code == MempoolStatusCode::Accepted {
            aptos_transaction_tracing::store::TransactionTraceStore::global().maybe_start_trace(
                txn.committed_hash(),
                sender,
                aptos_infallible::duration_since_epoch().as_micros() as u64,
            );
            counters::SENDER_BUCKET_FREQUENCIES
                .with_label_values(&[sender_bucket(
                    &sender,
                    self.transactions.num_sender_buckets(),
                )
                .to_string()
                .as_str()])
                .inc();
            if let Some(ready_time_at_sender) = ready_time_at_sender {
                let bucket = self.transactions.get_bucket(ranking_score, &sender);
                counters::core_mempool_txn_commit_latency(
                    counters::BROADCAST_RECEIVED_LABEL,
                    submitted_by_label,
                    bucket.as_str(),
                    Duration::from_millis(now.saturating_sub(ready_time_at_sender)),
                    priority
                        .map_or_else(|| "Unknown".to_string(), |priority| priority.to_string())
                        .as_str(),
                    0,
                );
            }
        }
        counters::core_mempool_txn_ranking_score(
            counters::INSERT_LABEL,
            status.code.to_string().as_str(),
            self.transactions
                .get_bucket(ranking_score, &sender)
                .as_str(),
            ranking_score,
        );
        status
    }

    /// 判断同账户前序交易是否已经被本次或之前的共识拉取选择。
    ///
    /// `inserted` 记录本次 batch 已选交易；`exclude_transactions` 记录共识/Quorum Store
    /// 已拉走但尚未提交的交易。只要前序交易在任一集合中，当前 sequence number 交易就
    /// 可以跟随进入同一 batch，保持账户内执行顺序。
    fn txn_was_chosen(
        account_address: AccountAddress,
        sequence_number: u64,
        inserted: &HashSet<(AccountAddress, ReplayProtector)>,
        exclude_transactions: &BTreeMap<TransactionSummary, TransactionInProgress>,
    ) -> bool {
        if inserted.contains(&(
            account_address,
            ReplayProtector::SequenceNumber(sequence_number),
        )) {
            return true;
        }

        // TODO：确认该 range 查询在 `TransactionSummary` 排序变化时仍能精确覆盖同一
        // `(account, sequence_number)` 的所有 hash 变体。
        let min_inclusive = TxnPointer::new(
            account_address,
            ReplayProtector::SequenceNumber(sequence_number),
            HashValue::zero(),
        );
        let max_exclusive = TxnPointer::new(
            account_address,
            ReplayProtector::SequenceNumber(sequence_number.saturating_add(1)),
            HashValue::zero(),
        );

        exclude_transactions
            .range(min_inclusive..max_exclusive)
            .next()
            .is_some()
    }

    /// 为 consensus 或 Quorum Store 拉取下一批候选交易。
    ///
    /// `exclude_transactions` 是已经被共识侧拉走但尚未提交的交易集合，mempool 必须过滤它
    /// 以避免同一交易在多个未提交分支中重复出现。`return_non_full` 为 `false` 时，只有
    /// 达到交易数或字节上限才返回 batch；Quorum Store 通常应传 `true`，允许及时形成
    /// 可用性 batch。函数会维护账户 sequence 依赖：高 gas 的后序交易可被暂存到
    /// `skipped`，等前序交易已在本次或历史拉取中出现后再加入结果。
    #[allow(clippy::explicit_counter_loop)]
    pub(crate) fn get_batch(
        &self,
        max_txns: u64,
        max_bytes: u64,
        return_non_full: bool,
        exclude_transactions: BTreeMap<TransactionSummary, TransactionInProgress>,
    ) -> Vec<SignedTransaction> {
        let start_time = Instant::now();
        let exclude_size = exclude_transactions.len();
        let mut inserted = HashSet::new();

        let gas_end_time = start_time.elapsed();

        let mut result = vec![];
        // `skipped` 用来处理同一账户后序交易 gas 更高的场景。priority index 可能先看到
        // sequence 2、后看到 sequence 1；后序交易不能越过前序执行，因此先暂存，当前序
        // 祖先被选入后再连续补回。
        let mut skipped = HashSet::new();
        let mut total_bytes = 0;
        let mut txn_walked = 0usize;
        // 按 gas/ranking 顺序遍历 ready 队列，同时用账户序列规则修正最终 batch 顺序。
        'main: for txn in self.transactions.iter_queue() {
            txn_walked += 1;
            let txn_ptr = TxnPointer::from(txn);

            // TODO：此前移除了 gas upgraded 特例，需要确认 Quorum Store 是否仍需要该行为。
            if exclude_transactions.contains_key(&txn_ptr) {
                continue;
            }
            let txn_replay_protector = txn.replay_protector;
            match txn_replay_protector {
                ReplayProtector::SequenceNumber(txn_seq) => {
                    let txn_in_sequence = txn_seq > 0
                        && Self::txn_was_chosen(
                            txn.address,
                            txn_seq - 1,
                            &inserted,
                            &exclude_transactions,
                        );
                    let account_sequence_number =
                        self.transactions.get_account_sequence_number(&txn.address);
                    // 交易是账户下一个可执行序列号，或其前序已经被本次/历史拉取选中时，
                    // 才能进入 batch。
                    if txn_in_sequence || account_sequence_number == Some(&txn_seq) {
                        inserted.insert((txn.address, txn_replay_protector));
                        result.push((txn.address, txn_replay_protector));
                        if (result.len() as u64) == max_txns {
                            break;
                        }
                        // 前序交易加入后，尝试连续释放之前因缺前序而跳过的同账户交易。
                        let (skipped_txn_sender, mut skipped_txn_seq_num) =
                            (txn.address, txn_seq + 1);
                        while skipped.remove(&(skipped_txn_sender, skipped_txn_seq_num)) {
                            inserted.insert((
                                skipped_txn_sender,
                                ReplayProtector::SequenceNumber(skipped_txn_seq_num),
                            ));
                            result.push((
                                skipped_txn_sender,
                                ReplayProtector::SequenceNumber(skipped_txn_seq_num),
                            ));
                            if (result.len() as u64) == max_txns {
                                break 'main;
                            }
                            skipped_txn_seq_num += 1;
                        }
                    } else {
                        skipped.insert((txn.address, txn_seq));
                    }
                },
                ReplayProtector::Nonce(_) => {
                    inserted.insert((txn.address, txn_replay_protector));
                    result.push((txn.address, txn_replay_protector));
                    if (result.len() as u64) == max_txns {
                        break;
                    }
                },
            };
        }
        let result_size = result.len();
        let result_end_time = start_time.elapsed();
        let result_time = result_end_time.saturating_sub(gas_end_time);

        let mut block = Vec::with_capacity(result_size);
        let mut full_bytes = false;
        for (sender, replay_protector) in result {
            if let Some((txn, ranking_score)) = self
                .transactions
                .get_with_ranking_score(&sender, replay_protector)
            {
                let txn_size = txn.txn_bytes_len() as u64;
                if total_bytes + txn_size > max_bytes {
                    full_bytes = true;
                    break;
                }
                total_bytes += txn_size;
                block.push(txn);
                if total_bytes == max_bytes {
                    full_bytes = true;
                }
                counters::core_mempool_txn_ranking_score(
                    counters::CONSENSUS_PULLED_LABEL,
                    counters::CONSENSUS_PULLED_LABEL,
                    self.transactions
                        .get_bucket(ranking_score, &sender)
                        .as_str(),
                    ranking_score,
                );
            }
        }
        let block_end_time = start_time.elapsed();
        let block_time = block_end_time.saturating_sub(result_end_time);

        if result_size > 0 {
            debug!(
                LogSchema::new(LogEntry::GetBlock),
                seen_consensus = exclude_size,
                walked = txn_walked,
                // 字节上限和 non-full 策略应用前的候选数量。
                result_size = result_size,
                // non-full 策略应用前的累计字节数。
                byte_size = total_bytes,
                block_size = block.len(),
                return_non_full = return_non_full,
                result_time_ms = result_time.as_millis(),
                block_time_ms = block_time.as_millis(),
            );
        } else {
            sample!(
                SampleRate::Duration(Duration::from_secs(60)),
                debug!(
                    LogSchema::new(LogEntry::GetBlock),
                    seen_consensus = exclude_size,
                    walked = txn_walked,
                    // 字节上限和 non-full 策略应用前的候选数量。
                    result_size = result_size,
                    // non-full 策略应用前的累计字节数。
                    byte_size = total_bytes,
                    block_size = block.len(),
                    return_non_full = return_non_full,
                    result_time_ms = result_time.as_millis(),
                    block_time_ms = block_time.as_millis(),
                )
            );
        }

        if !return_non_full && !full_bytes && (block.len() as u64) < max_txns {
            block.clear();
        }

        counters::mempool_service_transactions(counters::GET_BLOCK_LABEL, block.len());
        counters::MEMPOOL_SERVICE_BYTES_GET_BLOCK.observe(total_bytes as f64);
        for transaction in &block {
            self.log_consensus_pulled_latency(transaction.sender(), transaction.replay_protector());
        }
        block
    }

    /// 按 system TTL 执行 core mempool 周期性 GC。
    ///
    /// system TTL 是节点本地保护机制，即使 consensus 没有提交新区块，也会清理长期滞留
    /// 的交易和相关指标/序列号缓存。
    pub(crate) fn gc(&mut self) {
        let now = aptos_infallible::duration_since_epoch();
        self.transactions.gc_by_system_ttl(now);
    }

    /// 按客户端指定的交易过期时间执行 GC。
    ///
    /// 该路径通常由 commit 或 Quorum Store 拉取前触发，使用区块时间或当前系统时间作为
    /// 过期边界。
    pub(crate) fn gc_by_expiration_time(&mut self, block_time: Duration) {
        self.transactions.gc_by_expiration_time(block_time);
    }

    /// 从 shared mempool timeline 读取广播 batch，并返回新的 last timeline id。
    ///
    /// 每笔交易会携带本节点进入 ready 状态的 Unix epoch 毫秒时间戳，远端可用它估算
    /// 传播延迟。读取只观察 timeline，不删除交易；真正推进 peer 视角的位置由网络层在
    /// 广播发送成功后更新。
    pub(crate) fn read_timeline(
        &self,
        sender_bucket: MempoolSenderBucket,
        timeline_id: &MultiBucketTimelineIndexIds,
        count: usize,
        before: Option<Instant>,
        priority_of_receiver: BroadcastPeerPriority,
    ) -> (Vec<(SignedTransaction, u64)>, MultiBucketTimelineIndexIds) {
        self.transactions.read_timeline(
            sender_bucket,
            timeline_id,
            count,
            before,
            priority_of_receiver,
        )
    }

    /// 按指定 timeline 区间重读交易及其 ready 时间。
    ///
    /// 该函数用于重发 expired/retry broadcast。区间端点来自先前的 `MempoolMessageId`，
    /// 因而只返回仍存在于本地 mempool 的交易；已经提交或 GC 的交易会被自然过滤掉。
    pub(crate) fn timeline_range(
        &self,
        sender_bucket: MempoolSenderBucket,
        start_end_pairs: HashMap<TimelineIndexIdentifier, (u64, u64)>,
    ) -> Vec<(SignedTransaction, u64)> {
        self.transactions
            .timeline_range(sender_bucket, start_end_pairs)
    }

    pub(crate) fn timeline_range_of_message(
        &self,
        sender_start_end_pairs: HashMap<
            MempoolSenderBucket,
            HashMap<TimelineIndexIdentifier, (u64, u64)>,
        >,
    ) -> Vec<(SignedTransaction, u64)> {
        sender_start_end_pairs
            .iter()
            .flat_map(|(sender_bucket, start_end_pairs)| {
                self.transactions
                    .timeline_range(*sender_bucket, start_end_pairs.clone())
            })
            .collect()
    }

    pub fn gen_snapshot(&self) -> TxnsLog {
        self.transactions.gen_snapshot()
    }

    #[cfg(test)]
    pub fn get_parking_lot_size(&self) -> usize {
        self.transactions.get_parking_lot_size()
    }

    #[cfg(test)]
    pub fn get_transaction_store(&self) -> &TransactionStore {
        &self.transactions
    }

    pub fn get_parking_lot_addresses(&self) -> Vec<(AccountAddress, u64)> {
        self.transactions.get_parking_lot_addresses()
    }
}
