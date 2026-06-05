// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! Quorum Store 本地 batch 生成器。
//!
//! `BatchGenerator` 周期性从 mempool 拉取交易，按 gas bucket 和 batch kind 切分 batch，先持久化再广播。
//! 它还维护“正在等待 proof 的交易集合”，避免同一交易在 proof 完成、提交或过期前被重复拉取。
//! shutdown 通过 command channel 收到并 ACK；未完成 batch 的恢复边界由持久化的 `BatchId` 和 batch DB 保证。

use crate::{
    monitor,
    network::{NetworkSender, QuorumStoreSender},
    quorum_store::{
        batch_store::BatchWriter,
        counters,
        quorum_store_db::QuorumStoreStorage,
        types::Batch,
        utils::{MempoolProxy, TimeExpirations},
    },
};
use aptos_config::config::QuorumStoreConfig;
use aptos_consensus_types::{
    common::{TransactionInProgress, TransactionSummary},
    proof_of_store::{BatchInfoExt, BatchKind, TBatchInfo},
};
use aptos_experimental_runtimes::thread_manager::optimal_min_len;
use aptos_logger::prelude::*;
use aptos_mempool::QuorumStoreRequest;
use aptos_types::{quorum_store::BatchId, transaction::SignedTransaction, PeerId};
use futures_channel::mpsc::Sender;
use rayon::prelude::*;
use std::{
    collections::{btree_map::Entry, BTreeMap, HashMap},
    sync::Arc,
    time::{Duration, Instant},
};
use tokio::time::Interval;

#[derive(Debug)]
pub enum BatchGeneratorCommand {
    CommitNotification(u64, Vec<BatchInfoExt>),
    ProofExpiration(Vec<BatchId>),
    RemoteBatch(Batch<BatchInfoExt>),
    Shutdown(tokio::sync::oneshot::Sender<()>),
}

#[derive(Copy, Clone, PartialEq, Eq)]
pub struct BackPressure {
    pub txn_count: bool,
    pub proof_count: bool,
}

struct BatchInProgress {
    txns: Vec<TransactionSummary>,
    expiry_time_usecs: u64,
}

impl BatchInProgress {
    fn new(txns: Vec<TransactionSummary>, expiry_time_usecs: u64) -> Self {
        Self {
            txns,
            expiry_time_usecs,
        }
    }
}

pub struct BatchGenerator {
    epoch: u64,
    my_peer_id: PeerId,
    batch_id: BatchId,
    db: Arc<dyn QuorumStoreStorage>,
    batch_writer: Arc<dyn BatchWriter>,
    config: QuorumStoreConfig,
    mempool_proxy: MempoolProxy,
    batches_in_progress: HashMap<(PeerId, BatchId), BatchInProgress>,
    txns_in_progress_sorted: BTreeMap<TransactionSummary, TransactionInProgress>,
    batch_expirations: TimeExpirations<(PeerId, BatchId)>,
    latest_block_timestamp: u64,
    last_end_batch_time: Instant,
    // Quorum Store 背压状态，由 proof manager 根据剩余交易和 proof 数量更新。
    back_pressure: BackPressure,
    /// mempool 拉取轮次的单调计数器，用于交易链路 tracing。
    pull_round: u64,
    /// 已创建 batch 总数的单调计数器，用于交易链路 tracing。
    total_batches_created: u64,
    /// 最近 batch 创建记录，最多保留 500 条。
    ///
    /// 每条记录对应一次产生 batch 的 pull round，并包含 gas bucket 分布；按 75ms/round 粗略可覆盖约 37 秒。
    recent_batch_records:
        std::collections::VecDeque<aptos_transaction_tracing::types::BatchCreationRecord>,
    /// tracing 记录共享的 batch bucket 边界，使用 `Arc` 避免每条记录重复克隆。
    tracing_bucket_boundaries: std::sync::Arc<Vec<u64>>,
}

impl BatchGenerator {
    /// 根据交易属性决定 batch kind。
    ///
    /// 这是新增分类规则的集中入口；当前 encrypted 交易必须进入 `Encrypted` batch，普通交易进入 `Normal`。
    fn categorize_transaction(txn: &SignedTransaction) -> BatchKind {
        if txn.is_encrypted_txn() {
            BatchKind::Encrypted
        } else {
            BatchKind::Normal
        }
    }

    /// 对同一 batch kind 的交易执行 gas bucket 切分。
    ///
    /// 输入交易已按 gas 降序排列。函数会从高 gas bucket 向低 gas bucket 推进，并在 batch 数上限耗尽时停止。
    /// 未落入非零 bucket 的剩余交易进入 zero bucket。
    fn process_transaction_group(
        &mut self,
        batches: &mut Vec<Batch<BatchInfoExt>>,
        txns: &mut Vec<SignedTransaction>,
        expiry_time: u64,
        reverse_buckets_excluding_zero: &[u64],
        max_batches_remaining: &mut u64,
        batch_kind: BatchKind,
    ) {
        for bucket_start in reverse_buckets_excluding_zero {
            if txns.is_empty() || *max_batches_remaining == 0 {
                break;
            }

            // 交易按 gas 降序排列；这里用反向 key 找出当前 bucket 覆盖的前缀范围。
            let num_txns_in_bucket = match txns
                .binary_search_by_key(&(u64::MAX - (*bucket_start - 1), PeerId::ZERO), |txn| {
                    (u64::MAX - txn.gas_unit_price(), txn.sender())
                }) {
                Ok(index) => index,
                Err(index) => index,
            };
            if num_txns_in_bucket == 0 {
                continue;
            }

            self.push_bucket_to_batches(
                batches,
                txns,
                num_txns_in_bucket,
                expiry_time,
                *bucket_start,
                max_batches_remaining,
                batch_kind,
            );
        }
        // 非零 bucket 处理完后，剩余交易统一放入 zero bucket。
        if !txns.is_empty() && *max_batches_remaining > 0 {
            self.push_bucket_to_batches(
                batches,
                txns,
                txns.len(),
                expiry_time,
                0,
                max_batches_remaining,
                batch_kind,
            );
        }
    }

    pub(crate) fn new(
        epoch: u64,
        my_peer_id: PeerId,
        config: QuorumStoreConfig,
        db: Arc<dyn QuorumStoreStorage>,
        batch_writer: Arc<dyn BatchWriter>,
        mempool_tx: Sender<QuorumStoreRequest>,
        mempool_txn_pull_timeout_ms: u64,
    ) -> Self {
        let batch_id = if let Some(mut id) = db
            .clean_and_get_batch_id(epoch)
            .expect("Could not read from db")
        {
            // 如果节点在创建 batch 中途关闭，DB 中可能已经保存了上次使用过的 id；启动时递增以避免 digest/id 复用。
            id.increment();
            id
        } else {
            BatchId::new(aptos_infallible::duration_since_epoch().as_micros() as u64)
        };
        debug!("Initialized with batch_id of {}", batch_id);
        let mut incremented_batch_id = batch_id;
        incremented_batch_id.increment();
        db.save_batch_id(epoch, incremented_batch_id)
            .expect("Could not save to db");

        let tracing_bucket_boundaries = std::sync::Arc::new(config.batch_buckets.clone());
        Self {
            epoch,
            my_peer_id,
            batch_id,
            db,
            batch_writer,
            config,
            mempool_proxy: MempoolProxy::new(mempool_tx, mempool_txn_pull_timeout_ms),
            batches_in_progress: HashMap::new(),
            txns_in_progress_sorted: BTreeMap::new(),
            batch_expirations: TimeExpirations::new(),
            latest_block_timestamp: 0,
            last_end_batch_time: Instant::now(),
            back_pressure: BackPressure {
                txn_count: false,
                proof_count: false,
            },
            pull_round: 0,
            total_batches_created: 0,
            recent_batch_records: std::collections::VecDeque::new(),
            tracing_bucket_boundaries,
        }
    }

    fn insert_batch(
        &mut self,
        author: PeerId,
        batch_id: BatchId,
        txns: Vec<SignedTransaction>,
        expiry_time_usecs: u64,
    ) {
        if self.batches_in_progress.contains_key(&(author, batch_id)) {
            return;
        }

        let txns_in_progress: Vec<_> = txns
            .par_iter()
            .with_min_len(optimal_min_len(txns.len(), 32))
            .map(|txn| {
                (
                    TransactionSummary::new(
                        txn.sender(),
                        txn.replay_protector(),
                        txn.committed_hash(),
                    ),
                    TransactionInProgress::new(txn.gas_unit_price()),
                )
            })
            .collect();

        let mut txns = vec![];
        for (summary, info) in txns_in_progress {
            let txn_info = self
                .txns_in_progress_sorted
                .entry(summary)
                .or_insert_with(|| TransactionInProgress::new(info.gas_unit_price));
            txn_info.increment();
            txn_info.gas_unit_price = info.gas_unit_price.max(txn_info.gas_unit_price);
            txns.push(summary);
        }
        let updated_expiry_time_usecs = self
            .batches_in_progress
            .get(&(author, batch_id))
            .map_or(expiry_time_usecs, |batch_in_progress| {
                expiry_time_usecs.max(batch_in_progress.expiry_time_usecs)
            });
        self.batches_in_progress.insert(
            (author, batch_id),
            BatchInProgress::new(txns, updated_expiry_time_usecs),
        );
        self.batch_expirations
            .add_item((author, batch_id), updated_expiry_time_usecs);
    }

    fn create_new_batch(
        &mut self,
        txns: Vec<SignedTransaction>,
        expiry_time: u64,
        bucket_start: u64,
        batch_kind: BatchKind,
    ) -> Batch<BatchInfoExt> {
        let batch_id = self.batch_id;
        self.batch_id.increment();
        self.db
            .save_batch_id(self.epoch, self.batch_id)
            .expect("Could not save to db");

        self.insert_batch(self.my_peer_id, batch_id, txns.clone(), expiry_time);

        let batch_version = if self.config.enable_batch_v2_tx {
            "v2"
        } else {
            "v1"
        };
        let kind_str = if self.config.enable_batch_v2_tx {
            match batch_kind {
                BatchKind::Normal => "normal",
                BatchKind::Encrypted => "encrypted",
            }
        } else {
            "na"
        };
        counters::CREATED_BATCHES_COUNT
            .with_label_values(&[batch_version, kind_str])
            .inc();
        counters::num_txn_per_batch(bucket_start.to_string().as_str(), txns.len(), batch_version);
        counters::CREATED_TXNS_BY_KIND
            .with_label_values(&[batch_version, kind_str])
            .inc_by(txns.len() as u64);

        // tracing 开启时总是收集 hash 并注册 batch。
        // `register_batch` 只会在 TraceStore 的 DashMap 中过滤目标交易，成本较低；这样被追踪交易可以覆盖
        // 从 `BlockProposed` 到 `Committed` 的完整流水线。昂贵的 `QsBatchPull` metadata 循环才受
        // `should_sample_batch()` 控制。
        let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
        let txn_hashes: Option<Vec<_>> = if store.is_enabled() {
            Some(txns.iter().map(|t| t.committed_hash()).collect())
        } else {
            None
        };

        let batch = if self.config.enable_batch_v2_tx {
            Batch::new_v2(
                batch_id,
                txns,
                self.epoch,
                expiry_time,
                self.my_peer_id,
                bucket_start,
                batch_kind,
            )
        } else {
            Batch::new_v1(
                batch_id,
                txns,
                self.epoch,
                expiry_time,
                self.my_peer_id,
                bucket_start,
            )
        };

        if let Some(hashes) = &txn_hashes {
            store.register_batch(*batch.digest(), hashes);
            store.record_batch_stage(
                batch.digest(),
                aptos_transaction_tracing::types::TransactionStage::QsBatchCreated,
            );
        }

        batch
    }

    /// 从 `txns` 前缀取出 `num_txns_in_bucket` 笔交易并切成一个或多个 batch。
    ///
    /// 切分同时受单 batch 交易数、单 batch 字节数和剩余 batch 数限制。被放入 batch 的交易会从 `txns`
    /// 中 drain，所有权转移到新建 batch；超大交易会被跳过以避免循环无法前进。
    fn push_bucket_to_batches(
        &mut self,
        batches: &mut Vec<Batch<BatchInfoExt>>,
        txns: &mut Vec<SignedTransaction>,
        num_txns_in_bucket: usize,
        expiry_time: u64,
        bucket_start: u64,
        total_batches_remaining: &mut u64,
        batch_kind: BatchKind,
    ) {
        let mut txns_remaining = num_txns_in_bucket;
        while txns_remaining > 0 {
            if *total_batches_remaining == 0 {
                return;
            }
            let max_batch_txns = match batch_kind {
                BatchKind::Encrypted => self.config.sender_max_encrypted_batch_txns,
                BatchKind::Normal => self.config.sender_max_batch_txns,
            };
            let num_take_txns = std::cmp::min(max_batch_txns, txns_remaining);
            let mut batch_bytes_remaining = self.config.sender_max_batch_bytes as u64;
            let num_batch_txns = txns
                .iter()
                .take(num_take_txns)
                .take_while(|txn| {
                    let txn_bytes = txn.txn_bytes_len() as u64;
                    if batch_bytes_remaining.checked_sub(txn_bytes).is_some() {
                        batch_bytes_remaining -= txn_bytes;
                        true
                    } else {
                        false
                    }
                })
                .count();
            if num_batch_txns > 0 {
                let batch_txns: Vec<_> = txns.drain(0..num_batch_txns).collect();
                let batch =
                    self.create_new_batch(batch_txns, expiry_time, bucket_start, batch_kind);
                batches.push(batch);
                *total_batches_remaining = total_batches_remaining.saturating_sub(1);
                txns_remaining -= num_batch_txns;
            } else {
                // 第一笔交易本身超过 `sender_max_batch_bytes`，跳过它以避免循环永远无法 drain 前缀。
                if let Some(txn) = txns.drain(0..1).next() {
                    warn!(
                        "Skipping transaction that exceeds sender_max_batch_bytes ({} bytes): sender={}, size={}",
                        self.config.sender_max_batch_bytes,
                        txn.sender(),
                        txn.txn_bytes_len()
                    );
                    counters::BATCH_GENERATOR_SKIPPED_OVERSIZED_TXN.inc();
                }
                txns_remaining -= 1;
            }
        }
    }

    fn bucket_into_batches(
        &mut self,
        pulled_txns: &mut Vec<SignedTransaction>,
        expiry_time: u64,
    ) -> Vec<Batch<BatchInfoExt>> {
        // 按 gas 降序稳定排序。相同 gas 的交易保留 mempool 原始顺序，因此不会重排同账户 sequence number。
        pulled_txns.sort_by_key(|txn| u64::MAX - txn.gas_unit_price());

        let reverse_buckets_excluding_zero: Vec<_> = self
            .config
            .batch_buckets
            .iter()
            .skip(1)
            .rev()
            .cloned()
            .collect();

        let mut max_batches_remaining = self.config.sender_max_num_batches as u64;
        let mut batches = vec![];

        // 只有启用 BatchV2 时才按 batch kind 分类；V1 路径不支持 encrypted batch。
        if self.config.enable_batch_v2_tx {
            // 按 batch kind 分组，避免 encrypted 和 normal 交易混入同一个 batch。
            let mut txns_by_kind: HashMap<BatchKind, Vec<SignedTransaction>> = HashMap::new();

            for txn in pulled_txns.drain(..) {
                let batch_kind = Self::categorize_transaction(&txn);
                txns_by_kind.entry(batch_kind).or_default().push(txn);
            }

            // 每个 kind 内再次按 gas 降序稳定排序，保持相同 gas 下的 mempool 顺序。
            for txns in txns_by_kind.values_mut() {
                txns.sort_by_key(|txn| u64::MAX - txn.gas_unit_price());
            }

            // 按固定 kind 顺序处理：先 normal，再 encrypted。
            // 这保持与历史提案负载的兼容性，并优先让普通交易进入有限的 batch 配额。
            let batch_kind_order = [BatchKind::Normal, BatchKind::Encrypted];

            for &batch_kind in &batch_kind_order {
                if let Some(mut txns) = txns_by_kind.remove(&batch_kind) {
                    self.process_transaction_group(
                        &mut batches,
                        &mut txns,
                        expiry_time,
                        &reverse_buckets_excluding_zero,
                        &mut max_batches_remaining,
                        batch_kind,
                    );
                }
            }
        } else {
            // 兼容旧路径：BatchV1 不支持 encrypted 交易，因此先过滤 encrypted，再把剩余交易按 normal 处理。
            if pulled_txns.iter().any(|txn| txn.is_encrypted_txn()) {
                error!(
                    "QS: Found encrypted transaction(s) in pulled_txns when BatchV2 is disabled. These will be filtered out."
                );
            }
            pulled_txns.retain(|txn| !txn.is_encrypted_txn());

            self.process_transaction_group(
                &mut batches,
                pulled_txns,
                expiry_time,
                &reverse_buckets_excluding_zero,
                &mut max_batches_remaining,
                BatchKind::Normal,
            );
        }

        batches
    }

    fn remove_batch_in_progress(&mut self, author: PeerId, batch_id: BatchId) -> bool {
        let removed = self.batches_in_progress.remove(&(author, batch_id));
        match removed {
            Some(batch_in_progress) => {
                for txn in batch_in_progress.txns {
                    if let Entry::Occupied(mut o) = self.txns_in_progress_sorted.entry(txn) {
                        let info = o.get_mut();
                        if info.decrement() == 0 {
                            o.remove();
                        }
                    }
                }
                true
            },
            None => false,
        }
    }

    #[cfg(test)]
    pub fn remove_batch_in_progress_for_test(&mut self, author: PeerId, batch_id: BatchId) -> bool {
        self.remove_batch_in_progress(author, batch_id)
    }

    #[cfg(test)]
    pub fn txns_in_progress_sorted_len(&self) -> usize {
        self.txns_in_progress_sorted.len()
    }

    pub(crate) async fn handle_scheduled_pull(
        &mut self,
        max_count: u64,
    ) -> Vec<Batch<BatchInfoExt>> {
        self.pull_round += 1;
        let excluded_count = self.txns_in_progress_sorted.len();
        counters::BATCH_PULL_EXCLUDED_TXNS.observe(excluded_count as f64);
        trace!("QS: excluding txs len: {:?}", excluded_count);

        let mut pulled_txns = self
            .mempool_proxy
            .pull_internal(
                max_count,
                self.config.sender_max_total_bytes as u64,
                self.txns_in_progress_sorted.clone(),
            )
            .await
            .unwrap_or_default();

        trace!("QS: pulled_txns len: {:?}", pulled_txns.len());

        // 为被追踪交易记录 `QsBatchPull` 及上下文。
        // 两级采样：`should_sample_batch()` 快速跳过大约 90% 的 pull round；进入采样后再按交易 hash
        // 过滤非追踪交易，避免对每轮拉取都做重 metadata 构造。
        {
            let store = aptos_transaction_tracing::store::TransactionTraceStore::global();
            if store.should_sample_batch(self.pull_round) {
                use std::sync::Arc;
                let mut pull_info: Option<Arc<aptos_transaction_tracing::types::BatchPullInfo>> =
                    None;
                for txn in &pulled_txns {
                    let hash = txn.committed_hash();
                    if !store.is_traced(&hash) {
                        continue;
                    }
                    let info = pull_info.get_or_insert_with(|| {
                        Arc::new(aptos_transaction_tracing::types::BatchPullInfo {
                            pull_round: self.pull_round,
                            total_batches_created: self.total_batches_created,
                            pulled_txn_count: pulled_txns.len() as u64,
                            pull_max_txn: max_count,
                            excluded_txn_count: excluded_count as u64,
                            bp_txn: self.back_pressure.txn_count,
                            bp_proof: self.back_pressure.proof_count,
                            recent_batches: Arc::new(
                                self.recent_batch_records.iter().cloned().collect(),
                            ),
                        })
                    });
                    store.set_gas_unit_price(&hash, txn.gas_unit_price());
                    store.record_stage_with_metadata(
                        &hash,
                        aptos_transaction_tracing::types::TransactionStage::QsBatchPull,
                        aptos_transaction_tracing::types::StageMetadata::BatchPull(Arc::clone(
                            info,
                        )),
                    );
                }
            }
        }

        if pulled_txns.is_empty() {
            counters::PULLED_EMPTY_TXNS_COUNT.inc();
            // 空拉取也计入 Quorum Store 指标，用于观察 mempool 缺货或背压导致的批次空转。
            counters::CREATED_EMPTY_BATCHES_COUNT.inc();

            counters::EMPTY_BATCH_CREATION_DURATION
                .observe_duration(self.last_end_batch_time.elapsed());
            self.last_end_batch_time = Instant::now();
            return vec![];
        } else {
            counters::PULLED_TXNS_COUNT.inc();
            counters::PULLED_TXNS_NUM.observe(pulled_txns.len() as f64);
            if pulled_txns.len() as u64 == max_count {
                counters::BATCH_PULL_FULL_TXNS.observe(max_count as f64)
            }
        }
        counters::BATCH_CREATION_DURATION.observe_duration(self.last_end_batch_time.elapsed());

        let bucket_compute_start = Instant::now();
        let pulled_count = pulled_txns.len() as u64;
        let expiry_time = aptos_infallible::duration_since_epoch().as_micros() as u64
            + self.config.batch_expiry_gap_when_init_usecs;
        let batches = self.bucket_into_batches(&mut pulled_txns, expiry_time);
        self.total_batches_created += batches.len() as u64;

        // tracing 开启时总是记录 `BatchCreationRecord`，该路径只遍历 batch 本身。
        // gas bucket 信息直接来自 batch metadata，复杂度为 O(num_batches)，不再逐交易扫描；即使 pull 采样
        // 跳过了单交易循环，`wait()` 摘要仍能看到最近 batch 分布。
        if aptos_transaction_tracing::store::TransactionTraceStore::global().is_enabled()
            && !batches.is_empty()
        {
            use aptos_consensus_types::proof_of_store::TBatchInfo;
            let gas_bucket_txn_counts: Vec<(u64, u64)> = batches
                .iter()
                .map(|b| (b.batch_info().gas_bucket_start(), b.batch_info().num_txns()))
                .collect();
            let now = aptos_infallible::duration_since_epoch().as_micros() as u64;
            self.recent_batch_records.push_back(
                aptos_transaction_tracing::types::BatchCreationRecord {
                    timestamp_usecs: now,
                    num_batches: batches.len() as u64,
                    pulled_txn_count: pulled_count,
                    pull_max_txn: max_count,
                    bp_txn: self.back_pressure.txn_count,
                    bp_proof: self.back_pressure.proof_count,
                    gas_bucket_txn_counts,
                    bucket_boundaries: self.tracing_bucket_boundaries.clone(),
                },
            );
            while self.recent_batch_records.len() > 500 {
                self.recent_batch_records.pop_front();
            }
        }
        self.last_end_batch_time = Instant::now();
        counters::BATCH_CREATION_COMPUTE_LATENCY.observe_duration(bucket_compute_start.elapsed());

        batches
    }

    pub(crate) fn handle_remote_batch(
        &mut self,
        author: PeerId,
        batch_id: BatchId,
        txns: Vec<SignedTransaction>,
    ) {
        let expiry_time_usecs = aptos_infallible::duration_since_epoch().as_micros() as u64
            + self.config.remote_batch_expiry_gap_when_init_usecs;
        self.insert_batch(author, batch_id, txns, expiry_time_usecs);
    }

    pub async fn start(
        mut self,
        mut network_sender: NetworkSender,
        mut cmd_rx: tokio::sync::mpsc::Receiver<BatchGeneratorCommand>,
        mut back_pressure_rx: tokio::sync::mpsc::Receiver<BackPressure>,
        mut interval: Interval,
    ) {
        let start = Instant::now();

        let mut last_non_empty_pull = start;
        let back_pressure_decrease_duration =
            Duration::from_millis(self.config.back_pressure.decrease_duration_ms);
        let back_pressure_increase_duration =
            Duration::from_millis(self.config.back_pressure.increase_duration_ms);
        let mut back_pressure_decrease_latest = start;
        let mut back_pressure_increase_latest = start;
        let mut dynamic_pull_txn_per_s = (self.config.back_pressure.dynamic_min_txn_per_s
            + self.config.back_pressure.dynamic_max_txn_per_s)
            / 2;

        loop {
            let _timer = counters::BATCH_GENERATOR_MAIN_LOOP.start_timer();

            tokio::select! {
                Some(updated_back_pressure) = back_pressure_rx.recv() => {
                    self.back_pressure = updated_back_pressure;
                },
                _ = interval.tick() => monitor!("batch_generator_handle_tick", {

                    let tick_start = Instant::now();
                    // TODO: 将背压动态调整逻辑拆成独立函数，便于单测 additive/multiplicative 行为。
                    if self.back_pressure.txn_count {
                        // 有交易数背压时按周期乘法降低拉取速率，直到配置的动态下限。
                        if back_pressure_decrease_latest.elapsed() >= back_pressure_decrease_duration {
                            back_pressure_decrease_latest = tick_start;
                            dynamic_pull_txn_per_s = std::cmp::max(
                                (dynamic_pull_txn_per_s as f64 * self.config.back_pressure.decrease_fraction) as u64,
                                self.config.back_pressure.dynamic_min_txn_per_s,
                            );
                            trace!("QS: dynamic_max_pull_txn_per_s: {}", dynamic_pull_txn_per_s);
                        }
                        counters::QS_BACKPRESSURE_TXN_COUNT.observe(1.0);
                        counters::QS_BACKPRESSURE_MAKE_STRICTER_TXN_COUNT.observe(1.0);
                        counters::QS_BACKPRESSURE_DYNAMIC_MAX.observe(dynamic_pull_txn_per_s as f64);
                    } else {
                        // 无交易数背压时按周期加法提高拉取速率，直到配置的动态上限。
                        if back_pressure_increase_latest.elapsed() >= back_pressure_increase_duration {
                            back_pressure_increase_latest = tick_start;
                            dynamic_pull_txn_per_s = std::cmp::min(
                                dynamic_pull_txn_per_s + self.config.back_pressure.additive_increase_when_no_backpressure,
                                self.config.back_pressure.dynamic_max_txn_per_s,
                            );
                            trace!("QS: dynamic_max_pull_txn_per_s: {}", dynamic_pull_txn_per_s);
                        }
                        counters::QS_BACKPRESSURE_TXN_COUNT.observe(
                            if dynamic_pull_txn_per_s < self.config.back_pressure.dynamic_max_txn_per_s { 1.0 } else { 0.0 }
                        );
                        counters::QS_BACKPRESSURE_MAKE_STRICTER_TXN_COUNT.observe(0.0);
                        counters::QS_BACKPRESSURE_DYNAMIC_MAX.observe(dynamic_pull_txn_per_s as f64);
                    }
                    if self.back_pressure.proof_count {
                        counters::QS_BACKPRESSURE_PROOF_COUNT.observe(1.0);
                    } else {
                        counters::QS_BACKPRESSURE_PROOF_COUNT.observe(0.0);
                    }
                    let since_last_non_empty_pull_ms = std::cmp::min(
                        tick_start.duration_since(last_non_empty_pull).as_millis(),
                        self.config.batch_generation_max_interval_ms as u128
                    ) as usize;
                    if (!self.back_pressure.proof_count
                        && since_last_non_empty_pull_ms >= self.config.batch_generation_min_non_empty_interval_ms)
                        || since_last_non_empty_pull_ms == self.config.batch_generation_max_interval_ms {

                        let dynamic_pull_max_txn = std::cmp::max(
                            (since_last_non_empty_pull_ms as f64 / 1000.0 * dynamic_pull_txn_per_s as f64) as u64, 1);
                        let pull_max_txn = std::cmp::min(
                            dynamic_pull_max_txn,
                            self.config.sender_max_total_txns as u64,
                        );
                        let batches = self.handle_scheduled_pull(pull_max_txn).await;
                        if !batches.is_empty() {
                            last_non_empty_pull = tick_start;

                            let persist_start = Instant::now();
                            let mut persist_requests = vec![];
                            for batch in batches.clone().into_iter() {
                                persist_requests.push(batch.into());
                            }
                            self.batch_writer.persist(persist_requests);
                            counters::BATCH_CREATION_PERSIST_LATENCY.observe_duration(persist_start.elapsed());

                            if self.config.enable_batch_v2_tx {
                                network_sender.broadcast_batch_msg_v2(batches).await;
                            } else {
                                let batches = batches.into_iter().map(|batch| {
                                    batch.try_into().expect("Cannot send V2 batch with flag disabled")
                                }).collect();
                                network_sender.broadcast_batch_msg(batches).await;
                            }
                        } else if tick_start.elapsed() > interval.period().checked_div(2).unwrap_or(Duration::ZERO) {
                            // 拉取耗时过长时也按非空拉取处理，避免下一 tick 立即再次拉取并放大调度压力。
                            last_non_empty_pull = tick_start;
                            sample!(
                                SampleRate::Duration(Duration::from_secs(1)),
                                info!(
                                    "QS: pull took a long time, {} ms",
                                    tick_start.elapsed().as_millis()
                                )
                            );
                        }
                    }
                }),
                Some(cmd) = cmd_rx.recv() => monitor!("batch_generator_handle_command", {
                    match cmd {
                        BatchGeneratorCommand::CommitNotification(block_timestamp, batches) => {
                            trace!(
                                "QS: got clean request from execution, block timestamp {}",
                                block_timestamp
                            );
                            // block timestamp 通过异步路径更新，进入 state sync 时可能收到旧通知；旧时间戳不能回退本地逻辑时间。
                            if self.latest_block_timestamp > block_timestamp {
                                continue;
                            }
                            self.latest_block_timestamp = block_timestamp;

                            for (author, batch_id) in batches.iter().map(|b| (b.author(), b.batch_id())) {
                                if self.remove_batch_in_progress(author, batch_id) {
                                    counters::BATCH_IN_PROGRESS_COMMITTED.inc();
                                }
                            }

                            // 清理 `expiration <= block_timestamp` 的 in-progress batch。
                            // 该请求只应在执行结果被认证后到达，因此释放这些交易不会让未确认 payload 重新进入拉取窗口。
                            for (author, batch_id) in self.batch_expirations.expire(block_timestamp) {
                                if let Some(batch_in_progress) = self.batches_in_progress.get(&(author, batch_id)) {
                                    // 相同 `(author, batch_id)` 若已被更高 expiration 覆盖，重新插入 expiration heap。
                                    if batch_in_progress.expiry_time_usecs > block_timestamp {
                                        self.batch_expirations.add_item((author, batch_id), batch_in_progress.expiry_time_usecs);
                                        continue;
                                    }
                                }
                                if self.remove_batch_in_progress(author, batch_id) {
                                    counters::BATCH_IN_PROGRESS_EXPIRED.inc();
                                    debug!(
                                        "QS: logical time based expiration batch w. id {} from batches_in_progress, new size {}",
                                        batch_id,
                                        self.batches_in_progress.len(),
                                    );
                                }
                            }
                        },
                        BatchGeneratorCommand::ProofExpiration(batch_ids) => {
                            for batch_id in batch_ids {
                                counters::BATCH_IN_PROGRESS_TIMEOUT.inc();
                                debug!(
                                    "QS: received timeout for proof of store, batch id = {}",
                                    batch_id
                                );
                                // proof 超时未形成，释放该 batch 中交易的 in-progress 标记，允许后续重新从 mempool 拉取。
                                self.remove_batch_in_progress(self.my_peer_id, batch_id);
                            }
                        },
                        BatchGeneratorCommand::RemoteBatch(batch) => {
                            self.handle_remote_batch(batch.author(), batch.batch_id(), batch.into_transactions());
                        },
                        BatchGeneratorCommand::Shutdown(ack_tx) => {
                            ack_tx
                                .send(())
                                .expect("Failed to send shutdown ack");
                            break;
                        },
                    }
                })
            }
        }
    }
}
