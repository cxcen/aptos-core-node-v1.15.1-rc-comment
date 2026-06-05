// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters::observe_stage_latency,
    filter::TransactionFilter,
    types::{ExecutionStatus, StageMetadata, TransactionStage, TransactionTrace},
};
use aptos_crypto::HashValue;
use aptos_logger::{info, warn};
use aptos_types::account_address::AccountAddress;
use arc_swap::ArcSwap;
use dashmap::DashMap;
use once_cell::sync::Lazy;
use std::sync::{
    atomic::{AtomicU64, Ordering},
    Arc,
};

static GLOBAL_STORE: Lazy<TransactionTraceStore> = Lazy::new(TransactionTraceStore::new);

/// `finalize_trace()` 触发 GC sweep 的最小间隔，当前为 30 秒。
const GC_INTERVAL_USECS: u64 = 30_000_000;

/// trace 超过该 TTL 后视为 orphaned 并可被驱逐，当前为 60 秒。
const GC_TTL_USECS: u64 = 60_000_000;

/// 并发 trace 数量上限。
///
/// 该限制防止过高采样率或错误 allowlist 配置导致内存无界增长；每条 trace 约 KB 级，
/// 10K 条仍处于可控范围。
const MAX_TRACES: usize = 10_000;

/// 交易生命周期 trace 的全局存储。
///
/// `DashMap` 提供并发安全访问；只有 sender 命中 allowlist 且采样命中的交易会在
/// `maybe_start_trace` 中创建记录。该 store 仅用于观测和排障，不改变 VM 执行结果、
/// 共识排序或链上提交。
pub struct TransactionTraceStore {
    /// 活跃 trace，按 transaction hash 索引。
    traces: DashMap<HashValue, TransactionTrace>,
    /// `batch digest -> traced txn hash` 映射。
    ///
    /// 未包含 traced txn 的 batch 不注册，因此 `record_batch_stage()` 对普通 batch
    /// 只是一次 DashMap miss 和 no-op。
    batch_txns: DashMap<HashValue, Vec<HashValue>>,
    /// `block id -> traced txn hash` 映射。
    ///
    /// 在 `BlockProposed` 时填充，后续 Ordered、Certified、PreCommit、Committed
    /// 阶段可用 O(1) 查询记录 stage，避免重复遍历 payload。
    block_txns: DashMap<HashValue, Vec<HashValue>>,
    /// 控制哪些 sender 会被 trace 的过滤器。
    ///
    /// 使用 `ArcSwap` 支持热路径无锁读取，并允许 admin API 等控制面原子替换配置。
    filter: ArcSwap<TransactionFilter>,
    /// 上一次 GC sweep 的时间戳，单位为微秒。
    ///
    /// `finalize_trace()` 通过它将周期性 GC 限流到 `GC_INTERVAL_USECS` 一次。
    last_gc_usecs: AtomicU64,
}

impl TransactionTraceStore {
    fn new() -> Self {
        Self {
            traces: DashMap::new(),
            batch_txns: DashMap::new(),
            block_txns: DashMap::new(),
            filter: ArcSwap::new(Arc::new(TransactionFilter::default())),
            last_gc_usecs: AtomicU64::new(0),
        }
    }

    /// 返回进程内全局 singleton store。
    pub fn global() -> &'static Self {
        &GLOBAL_STORE
    }

    /// 快速判断 tracing 是否启用。
    ///
    /// 该方法只做一次 `ArcSwap` 无锁 load，适合作为热路径中任何逐交易 tracing
    /// 工作之前的 gate。
    pub fn is_enabled(&self) -> bool {
        self.filter.load().is_active()
    }

    /// 判断当前 QS pull round 是否需要执行 tracing 工作。
    ///
    /// batch 级采样只让 `batch_sample_rate` 比例的 round 继续，未命中时跳过所有逐交易工作。
    pub fn should_sample_batch(&self, pull_round: u64) -> bool {
        self.filter.load().should_sample_batch(pull_round)
    }

    /// 在 mempool 插入时调用。
    ///
    /// 先检查 sender allowlist 和交易级采样，命中后创建 trace 并记录 `MempoolInsert`；
    /// 返回值只表示观测记录是否启动，不影响交易是否进入 mempool。
    pub fn maybe_start_trace(
        &self,
        hash: HashValue,
        sender: AccountAddress,
        now_usecs: u64,
    ) -> bool {
        let filter = self.filter.load();
        if !filter.should_trace(&sender, &hash) {
            return false;
        }
        // 限制并发 trace 数，防止配置错误导致内存无界增长。
        if self.traces.len() >= MAX_TRACES {
            return false;
        }
        let mut trace = TransactionTrace::new(hash, sender, now_usecs);
        trace.record(TransactionStage::MempoolInsert, now_usecs);
        observe_stage_latency(
            now_usecs,
            &trace.sender_str,
            TransactionStage::MempoolInsert.as_ref(),
        );
        self.traces.insert(hash, trace);
        true
    }

    /// 使用本地时钟为一笔 traced transaction 记录 stage。
    pub fn record_stage(&self, hash: &HashValue, stage: TransactionStage) {
        self.record_stage_at(hash, stage, now_usecs());
    }

    /// 使用显式时间戳记录 stage，例如 block 的 `timestamp_usecs`。
    pub fn record_stage_at(&self, hash: &HashValue, stage: TransactionStage, timestamp_usecs: u64) {
        if let Some(mut trace) = self.traces.get_mut(hash) {
            observe_stage_latency(
                trace.insertion_time_usecs,
                &trace.sender_str,
                stage.as_ref(),
            );
            trace.record(stage, timestamp_usecs);
        }
    }

    /// 为一笔 traced transaction 记录带元数据的 stage。
    pub fn record_stage_with_metadata(
        &self,
        hash: &HashValue,
        stage: TransactionStage,
        metadata: StageMetadata,
    ) {
        self.record_stage_with_metadata_at(hash, stage, metadata, now_usecs());
    }

    /// 使用显式时间戳记录带元数据的 stage。
    pub fn record_stage_with_metadata_at(
        &self,
        hash: &HashValue,
        stage: TransactionStage,
        metadata: StageMetadata,
        timestamp_usecs: u64,
    ) {
        if let Some(mut trace) = self.traces.get_mut(hash) {
            let stage_label = match &metadata {
                StageMetadata::Execution(status) => {
                    format!("{}({})", stage.as_ref(), status.as_ref())
                },
                StageMetadata::BatchInclusion(inclusion) => {
                    format!("{}({})", stage.as_ref(), inclusion.as_ref())
                },
                StageMetadata::BatchPull(_) => stage.as_ref().to_string(),
                StageMetadata::BlockProposal(_) => stage.as_ref().to_string(),
            };
            observe_stage_latency(trace.insertion_time_usecs, &trace.sender_str, &stage_label);
            trace.record_with_metadata(stage, timestamp_usecs, metadata);
        }
    }

    /// 按 batch digest 为 batch 内所有 traced txn 记录 stage。
    pub fn record_batch_stage(&self, batch_digest: &HashValue, stage: TransactionStage) {
        self.record_batch_stage_impl(batch_digest, stage, None, now_usecs());
    }

    /// 使用显式时间戳为 batch 内所有 traced txn 记录 stage。
    pub fn record_batch_stage_at(
        &self,
        batch_digest: &HashValue,
        stage: TransactionStage,
        timestamp_usecs: u64,
    ) {
        self.record_batch_stage_impl(batch_digest, stage, None, timestamp_usecs);
    }

    /// 为 batch 内所有 traced txn 记录带元数据的 stage。
    pub fn record_batch_stage_with_metadata(
        &self,
        batch_digest: &HashValue,
        stage: TransactionStage,
        metadata: StageMetadata,
    ) {
        self.record_batch_stage_impl(batch_digest, stage, Some(metadata), now_usecs());
    }

    /// 使用显式时间戳为 batch 内所有 traced txn 记录带元数据的 stage。
    pub fn record_batch_stage_with_metadata_at(
        &self,
        batch_digest: &HashValue,
        stage: TransactionStage,
        metadata: StageMetadata,
        timestamp_usecs: u64,
    ) {
        self.record_batch_stage_impl(batch_digest, stage, Some(metadata), timestamp_usecs);
    }

    fn record_batch_stage_impl(
        &self,
        batch_digest: &HashValue,
        stage: TransactionStage,
        metadata: Option<StageMetadata>,
        timestamp_usecs: u64,
    ) {
        // 先 clone hash 并释放 batch_txns shard lock，再获取逐交易 trace lock，
        // 降低跨 map 持锁时间，避免诊断路径放大热路径延迟。
        let txn_hashes: Option<Vec<HashValue>> =
            self.batch_txns.get(batch_digest).map(|r| r.value().clone());
        if let Some(hashes) = txn_hashes {
            for hash in &hashes {
                match &metadata {
                    Some(meta) => self.record_stage_with_metadata_at(
                        hash,
                        stage,
                        meta.clone(),
                        timestamp_usecs,
                    ),
                    None => self.record_stage_at(hash, stage, timestamp_usecs),
                }
            }
        }
    }

    /// 注册 `batch_digest -> traced txn hash` 映射。
    ///
    /// 只保留已有活跃 trace 的 txn hash；如果 batch 中没有 traced txn，则完全跳过注册。
    pub fn register_batch(&self, batch_digest: HashValue, txn_hashes: &[HashValue]) {
        let traced: Vec<HashValue> = txn_hashes
            .iter()
            .filter(|h| self.traces.contains_key(*h))
            .copied()
            .collect();
        if !traced.is_empty() {
            self.batch_txns.insert(batch_digest, traced);
        }
    }

    /// 查询某个 batch digest 对应的 traced txn hash；没有 traced txn 时返回 `None`。
    pub fn get_batch_traced_txns(&self, batch_digest: &HashValue) -> Option<Vec<HashValue>> {
        self.batch_txns.get(batch_digest).map(|v| v.clone())
    }

    /// 注册 `block_id -> traced txn hash` 映射。
    ///
    /// 在 `BlockProposed` 阶段遍历 payload 找到 traced batch 后调用；后续阶段通过
    /// `record_block_stage` O(1) 查询。
    pub fn register_block(&self, block_id: HashValue, traced_txn_hashes: Vec<HashValue>) {
        if !traced_txn_hashes.is_empty() {
            self.block_txns.insert(block_id, traced_txn_hashes);
        }
    }

    /// 为 block 内所有 traced txn 记录 stage。
    ///
    /// 该路径通过 `DashMap` O(1) 查询，避免重复遍历 block payload；这里不会触发 GC，
    /// 以免给 execution/consensus 热路径增加延迟，GC 由 mempool commit 的
    /// `finalize_trace` 顺带触发。
    pub fn record_block_stage(&self, block_id: &HashValue, stage: TransactionStage) {
        self.record_block_stage_at(block_id, stage, now_usecs());
    }

    /// 使用显式时间戳为 block 内所有 traced txn 记录 stage。
    pub fn record_block_stage_at(
        &self,
        block_id: &HashValue,
        stage: TransactionStage,
        timestamp_usecs: u64,
    ) {
        // 先 clone hash 并释放 block_txns shard lock，再获取逐交易 trace lock；
        // 与 record_batch_stage_impl 的锁顺序保持一致。
        let txn_hashes: Option<Vec<HashValue>> =
            self.block_txns.get(block_id).map(|r| r.value().clone());
        if let Some(hashes) = txn_hashes {
            for hash in &hashes {
                self.record_stage_at(hash, stage, timestamp_usecs);
            }
        }
    }

    /// 查询 block 内 traced txn hash，返回 clone 以避免调用方持有 map lock。
    pub fn get_block_traced_txns(&self, block_id: &HashValue) -> Option<Vec<HashValue>> {
        self.block_txns.get(block_id).map(|r| r.value().clone())
    }

    /// 处理 proposed block 的 tracing 信息。
    ///
    /// 它会为每个 traced batch 记录 `BlockProposed`，并建立 block 到 traced txn
    /// 的映射，便于 proposal 之后的阶段高效记录；调用点在 round manager 的
    /// proposal 处理路径。
    pub fn process_proposed_block(
        &self,
        block_id: HashValue,
        block_timestamp_usecs: u64,
        batch_digests: &[(HashValue, crate::types::BatchInclusionType)],
        proposal_info: Option<crate::types::BlockProposalInfo>,
    ) {
        let now = now_usecs();
        let mut block_traced_txns: Vec<HashValue> = Vec::new();
        for (digest, inclusion) in batch_digests {
            self.record_batch_stage_with_metadata_at(
                digest,
                TransactionStage::BlockProposed,
                StageMetadata::BatchInclusion(*inclusion),
                block_timestamp_usecs,
            );
            if let Some(txn_hashes) = self.get_batch_traced_txns(digest) {
                block_traced_txns.extend(txn_hashes.iter());
            }
        }
        self.register_block(block_id, block_traced_txns.clone());

        // 用本地时钟为 block 内 traced txn 记录 BlockReceived，并附带 proposer/round
        // 作为诊断上下文。
        if let Some(info) = proposal_info {
            for hash in &block_traced_txns {
                self.record_stage_with_metadata_at(
                    hash,
                    TransactionStage::BlockReceived,
                    StageMetadata::BlockProposal(info.clone()),
                    now,
                );
            }
        } else {
            for hash in &block_traced_txns {
                self.record_stage_at(hash, TransactionStage::BlockReceived, now);
            }
        }
    }

    /// 记录 block 内 traced txn 的执行结果分类。
    ///
    /// 调用点在 `block_executor::execute_and_update_state` 之后；这里仅保存观测结果，
    /// 不改变 VM 产出的 Keep/Retry/Discard。
    pub fn record_execution_result(
        &self,
        block_id: &HashValue,
        retry_hashes: &[HashValue],
        discard_hashes: &[HashValue],
    ) {
        if let Some(traced_hashes) = self.get_block_traced_txns(block_id) {
            use crate::types::{ExecutionStatus, StageMetadata};
            let now = now_usecs();

            let retry_set: std::collections::HashSet<HashValue> =
                retry_hashes.iter().copied().collect();
            let discard_set: std::collections::HashSet<HashValue> =
                discard_hashes.iter().copied().collect();

            for hash in &traced_hashes {
                if retry_set.contains(hash) {
                    self.record_stage_with_metadata_at(
                        hash,
                        TransactionStage::Executed,
                        StageMetadata::Execution(ExecutionStatus::Retry),
                        now,
                    );
                    self.mark_retry(hash);
                } else if discard_set.contains(hash) {
                    self.record_stage_with_metadata_at(
                        hash,
                        TransactionStage::Executed,
                        StageMetadata::Execution(ExecutionStatus::Discard),
                        now,
                    );
                } else {
                    self.record_stage_with_metadata_at(
                        hash,
                        TransactionStage::Executed,
                        StageMetadata::Execution(ExecutionStatus::Keep),
                        now,
                    );
                }
            }
        }
    }

    /// 判断某个交易 hash 是否仍有活跃 trace。
    pub fn is_traced(&self, hash: &HashValue) -> bool {
        self.traces.contains_key(hash)
    }

    /// 为 traced transaction 记录 gas unit price，只在首次 pull 时设置。
    pub fn set_gas_unit_price(&self, hash: &HashValue, gas_unit_price: u64) {
        if let Some(mut trace) = self.traces.get_mut(hash) {
            if trace.gas_unit_price.is_none() {
                trace.gas_unit_price = Some(gas_unit_price);
            }
        }
    }

    /// 标记交易进入 retry：递增 display/diagnostic 使用的 attempt 计数。
    pub fn mark_retry(&self, hash: &HashValue) {
        if let Some(mut trace) = self.traces.get_mut(hash) {
            trace.current_attempt += 1;
        }
    }

    /// 完成并打印一条 trace，然后从 store 中移除。
    ///
    /// 该方法还会按周期触发 GC，清理 orphaned trace 和过期映射。
    pub fn finalize_trace(&self, hash: &HashValue) {
        if let Some((_, trace)) = self.traces.remove(hash) {
            log_trace(&trace);
        }
        self.maybe_gc();
    }

    /// 如果距离上次 sweep 已超过 `GC_INTERVAL_USECS`，则尝试运行 GC。
    ///
    /// 使用 compare-exchange 保证多个线程并发调用时最多一个线程执行清理。
    fn maybe_gc(&self) {
        let now = now_usecs();
        let last = self.last_gc_usecs.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= GC_INTERVAL_USECS
            && self
                .last_gc_usecs
                .compare_exchange(last, now, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
        {
            self.gc(GC_TTL_USECS);
        }
    }

    /// 按 hash 查询 trace，并返回 clone。
    pub fn get_trace(&self, hash: &HashValue) -> Option<TransactionTrace> {
        self.traces.get(hash).map(|t| t.clone())
    }

    /// 获取当前所有活跃 trace。
    pub fn get_all_traces(&self) -> Vec<(HashValue, TransactionTrace)> {
        self.traces
            .iter()
            .map(|entry| (*entry.key(), entry.value().clone()))
            .collect()
    }

    /// 在运行时更新 filter，例如来自 admin API 的配置变更。
    pub fn update_filter(&self, filter: TransactionFilter) {
        self.filter.store(Arc::new(filter));
    }

    /// 获取当前 filter，供 admin API GET 等控制面读取。
    pub fn get_filter(&self) -> Arc<TransactionFilter> {
        self.filter.load_full()
    }

    /// 清理超过 TTL 的 trace 以及不再引用活跃 trace 的 batch/block 映射。
    ///
    /// orphaned trace 在驱逐前会打印日志，使运维人员仍能看到未完整走完 pipeline 的诊断信息。
    pub fn gc(&self, ttl_usecs: u64) {
        let cutoff = now_usecs().saturating_sub(ttl_usecs);
        let mut evicted = 0u64;
        self.traces.retain(|_, trace| {
            if trace.insertion_time_usecs > cutoff {
                return true;
            }
            // 驱逐前打印 orphaned trace，保留部分 pipeline 数据供排障。
            warn!(
                "TxnTrace GC evicting orphaned trace: hash=0x{} sender={} age_ms={} stages={}",
                trace.hash.to_hex(),
                trace.sender,
                now_usecs().saturating_sub(trace.insertion_time_usecs) / 1000,
                trace.stages.len(),
            );
            evicted += 1;
            false
        });
        // 清理不再引用任何活跃 trace 的 batch 映射。
        // 两阶段处理可避免在探测 traces 时持有 batch_txns shard lock，防止与
        // record_batch_stage_impl 的锁顺序相反。
        //
        // 第一阶段：快照出已无存活 txn hash 的 batch digest。
        let stale_batches: Vec<HashValue> = self
            .batch_txns
            .iter()
            .filter(|entry| entry.value().iter().all(|h| !self.traces.contains_key(h)))
            .map(|entry| *entry.key())
            .collect();
        // 第二阶段：移除完全过期的 batch 映射，此时没有持有 traces 的 shard lock。
        let batch_evicted = stale_batches.len();
        for digest in &stale_batches {
            self.batch_txns.remove(digest);
        }
        // 清理不再包含活跃 trace 的 block 映射。
        let stale_blocks: Vec<HashValue> = self
            .block_txns
            .iter()
            .filter(|entry| entry.value().iter().all(|h| !self.traces.contains_key(h)))
            .map(|entry| *entry.key())
            .collect();
        let block_evicted = stale_blocks.len();
        for id in &stale_blocks {
            self.block_txns.remove(id);
        }
        if evicted > 0 || batch_evicted > 0 || block_evicted > 0 {
            info!(
                "TxnTrace GC: evicted {} orphaned traces, {} stale batch mappings, {} stale block mappings. \
                 Remaining: {} traces, {} batch mappings, {} block mappings.",
                evicted,
                batch_evicted,
                block_evicted,
                self.traces.len(),
                self.batch_txns.len(),
                self.block_txns.len(),
            );
        }
    }
}

fn now_usecs() -> u64 {
    aptos_infallible::duration_since_epoch().as_micros() as u64
}

/// block finalization 阶段应归入前一个 `Executed(Retry)` 之后的展示组，
/// 而不是单独开启新的 display attempt。
fn is_block_finalization(stage: TransactionStage) -> bool {
    matches!(
        stage,
        TransactionStage::BlockOrdered
            | TransactionStage::Certified
            | TransactionStage::PreCommit
            | TransactionStage::Committed
    )
}

/// 为上一阶段到新 attempt 第一次 `QsBatchPull` 之间的间隔构造 `wait(...)` 摘要。
///
/// 该摘要只用于日志排障，展示 pull round 数、间隔分位数、backpressure 分布、
/// pull 容量利用率和 gas bucket 分布。
fn build_wait_summary(
    info: &crate::types::BatchPullInfo,
    prev_stage_usecs: u64,
    pull_time_usecs: u64,
) -> String {
    use crate::types::BatchCreationRecord;
    use std::collections::BTreeMap;

    // 只保留半开区间 (prev_stage, pull_time) 内的 batch record。
    let gap_batches: Vec<&BatchCreationRecord> = info
        .recent_batches
        .iter()
        .filter(|r| r.timestamp_usecs > prev_stage_usecs && r.timestamp_usecs < pull_time_usecs)
        .collect();

    let mut parts = Vec::new();

    // 始终展示 gap 时长，即上一阶段到本次 pull 的毫秒数。
    let gap_ms = (pull_time_usecs as i64 - prev_stage_usecs as i64) / 1000;
    parts.push(format!("{}ms", gap_ms));

    // gap 短到没有 batch record 时（retry 后较常见），展示本次 pull 的快照上下文，
    // 避免 retry 等待原因完全不可见。
    if gap_batches.is_empty() {
        parts.push(format!(
            "excl={},bp={}/{}",
            info.excluded_txn_count,
            if info.bp_txn { 1 } else { 0 },
            if info.bp_proof { 1 } else { 0 },
        ));
    }

    if !gap_batches.is_empty() {
        let n = gap_batches.len();
        let total_batch_objects: u64 = gap_batches.iter().map(|r| r.num_batches).sum();
        parts.push(format!("rounds={},batches={}", n, total_batch_objects));

        // 相邻 pull round 之间的间隔分位数（p50/p70/p90）。
        if n >= 2 {
            let mut intervals_ms: Vec<i64> = gap_batches
                .windows(2)
                .map(|w| (w[1].timestamp_usecs as i64 - w[0].timestamp_usecs as i64) / 1000)
                .collect();
            intervals_ms.sort_unstable();
            let pct = |p: f64| {
                let idx = ((intervals_ms.len() as f64 - 1.0) * p / 100.0).round() as usize;
                intervals_ms[idx.min(intervals_ms.len() - 1)]
            };
            parts.push(format!(
                "interval=p50:{}ms/p70:{}ms/p90:{}ms",
                pct(50.0),
                pct(70.0),
                pct(90.0),
            ));
        }

        // pulled_full 表示有多少 round 拉满了容量，说明 pull limit 可能是瓶颈。
        let pulled_full = gap_batches
            .iter()
            .filter(|r| r.pulled_txn_count >= r.pull_max_txn)
            .count();
        if pulled_full > 0 {
            parts.push(format!("pulled_full={}/{}", pulled_full, n));
        }

        // backpressure 拆分：统计每类 BP 激活了多少 round。
        let bp_txn_rounds = gap_batches.iter().filter(|r| r.bp_txn).count();
        let bp_proof_rounds = gap_batches.iter().filter(|r| r.bp_proof).count();
        match (bp_txn_rounds > 0, bp_proof_rounds > 0) {
            (true, true) => parts.push(format!(
                "bp_rounds={}(txn),{}(proof)/{}",
                bp_txn_rounds, bp_proof_rounds, n
            )),
            (true, false) => parts.push(format!("bp_rounds={}(txn)/{}", bp_txn_rounds, n)),
            (false, true) => parts.push(format!("bp_rounds={}(proof)/{}", bp_proof_rounds, n)),
            (false, false) => parts.push(format!("bp_rounds=0/{}", n)),
        }

        // 聚合 gap 内所有 round 的 gas price 分布。
        // 输出格式保持为 [gas_price_range:num_txns]=[...]，并使用配置中的
        // bucket_boundaries 正确计算上界。
        let mut gas_totals: BTreeMap<u64, u64> = BTreeMap::new();
        for r in &gap_batches {
            for &(bucket, count) in &r.gas_bucket_txn_counts {
                *gas_totals.entry(bucket).or_insert(0) += count;
            }
        }
        if !gas_totals.is_empty() {
            // 所有 record 共享同一份配置，因此从第一条记录取 bucket 边界。
            let boundaries = &gap_batches[0].bucket_boundaries;
            let bucket_strs: Vec<String> = gas_totals
                .iter()
                .map(|(&start, &num_txns)| {
                    // 找到 `start` 之后的下一条边界，用于计算当前 bucket 的上界。
                    let next = boundaries.iter().find(|&&b| b > start).copied();
                    let gas_range = match next {
                        Some(next_start) => format!("{}-{}", start, next_start - 1),
                        None => format!("{}+", start),
                    };
                    format!("{}:{}txns", gas_range, num_txns)
                })
                .collect();
            parts.push(format!(
                "[gas_price_range:num_txns]=[{}]",
                bucket_strs.join(",")
            ));
        }
    }

    format!("wait({})", parts.join(","))
}

fn log_trace(trace: &TransactionTrace) {
    let base = trace.insertion_time_usecs;

    // 按时间戳排序，让并发 pipeline 阶段在日志中按实际观测顺序展示。
    let mut sorted_stages = trace.stages.clone();
    sorted_stages.sort_by_key(|s| s.timestamp_usecs);

    let max_attempt = sorted_stages.iter().map(|s| s.attempt).max().unwrap_or(1);

    // 按时间顺序构建 stage timeline。在非 block finalization 阶段发现 attempt
    // 增加时插入 [attempt_N] 标记，使 Executed(Retry) 之后的
    // Certified/PreCommit/Committed 仍保留在同一组。保留这些 block finalization
    // 阶段，是因为它们显示 block 何时提交，从而触发 CommitNotification，让 batch
    // generator 清理 txns_in_progress_sorted，retry 交易才重新具备被 pull 的资格。
    let mut stage_parts = Vec::new();
    let mut display_attempt: u32 = 0;
    // 跟踪上一阶段时间戳，用于相对时间展示。
    let mut prev_stage_usecs = base;
    // 跟踪当前 attempt 是否已经展示过 wait() 摘要。
    let mut shown_wait_for_attempt: u32 = 0;
    // 预先查找每个 attempt 的第一次 QsBatchPull，供 wait() 摘要使用。
    // 这样可以在 attempt 开头输出 wait()，而不是等到真正遇到 QsBatchPull 时才输出。
    let mut first_pull_per_attempt: std::collections::HashMap<u32, &crate::types::BatchPullInfo> =
        std::collections::HashMap::new();
    for record in &sorted_stages {
        if record.stage == TransactionStage::QsBatchPull {
            if let Some(StageMetadata::BatchPull(info)) = &record.metadata {
                first_pull_per_attempt.entry(record.attempt).or_insert(info);
            }
        }
    }
    for record in &sorted_stages {
        // 当非 block finalization 阶段出现更高 attempt 时开启新展示组；
        // block finalization 阶段仍跟随上一 attempt 的执行结果展示。
        let new_attempt = if is_block_finalization(record.stage) {
            display_attempt // keep current
        } else {
            record.attempt
        };
        if new_attempt > display_attempt {
            display_attempt = new_attempt;
            if max_attempt > 1 {
                stage_parts.push(format!("[attempt_{}]", display_attempt));
            }
            // 在新 attempt 开头基于第一次 QsBatchPull 的元数据输出 wait()，
            // 早于该 attempt 中任何实际 stage 文本。
            if display_attempt > shown_wait_for_attempt {
                if let Some(info) = first_pull_per_attempt.get(&display_attempt) {
                    // 找到当前 attempt 对应的 QsBatchPull 时间戳。
                    if let Some(pull_record) = sorted_stages.iter().find(|r| {
                        r.stage == TransactionStage::QsBatchPull && r.attempt == display_attempt
                    }) {
                        stage_parts.push(build_wait_summary(
                            info,
                            prev_stage_usecs,
                            pull_record.timestamp_usecs,
                        ));
                    }
                    shown_wait_for_attempt = display_attempt;
                }
            }
        }

        // 真正遇到 QsBatchPull 时不再重复输出 wait()；它已在 attempt 标记处输出。

        // 从 MempoolInsert 起算的绝对耗时。
        let abs_ms = (record.timestamp_usecs as i64 - base as i64) / 1000;
        let stage_str = match &record.metadata {
            Some(StageMetadata::Execution(status)) => {
                format!("{}({})", record.stage.as_ref(), status.as_ref())
            },
            Some(StageMetadata::BatchInclusion(inclusion)) => {
                format!("{}({})", record.stage.as_ref(), inclusion.as_ref())
            },
            Some(StageMetadata::BatchPull(info)) => {
                format!(
                    "{}(n={},max={},excl={},bp={}/{})",
                    record.stage.as_ref(),
                    info.pulled_txn_count,
                    info.pull_max_txn,
                    info.excluded_txn_count,
                    if info.bp_txn { 1 } else { 0 },
                    if info.bp_proof { 1 } else { 0 },
                )
            },
            Some(StageMetadata::BlockProposal(info)) => {
                format!(
                    "{}(r={},by={})",
                    record.stage.as_ref(),
                    info.round,
                    info.proposer,
                )
            },
            None => record.stage.as_ref().to_string(),
        };
        stage_parts.push(format!("{}={}ms", stage_str, abs_ms));
        prev_stage_usecs = record.timestamp_usecs;
    }

    let total_latency_ms = sorted_stages
        .last()
        .map(|s| (s.timestamp_usecs as i64 - base as i64) / 1000)
        .unwrap_or(0);

    // 根据最终阶段判断 outcome，而不是最后一个 Executed 状态。
    // retry 交易可能先在 attempt 1 出现 Executed(Retry)，最终仍然 commit。
    let has_mempool_commit = sorted_stages
        .iter()
        .any(|s| s.stage == TransactionStage::MempoolCommit);
    let has_mempool_reject = sorted_stages
        .iter()
        .any(|s| s.stage == TransactionStage::MempoolReject);
    let outcome = if has_mempool_commit {
        "committed"
    } else if has_mempool_reject {
        "rejected"
    } else {
        // 没有 final stage 时退回检查最后一次执行状态。
        let last_exec = sorted_stages.iter().rev().find_map(|s| match &s.metadata {
            Some(StageMetadata::Execution(status)) => Some(*status),
            _ => None,
        });
        match last_exec {
            Some(ExecutionStatus::Discard) => "discarded",
            Some(ExecutionStatus::Retry) => "retry_incomplete",
            _ => "unknown",
        }
    };

    let gas_str = match trace.gas_unit_price {
        Some(g) => format!(" gas_unit_price={}", g),
        None => String::new(),
    };

    info!(
        "TxnTrace hash=0x{} sender={}{} attempts={} total_latency_ms={} outcome={} stages=[{}]",
        trace.hash.to_hex(),
        trace.sender,
        gas_str,
        max_attempt,
        total_latency_ms,
        outcome,
        stage_parts.join(" ")
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_maybe_start_trace_filters_by_sender() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let hash = HashValue::random();

        // 禁用时不会启动 trace。
        assert!(!store.maybe_start_trace(hash, sender, 1000));

        // 启用并将 sender 加入 allowlist 后可以启动 trace。
        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));

        assert!(store.maybe_start_trace(hash, sender, 1000));
        assert!(store.traces.contains_key(&hash));

        // 未命中 allowlist 的 sender 不会被 trace。
        let other = AccountAddress::random();
        let other_hash = HashValue::random();
        assert!(!store.maybe_start_trace(other_hash, other, 1000));
    }

    #[test]
    fn test_record_stage() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let hash = HashValue::random();

        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));
        store.maybe_start_trace(hash, sender, 1000);

        store.record_stage_at(&hash, TransactionStage::QsBatchPull, 1500);
        store.record_stage_at(&hash, TransactionStage::QsBatchCreated, 2000);
        store.record_stage_at(&hash, TransactionStage::QsProofOfStore, 3000);

        let trace = store.get_trace(&hash).unwrap();
        assert_eq!(trace.stages.len(), 4); // MempoolInsert + 3 stages
        assert_eq!(trace.stages[1].stage, TransactionStage::QsBatchPull);
        assert_eq!(trace.stages[2].stage, TransactionStage::QsBatchCreated);
        assert_eq!(trace.stages[3].stage, TransactionStage::QsProofOfStore);
    }

    #[test]
    fn test_register_batch_filters_to_traced_only() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let traced_hash = HashValue::random();
        let untraced_hash = HashValue::random();
        let batch_digest = HashValue::random();

        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));
        store.maybe_start_trace(traced_hash, sender, 1000);

        store.register_batch(batch_digest, &[traced_hash, untraced_hash]);

        let batch = store.batch_txns.get(&batch_digest).unwrap();
        assert_eq!(batch.value().len(), 1);
        assert_eq!(batch.value()[0], traced_hash);
    }

    #[test]
    fn test_batch_stage_noop_for_unregistered_batch() {
        let store = TransactionTraceStore::new();
        let batch_digest = HashValue::random();

        // 未注册 batch 时应为 no-op，不能 panic。
        store.record_batch_stage(&batch_digest, TransactionStage::QsProofOfStore);
    }

    #[test]
    fn test_mark_retry_increments_attempt() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let hash = HashValue::random();

        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));
        store.maybe_start_trace(hash, sender, 1000);

        assert_eq!(store.get_trace(&hash).unwrap().current_attempt, 1);
        store.mark_retry(&hash);
        assert_eq!(store.get_trace(&hash).unwrap().current_attempt, 2);
    }

    #[test]
    fn test_finalize_removes_trace() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let hash = HashValue::random();

        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));
        store.maybe_start_trace(hash, sender, 1000);

        assert!(store.get_trace(&hash).is_some());
        store.finalize_trace(&hash);
        assert!(store.get_trace(&hash).is_none());
    }

    #[test]
    fn test_gc_removes_old_traces() {
        let store = TransactionTraceStore::new();
        let sender = AccountAddress::random();
        let old_hash = HashValue::random();
        let new_hash = HashValue::random();

        let mut allowlist = std::collections::HashSet::new();
        allowlist.insert(sender);
        store.update_filter(TransactionFilter::new(true, allowlist, 1.0, 1.0));

        // 旧 trace，插入时间为 t=1000。
        store.maybe_start_trace(old_hash, sender, 1000);
        // 新 trace，插入时间为 now。
        store.maybe_start_trace(new_hash, sender, now_usecs());

        // 使用 1 秒 TTL 执行 GC，应移除旧 trace。
        store.gc(1_000_000);

        assert!(store.get_trace(&old_hash).is_none());
        assert!(store.get_trace(&new_hash).is_some());
    }
}
