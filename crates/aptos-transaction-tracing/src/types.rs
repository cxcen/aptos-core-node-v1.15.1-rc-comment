// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::HashValue;
use aptos_types::account_address::AccountAddress;
use std::sync::Arc;

/// tracing 中记录的交易生命周期阶段。
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum_macros::AsRefStr)]
pub enum TransactionStage {
    MempoolInsert,
    QsBatchPull,
    QsBatchCreated,
    QsProofOfStore,
    BlockProposed,
    /// 本节点收到 block proposal 时的本地时钟时间戳。
    ///
    /// 与 `BlockProposed` 中 leader 写入的 block timestamp 对比，可估算时钟偏差和网络延迟。
    BlockReceived,
    BlockOrdered,
    ExecutionStart,
    Executed,
    PreCommit,
    Certified,
    Committed,
    MempoolCommit,
    MempoolReject,
}

/// block proposal 中 batch 被包含的方式。
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum_macros::AsRefStr)]
pub enum BatchInclusionType {
    Proof,
    Opt,
    Inline,
}

/// 单笔交易在执行阶段的结果分类。
#[derive(Debug, Clone, Copy, PartialEq, Eq, strum_macros::AsRefStr)]
pub enum ExecutionStatus {
    Keep,
    Retry,
    Discard,
}

/// 一次 batch 创建事件。
///
/// 每个产生 batch 的 pull round 记录一条，包含时间戳、创建的 batch 数、backpressure
/// 状态以及 gas bucket 分布，用于解释交易为何等待。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchCreationRecord {
    /// 该 pull round 创建 batch 时的墙钟时间，单位为微秒。
    pub timestamp_usecs: u64,
    /// 该 pull round 创建的 batch 对象数量，通常每个 gas bucket 一个。
    pub num_batches: u64,
    /// 该 round 从 mempool 拉取的交易数量。
    pub pulled_txn_count: u64,
    /// 当前 round 允许拉取的最大交易数，即动态 backpressure 限制。
    pub pull_max_txn: u64,
    /// 创建时交易数 backpressure 是否处于激活状态。
    pub bp_txn: bool,
    /// 创建时 proof 数量 backpressure 是否处于激活状态。
    pub bp_proof: bool,
    /// 非空 gas bucket 的 `(bucket_start, txn_count)` 分布。
    ///
    /// bucket 来自 `batch_buckets` 配置，用于展示被拉入 batch 的交易 gas price 分布。
    pub gas_bucket_txn_counts: Vec<(u64, u64)>,
    /// 配置中的完整 bucket 边界；所有记录共享同一份静态配置，因此用 `Arc` 避免重复复制。
    pub bucket_boundaries: std::sync::Arc<Vec<u64>>,
}

/// 每次 QS batch pull 捕获的上下文，用于诊断 pull 延迟。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BatchPullInfo {
    /// batch generator 启动后的单调 pull round 计数。
    ///
    /// 将交易首次命中的 `pull_round` 与 `MempoolInsert` 时间对比，可判断交易在被选中前错过了多少轮。
    pub pull_round: u64,
    /// generator 启动后累计创建的 batch 数。
    ///
    /// 与 `MempoolInsert` 时的值比较，可看出交易在 mempool 中等待期间错过了多少 batch。
    pub total_batches_created: u64,
    /// 该 pull round 返回的交易数量。
    pub pulled_txn_count: u64,
    /// 该 pull round 的最大允许交易数，即动态 backpressure 上限。
    pub pull_max_txn: u64,
    /// 已在 flight 中并因此从本次 pull 排除的交易数量。
    pub excluded_txn_count: u64,
    /// 交易数 backpressure 是否激活。
    pub bp_txn: bool,
    /// proof 数量 backpressure 是否激活。
    pub bp_proof: bool,
    /// 最近的 batch 创建事件，最多保留 500 条。
    ///
    /// 每条对应一个产生 batch 的 pull round，包含 gas bucket、BP 状态和 pull 容量信息。
    /// 输出 `wait()` 诊断时会截取上一阶段到本次 pull 之间的窗口。
    ///
    /// 同一 pull round 中多个 traced txn 共享该上下文；`Arc` 使 clone 只增加引用计数。
    pub recent_batches: std::sync::Arc<Vec<BatchCreationRecord>>,
}

/// block proposal 的共识上下文：由谁在第几轮提出。
#[derive(Debug, Clone)]
pub struct BlockProposalInfo {
    /// proposer peer ID 的短十六进制前缀。
    pub proposer: String,
    /// consensus round 编号。
    pub round: u64,
}

/// 某些 stage 附带的额外诊断元数据。
#[derive(Debug, Clone)]
pub enum StageMetadata {
    BatchInclusion(BatchInclusionType),
    Execution(ExecutionStatus),
    /// 同一 pull round 的多笔 traced txn 共享 pull 信息，避免复制内部 Vec。
    BatchPull(Arc<BatchPullInfo>),
    /// block proposal 上下文，包括 proposer 和 round。
    BlockProposal(BlockProposalInfo),
}

/// 交易生命周期中的一条 stage 记录。
#[derive(Debug, Clone)]
pub struct StageRecord {
    pub stage: TransactionStage,
    pub timestamp_usecs: u64,
    pub attempt: u32,
    pub metadata: Option<StageMetadata>,
}

/// 跨 attempt 的完整交易生命周期 trace。
#[derive(Debug, Clone)]
pub struct TransactionTrace {
    pub hash: HashValue,
    pub sender: AccountAddress,
    /// 预先计算的 sender 十六进制字符串，避免 `observe_stage_latency` 多次分配。
    pub sender_str: String,
    pub insertion_time_usecs: u64,
    pub current_attempt: u32,
    /// 交易的 gas unit price，在首次 `QsBatchPull` 时记录。
    ///
    /// 该字段用于诊断优先级，因为 mempool 按 gas price 降序排序。
    pub gas_unit_price: Option<u64>,
    pub stages: Vec<StageRecord>,
}

impl TransactionTrace {
    pub fn new(hash: HashValue, sender: AccountAddress, now_usecs: u64) -> Self {
        let sender_str = sender.to_string();
        Self {
            hash,
            sender,
            sender_str,
            insertion_time_usecs: now_usecs,
            current_attempt: 1,
            gas_unit_price: None,
            stages: Vec::new(),
        }
    }

    pub fn record(&mut self, stage: TransactionStage, timestamp_usecs: u64) {
        self.stages.push(StageRecord {
            stage,
            timestamp_usecs,
            attempt: self.current_attempt,
            metadata: None,
        });
    }

    pub fn record_with_metadata(
        &mut self,
        stage: TransactionStage,
        timestamp_usecs: u64,
        metadata: StageMetadata,
    ) {
        self.stages.push(StageRecord {
            stage,
            timestamp_usecs,
            attempt: self.current_attempt,
            metadata: Some(metadata),
        });
    }
}
