// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_consensus_types::{
    pipelined_block::{ExecutionSummary, PipelinedBlock},
    quorum_cert::QuorumCert,
    sync_info::SyncInfo,
    timeout_2chain::TwoChainTimeoutCertificate,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use aptos_crypto::HashValue;
pub use block_store::{
    sync_manager::{BlockRetriever, NeedFetchResult},
    BlockStore,
};
use std::{sync::Arc, time::Duration};

mod block_store;
mod block_tree;
mod execution_pool;
pub mod pending_blocks;
pub mod tracing;

/// BlockStore 暴露给 round manager、sync manager 和恢复逻辑的只读视图。
///
/// 实现方负责在内部维持 block tree 的锁和持久化边界；调用方只能通过这里查询
/// root、证书和从 root 到目标块的路径，不能绕过 BlockStore 修改树结构。
pub trait BlockReader: Send + Sync {
    /// 检查 `block_id` 对应的块是否仍在当前 BlockTree 可见范围内。
    fn block_exists(&self, block_id: HashValue) -> bool;

    /// 尝试读取指定块；命中时返回 BlockStore 内共享的 `Arc`。
    fn get_block(&self, block_id: HashValue) -> Option<Arc<PipelinedBlock>>;

    /// 返回当前排序阶段的根块。
    fn ordered_root(&self) -> Arc<PipelinedBlock>;

    /// 返回当前提交阶段的根块。
    fn commit_root(&self) -> Arc<PipelinedBlock>;

    fn get_quorum_cert_for_block(&self, block_id: HashValue) -> Option<Arc<QuorumCert>>;

    /// 返回 ordered root 与目标块之间的链路，包含目标块但不包含 root。
    ///
    /// 如果目标块不是 root 的后继分支，返回 `None`。例如树为 `b0 <- b1 <- b2 <- b3`：
    /// `path_from_ordered_root(b2)` 返回 `Some([b2, b1])`，
    /// `path_from_ordered_root(b0)` 返回 `Some([])`，
    /// `path_from_ordered_root(a)` 返回 `None`。
    fn path_from_ordered_root(&self, block_id: HashValue) -> Option<Vec<Arc<PipelinedBlock>>>;

    fn path_from_commit_root(&self, block_id: HashValue) -> Option<Vec<Arc<PipelinedBlock>>>;

    /// 返回 round 最高的 certified block。
    #[cfg(test)]
    fn highest_certified_block(&self) -> Arc<PipelinedBlock>;

    /// 返回 round 最高的 quorum certificate。
    fn highest_quorum_cert(&self) -> Arc<QuorumCert>;

    /// 返回 round 最高的 ordered cert。
    fn highest_ordered_cert(&self) -> Arc<WrappedLedgerInfo>;

    /// 返回 round 最高的 2-chain timeout certificate。
    fn highest_2chain_timeout_cert(&self) -> Option<Arc<TwoChainTimeoutCertificate>>;

    /// 返回最高的 commit decision ledger info。
    fn highest_commit_cert(&self) -> Arc<WrappedLedgerInfo>;

    /// 组合本地最高 QC、TC 和 commit cert，用于网络同步握手。
    fn sync_info(&self) -> SyncInfo;

    /// 返回当前共识是否因执行/提交流水线积压而需要对投票施加背压。
    fn vote_back_pressure(&self) -> bool;

    // 返回最新已提交块与新 proposal 时间戳之间的差值，用于 proposal backoff。
    fn pipeline_pending_latency(&self, proposal_timestamp: Duration) -> Duration;

    fn get_recent_block_execution_times(&self, num_blocks: usize) -> Vec<ExecutionSummary>;
}
