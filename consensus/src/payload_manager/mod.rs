// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_bitvec::BitVec;
use aptos_config::config::BlockTransactionFilterConfig;
use aptos_consensus_types::{
    block::Block,
    common::{Author, Payload},
};
use aptos_executor_types::*;
use aptos_types::transaction::SignedTransaction;
use async_trait::async_trait;

mod co_payload_manager;
mod direct_mempool_payload_manager;
mod quorum_store_payload_manager;

pub use co_payload_manager::ConsensusObserverPayloadManager;
pub use direct_mempool_payload_manager::DirectMempoolPayloadManager;
#[cfg(test)]
pub use quorum_store_payload_manager::TQuorumStoreCommitNotifier;
pub use quorum_store_payload_manager::{QuorumStoreCommitNotifier, QuorumStorePayloadManager};

/// block payload 到可执行交易列表的解析接口。
///
/// payload manager 位于 consensus 与 mempool/Quorum Store 的边界：它读取或预取
/// payload 引用对应的交易数据，但不改变共识投票安全规则，也不拥有底层交易池生命周期。
#[async_trait]
pub trait TPayloadManager: Send + Sync {
    /// 通知 payload manager 某个 block 已提交，对应 payload 不再被 consensus 需要。
    fn notify_commit(&self, block_timestamp: u64, payloads: Vec<Payload>);

    /// 预取 payload 对应的数据，降低 block 真正执行时等待 mempool/Quorum Store 的概率。
    fn prefetch_payload_data(&self, payload: &Payload, author: Author, timestamp: u64);

    /// 检查 block 是否包含需要拒绝的 inline transaction，例如命中 block transaction filter。
    ///
    /// 该检查只在处理 proposal 时使用。
    fn check_denied_inline_transactions(
        &self,
        block: &Block,
        block_txn_filter_config: &BlockTransactionFilterConfig,
    ) -> anyhow::Result<()>;

    /// 检查 payload 对应交易数据是否可用。
    ///
    /// 具体语义由实现决定；例如 optimistic Quorum Store 只检查 optimistic batch
    /// 是否已在本地可用。
    fn check_payload_availability(&self, block: &Block) -> Result<(), BitVec>;

    /// 解析 block payload 并返回执行层需要的交易列表及可选限制。
    async fn get_transactions(
        &self,
        block: &Block,
        block_voters: Option<BitVec>,
    ) -> ExecutorResult<(Vec<SignedTransaction>, Option<u64>, Option<u64>)>;
}
