// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    consensus_observer::{
        common::{
            error::Error,
            logging::{LogEntry, LogSchema},
            metrics,
        },
        network::observer_message::{BlockPayload, CommitDecision, OrderedBlock},
        observer::{
            execution_pool::ObservedOrderedBlock,
            ordered_blocks::OrderedBlockStore,
            payload_store::{BlockPayloadStatus, BlockPayloadStore},
            pending_blocks::{PendingBlockStore, PendingBlockWithMetadata},
        },
    },
    pipeline::pipeline_builder::PipelineBuilder,
    state_replication::StateComputerCommitCallBackType,
};
use aptos_config::config::ConsensusObserverConfig;
use aptos_consensus_types::{
    pipelined_block::{PipelineFutures, PipelinedBlock},
    wrapped_ledger_info::WrappedLedgerInfo,
};
use aptos_executor_types::state_compute_result::StateComputeResult;
use aptos_infallible::Mutex;
use aptos_logger::{debug, warn};
use aptos_storage_interface::DbReader;
use aptos_types::{
    block_info::{BlockInfo, Round},
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
};
use std::{collections::BTreeMap, sync::Arc};

/// consensus observer 管理的全部 block 状态。
///
/// payload store、ordered block store、pending block store 和 root ledger info 聚合在同
/// 一个结构中，调用方通常在外层用同一把 mutex 保护它，避免 payload 到达、ordered
/// block 到达、commit callback 和 state sync fallback 并发更新时出现不一致。
pub struct ObserverBlockData {
    // block payload store，保存网络传入且可能已验签的交易 payload。
    block_payload_store: BlockPayloadStore,

    // ordered block store，保存已通过排序证明且可进入执行路径的 block。
    ordered_block_store: OrderedBlockStore,

    // pending block store，保存 ordered proof 已到但 payload 尚未齐全的 block。
    pending_block_store: PendingBlockStore,

    // observer 当前 root ledger info，作为清理缓存和构造 root pipeline futures 的锚点。
    root: LedgerInfoWithSignatures,
}

impl ObserverBlockData {
    pub fn new(
        consensus_observer_config: ConsensusObserverConfig,
        db_reader: Arc<dyn DbReader>,
    ) -> Self {
        // 从存储读取最新 ledger info 作为 observer root。
        let root = db_reader
            .get_latest_ledger_info()
            .expect("Failed to read latest ledger info from storage!");

        // 用存储 root 初始化 observer block data。
        Self::new_with_root(consensus_observer_config, root)
    }

    /// 使用指定 root ledger info 创建 observer block data。
    fn new_with_root(
        consensus_observer_config: ConsensusObserverConfig,
        root: LedgerInfoWithSignatures,
    ) -> Self {
        // 创建三类 block store，分别管理 payload、ordered 和 pending 状态。
        let block_payload_store = BlockPayloadStore::new(consensus_observer_config);
        let ordered_block_store = OrderedBlockStore::new(consensus_observer_config);
        let pending_block_store = PendingBlockStore::new(consensus_observer_config);

        // 组装 observer block data。
        Self {
            block_payload_store,
            ordered_block_store,
            pending_block_store,
            root,
        }
    }

    /// 当给定 blocks 的 payload 都已存在且通过校验时返回 true。
    pub fn all_payloads_exist(&self, blocks: &[Arc<PipelinedBlock>]) -> bool {
        self.block_payload_store.all_payloads_exist(blocks)
    }

    /// 清空所有 block 缓存并返回当前 root ledger info。
    pub fn clear_block_data(&mut self) -> LedgerInfoWithSignatures {
        // 清理 payload store。
        self.block_payload_store.clear_all_payloads();

        // 清理 ordered block store。
        self.ordered_block_store.clear_all_ordered_blocks();

        // 清理 pending block store。
        self.pending_block_store.clear_missing_blocks();

        // 返回清理后的 root ledger info。
        self.root()
    }

    /// 当指定 block payload 已有缓存条目时返回 true。
    pub fn existing_payload_entry(&self, block_payload: &BlockPayload) -> bool {
        self.block_payload_store
            .existing_payload_entry(block_payload)
    }

    /// 当 pending store 已包含指定 ordered block 时返回 true。
    pub fn existing_pending_block(&self, ordered_block: &OrderedBlock) -> bool {
        self.pending_block_store
            .existing_pending_block(ordered_block)
    }

    /// 返回 ordered blocks 的快照副本。
    pub fn get_all_ordered_blocks(
        &self,
    ) -> BTreeMap<(u64, Round), (ObservedOrderedBlock, Option<CommitDecision>)> {
        self.ordered_block_store.get_all_ordered_blocks()
    }

    /// 返回 block payloads 的共享 map 句柄。
    pub fn get_block_payloads(&self) -> Arc<Mutex<BTreeMap<(u64, Round), BlockPayloadStatus>>> {
        self.block_payload_store.get_block_payloads()
    }

    /// 返回 observer 已知的最高 committed epoch 和 round。
    pub fn get_highest_committed_epoch_round(&self) -> (u64, Round) {
        if let Some(epoch_round) = self.ordered_block_store.get_highest_committed_epoch_round() {
            // 返回 ordered store 记录的最高 committed epoch/round。
            epoch_round
        } else {
            // 尚未观察到 commit decision 时返回 root epoch/round。
            let root_block_info = self.root.commit_info().clone();
            (root_block_info.epoch(), root_block_info.round())
        }
    }

    /// 返回最后一个 ordered block 的 block info；没有缓存时返回 root。
    pub fn get_last_ordered_block(&self) -> BlockInfo {
        if let Some(last_ordered_block) = self.ordered_block_store.get_last_ordered_block() {
            // 返回缓存中的最后一个 ordered block。
            last_ordered_block.block_info()
        } else {
            // 没有 ordered block 时以 root block 作为边界。
            self.root.commit_info().clone()
        }
    }

    /// 返回指定 epoch/round 的 ordered block。
    pub fn get_ordered_block(
        &self,
        epoch: u64,
        round: aptos_consensus_types::common::Round,
    ) -> Option<OrderedBlock> {
        self.ordered_block_store.get_ordered_block(epoch, round)
    }

    /// 返回父 block 的 pipeline futures。
    ///
    /// observer 将收到的 block 接到本地执行 pipeline 上；如果父 block 已在 ordered
    /// store 中，沿用父 block futures，否则用 root ledger info 构造 root futures。
    pub fn get_parent_pipeline_futs(
        &self,
        block: &PipelinedBlock,
        pipeline_builder: &PipelineBuilder,
    ) -> Option<PipelineFutures> {
        if let Some(last_ordered_block) = self
            .ordered_block_store
            .get_ordered_block(block.epoch(), block.quorum_cert().certified_block().round())
        {
            // 找到父 ordered block，复用其 pipeline futures。
            last_ordered_block.last_block().pipeline_futs()
        } else {
            // 父 block 不在缓存中时回退到 root pipeline futures。
            Some(pipeline_builder.build_root(StateComputeResult::new_dummy(), self.root.clone()))
        }
    }

    /// 处理 commit callback，将 commit ledger info 及以前的缓存移除。
    fn handle_committed_blocks(&mut self, ledger_info: LedgerInfoWithSignatures) {
        // 从 payload 和 ordered stores 中移除已提交 block。
        self.block_payload_store.remove_blocks_for_epoch_round(
            ledger_info.commit_info().epoch(),
            ledger_info.commit_info().round(),
        );
        self.ordered_block_store
            .remove_blocks_for_commit(&ledger_info);

        // commit callback 必须和当前 root 处于同一 epoch，跨 epoch 由重配置路径处理。
        let root_commit_info = self.root.commit_info();
        if ledger_info.commit_info().epoch() != root_commit_info.epoch() {
            warn!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Received commit callback for a different epoch! Ledger info: {:?}, Root: {:?}",
                    ledger_info.commit_info(),
                    root_commit_info
                ))
            );
            return;
        }

        // 只在新 ledger info round 大于当前 root 时更新 root。否则可能和 state sync
        // 正在推进 root 的流程竞争，导致 observer 回退到旧 root。
        if ledger_info.commit_info().round() > root_commit_info.round() {
            let new_commit_info = ledger_info.commit_info();
            debug!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Updating the root ledger info! Old root: (epoch: {:?}, round: {:?}). New root: (epoch: {:?}, round: {:?})",
                    root_commit_info.epoch(),
                    root_commit_info.round(),
                    new_commit_info.epoch(),
                    new_commit_info.round(),
                ))
            );
            metrics::set_gauge_with_label(
                &metrics::OBSERVER_ROOT_LEDGER_INFO_ROUND,
                metrics::COMMITTED_BLOCKS_LABEL,
                new_commit_info.round(),
            );
            self.root = ledger_info;
        }
    }

    /// 将 block payload 插入 payload store。
    pub fn insert_block_payload(
        &mut self,
        block_payload: BlockPayload,
        verified_payload_signatures: bool,
    ) {
        self.block_payload_store
            .insert_block_payload(block_payload, verified_payload_signatures);
    }

    /// 将 observed ordered block 插入 ordered block store。
    pub fn insert_ordered_block(&mut self, observed_ordered_block: ObservedOrderedBlock) {
        self.ordered_block_store
            .insert_ordered_block(observed_ordered_block);
    }

    /// 将 payload 尚未齐全的 pending block 插入 pending store。
    pub fn insert_pending_block(&mut self, pending_block: Arc<PendingBlockWithMetadata>) {
        self.pending_block_store.insert_pending_block(pending_block);
    }

    /// 在新 payload 到达后，移除并返回已具备处理条件的 pending block。
    pub fn remove_ready_pending_block(
        &mut self,
        received_payload_epoch: u64,
        received_payload_round: Round,
    ) -> Option<Arc<PendingBlockWithMetadata>> {
        self.pending_block_store.remove_ready_block(
            received_payload_epoch,
            received_payload_round,
            &mut self.block_payload_store,
        )
    }

    /// 返回当前 root ledger info 的克隆。
    pub fn root(&self) -> LedgerInfoWithSignatures {
        self.root.clone()
    }

    /// 更新 observer block 缓存相关指标。
    pub fn update_block_metrics(&self) {
        // 更新 payload store 指标。
        self.block_payload_store.update_payload_store_metrics();

        // 更新 ordered block store 指标。
        self.ordered_block_store.update_ordered_blocks_metrics();

        // 更新 pending block store 指标。
        self.pending_block_store.update_pending_blocks_metrics();
    }

    /// 针对 state sync 即将追赶到的 commit decision 更新 block 缓存。
    pub fn update_blocks_for_state_sync_commit(&mut self, commit_decision: &CommitDecision) {
        // 取出 commit proof、epoch 和 round。
        let commit_proof = commit_decision.commit_proof();
        let commit_epoch = commit_decision.epoch();
        let commit_round = commit_decision.round();

        // 将 root 推进到 commit proof。
        self.update_root(commit_proof.clone());

        // 清理 commit 及以前的 payload。
        self.block_payload_store
            .remove_blocks_for_epoch_round(commit_epoch, commit_round);

        // 清理 commit 及以前的 ordered block。
        self.ordered_block_store
            .remove_blocks_for_commit(commit_proof);
    }

    /// 更新 ordered block 对应的 commit decision。
    pub fn update_ordered_block_commit_decision(&mut self, commit_decision: &CommitDecision) {
        self.ordered_block_store
            .update_commit_decision(commit_decision);
    }

    /// 更新 root ledger info。
    pub fn update_root(&mut self, new_root: LedgerInfoWithSignatures) {
        self.root = new_root;
    }

    /// 对照 ordered block 校验所有对应 payload。
    pub fn verify_payloads_against_ordered_block(
        &mut self,
        ordered_block: &OrderedBlock,
    ) -> Result<(), Error> {
        self.block_payload_store
            .verify_payloads_against_ordered_block(ordered_block)
    }

    /// 使用当前 epoch state 校验 block payload signatures。
    pub fn verify_payload_signatures(
        &mut self,
        epoch_state: &EpochState,
    ) -> Vec<aptos_consensus_types::common::Round> {
        self.block_payload_store
            .verify_payload_signatures(epoch_state)
    }
}

/// 创建新版 pipeline 使用的 commit callback。
///
/// callback 在提交完成后推进 root ledger info，并清理已提交 block 对应的本地缓存。
pub fn create_commit_callback(
    observer_block_data: Arc<Mutex<ObserverBlockData>>,
) -> Box<dyn FnOnce(WrappedLedgerInfo, LedgerInfoWithSignatures) + Send + Sync> {
    Box::new(move |_, ledger_info: LedgerInfoWithSignatures| {
        observer_block_data
            .lock()
            .handle_committed_blocks(ledger_info);
    })
}

/// 创建旧版 pipeline 使用的 commit callback。
pub fn create_commit_callback_deprecated(
    observer_block_data: Arc<Mutex<ObserverBlockData>>,
) -> StateComputerCommitCallBackType {
    Box::new(move |_, ledger_info| {
        observer_block_data
            .lock()
            .handle_committed_blocks(ledger_info);
    })
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::consensus_observer::{
        network::observer_message::{BlockPayload, BlockTransactionPayload, OrderedBlock},
        observer::execution_pool::ObservedOrderedBlock,
    };
    use aptos_config::network_id::PeerNetworkId;
    use aptos_consensus_types::{
        block::Block,
        block_data::{BlockData, BlockType},
        pipelined_block::{OrderedBlockWindow, PipelinedBlock},
        quorum_cert::QuorumCert,
    };
    use aptos_crypto::HashValue;
    use aptos_types::{
        aggregate_signature::AggregateSignature, block_info::BlockInfo, ledger_info::LedgerInfo,
        transaction::Version, validator_verifier::ValidatorVerifier,
    };
    use std::time::Instant;

    #[test]
    fn test_all_payloads_exist() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Create a pipelined block and payload
        let pipelined_block = create_pipelined_block(root.commit_info().clone());
        let block_payload = BlockPayload::new(
            pipelined_block.block_info(),
            BlockTransactionPayload::empty(),
        );

        // Verify that the payload does not exist
        assert!(!observer_block_data.all_payloads_exist(std::slice::from_ref(&pipelined_block)));

        // Insert the block payload into the store
        observer_block_data.insert_block_payload(block_payload.clone(), true);

        // Verify that the inserted payload exists
        assert!(observer_block_data.all_payloads_exist(&[pipelined_block]));
    }

    #[test]
    fn test_clear_block_data() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Create a pipelined block
        let pipelined_block = create_pipelined_block(root.commit_info().clone());

        // Create an observed ordered block
        let ordered_block = OrderedBlock::new(
            vec![pipelined_block.clone()],
            create_ledger_info(epoch, round),
        );
        let observed_ordered_block = ObservedOrderedBlock::new_for_testing(ordered_block.clone());

        // Creating a pending block
        let pending_block_with_metadata = PendingBlockWithMetadata::new_with_arc(
            PeerNetworkId::random(),
            Instant::now(),
            observed_ordered_block.clone(),
        );

        // Create a block payload
        let block_payload = BlockPayload::new(
            pipelined_block.block_info(),
            BlockTransactionPayload::empty(),
        );

        // Insert the block into all stores
        observer_block_data.insert_block_payload(block_payload.clone(), true);
        observer_block_data.insert_ordered_block(observed_ordered_block);
        observer_block_data.insert_pending_block(pending_block_with_metadata);

        // Verify the block data is inserted
        assert!(observer_block_data.existing_payload_entry(&block_payload));
        assert!(observer_block_data
            .get_ordered_block(epoch, round)
            .is_some());
        assert!(observer_block_data.existing_pending_block(&ordered_block));

        // Clear the block data
        let cleared_root = observer_block_data.clear_block_data();

        // Verify that the block data is cleared
        assert!(!observer_block_data.existing_payload_entry(&block_payload));
        assert!(observer_block_data
            .get_ordered_block(epoch, round)
            .is_none());
        assert!(!observer_block_data.existing_pending_block(&ordered_block));

        // Verify the root ledger info and that all stores are empty
        assert_eq!(cleared_root, root);
        assert_eq!(observer_block_data.get_block_payloads().lock().len(), 0);
        assert_eq!(observer_block_data.get_all_ordered_blocks().len(), 0);
    }

    #[test]
    fn test_get_and_update_root() {
        // Create a root ledger info
        let epoch = 100;
        let round = 50;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Check the root ledger info
        assert_eq!(observer_block_data.root(), root);

        // Update the root ledger info
        let new_root = create_ledger_info(epoch, round + 1000);
        observer_block_data.update_root(new_root.clone());

        // Check the updated root ledger info
        assert_eq!(observer_block_data.root(), new_root);
    }

    #[test]
    fn test_get_highest_committed_epoch_round() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Verify the highest committed epoch and round (it should be the root)
        let (highest_epoch, highest_round) =
            observer_block_data.get_highest_committed_epoch_round();
        assert_eq!(highest_epoch, epoch);
        assert_eq!(highest_round, round);

        // Add an ordered block (with a higher round)
        let new_round = round + 1;
        let _ = create_and_add_ordered_blocks(&mut observer_block_data, 1, epoch, new_round);

        // Verify the highest committed epoch and round (it should still be the root)
        let (highest_epoch, highest_round) =
            observer_block_data.get_highest_committed_epoch_round();
        assert_eq!(highest_epoch, epoch);
        assert_eq!(highest_round, round);

        // Update the commit decision for the ordered block
        let commit_decision = CommitDecision::new(create_ledger_info(epoch, new_round));
        observer_block_data.update_ordered_block_commit_decision(&commit_decision);

        // Verify the highest committed epoch and round (it should be the new block)
        let (highest_epoch, highest_round) =
            observer_block_data.get_highest_committed_epoch_round();
        assert_eq!(highest_epoch, epoch);
        assert_eq!(highest_round, new_round);

        // Add an ordered block (with a higher epoch)
        let new_epoch = epoch + 1;
        let new_round = 0;
        let _ = create_and_add_ordered_blocks(&mut observer_block_data, 1, new_epoch, 0);

        // Update the commit decision for the ordered block
        let commit_decision = CommitDecision::new(create_ledger_info(new_epoch, new_round));
        observer_block_data.update_ordered_block_commit_decision(&commit_decision);

        // Verify the highest committed epoch and round (it should be the new block)
        let (highest_epoch, highest_round) =
            observer_block_data.get_highest_committed_epoch_round();
        assert_eq!(highest_epoch, new_epoch);
        assert_eq!(highest_round, new_round);
    }

    #[test]
    fn test_get_last_ordered_block() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Verify the last ordered block (it should be the root)
        let last_ordered_block = observer_block_data.get_last_ordered_block();
        assert_eq!(last_ordered_block.epoch(), epoch);
        assert_eq!(last_ordered_block.round(), round);

        // Add an ordered block (with a higher round)
        let new_round = round + 1;
        let ordered_block =
            create_and_add_ordered_blocks(&mut observer_block_data, 1, epoch, new_round);

        // Verify the last ordered block (it should be the new block)
        let last_ordered_block = observer_block_data.get_last_ordered_block();
        assert_eq!(
            last_ordered_block,
            ordered_block[0].last_block().block_info()
        );

        // Add an ordered block (with a higher epoch)
        let new_epoch = epoch + 1;
        let new_round = 0;
        let ordered_block =
            create_and_add_ordered_blocks(&mut observer_block_data, 1, new_epoch, new_round);

        // Verify the last ordered block (it should be the new block)
        let last_ordered_block = observer_block_data.get_last_ordered_block();
        assert_eq!(
            last_ordered_block,
            ordered_block[0].last_block().block_info()
        );
    }

    #[test]
    fn test_handle_committed_blocks() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root);

        // Handle the committed blocks at the wrong epoch and verify the root is not updated
        observer_block_data.handle_committed_blocks(create_ledger_info(epoch + 1, round + 1));
        assert_eq!(observer_block_data.root().commit_info().epoch(), epoch);

        // Handle the committed blocks at the wrong round and verify the root is not updated
        observer_block_data.handle_committed_blocks(create_ledger_info(epoch, round - 1));
        assert_eq!(observer_block_data.root().commit_info().round(), round);

        // Add pending ordered blocks
        let num_ordered_blocks = 10;
        let ordered_blocks = create_and_add_ordered_blocks(
            &mut observer_block_data,
            num_ordered_blocks,
            epoch,
            round,
        );

        // Add block payloads for the ordered blocks
        for ordered_block in &ordered_blocks {
            create_and_add_payloads_for_ordered_block(&mut observer_block_data, ordered_block);
        }

        // Create the commit ledger info (for the second to last block)
        let commit_round = round + (num_ordered_blocks as Round) - 2;
        let committed_ledger_info = create_ledger_info(epoch, commit_round);

        // Create the committed blocks and ledger info
        let mut committed_blocks = vec![];
        for ordered_block in ordered_blocks.iter().take(num_ordered_blocks - 1) {
            let pipelined_block = create_pipelined_block(ordered_block.blocks()[0].block_info());
            committed_blocks.push(pipelined_block);
        }

        // Handle the committed blocks
        observer_block_data.handle_committed_blocks(committed_ledger_info.clone());

        // Verify the committed blocks are removed from the stores, and the root is updated
        assert_eq!(observer_block_data.get_all_ordered_blocks().len(), 1);
        assert_eq!(observer_block_data.get_block_payloads().lock().len(), 1);
        assert_eq!(observer_block_data.root(), committed_ledger_info);
    }

    #[test]
    fn test_remove_ready_pending_block() {
        // Create a root ledger info
        let epoch = 100;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Create an observed ordered block
        let pipelined_block = create_pipelined_block(root.commit_info().clone());
        let ordered_block = OrderedBlock::new(
            vec![pipelined_block.clone()],
            create_ledger_info(epoch, round),
        );
        let observed_ordered_block = ObservedOrderedBlock::new_for_testing(ordered_block.clone());

        // Creating a pending block
        let pending_block_with_metadata = PendingBlockWithMetadata::new_with_arc(
            PeerNetworkId::random(),
            Instant::now(),
            observed_ordered_block.clone(),
        );

        // Insert the pending block into the store
        observer_block_data.insert_pending_block(pending_block_with_metadata);

        // Create a block payload
        let block_payload = BlockPayload::new(
            pipelined_block.block_info(),
            BlockTransactionPayload::empty(),
        );

        // Insert the block payload into the store
        observer_block_data.insert_block_payload(block_payload.clone(), true);

        // Remove the ready pending block
        let removed_pending_block = observer_block_data
            .remove_ready_pending_block(epoch, round)
            .unwrap();

        // Verify the removed pending block is the same as the inserted one
        let last_removed_block = removed_pending_block.ordered_block().last_block();
        assert_eq!(
            last_removed_block.block_info(),
            ordered_block.last_block().block_info()
        );
    }

    #[test]
    fn test_update_blocks_for_state_sync_commit() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Create a pipelined block
        let pipelined_block = create_pipelined_block(root.commit_info().clone());

        // Create an observed ordered block
        let ordered_block = OrderedBlock::new(
            vec![pipelined_block.clone()],
            create_ledger_info(epoch, round),
        );
        let observed_ordered_block = ObservedOrderedBlock::new_for_testing(ordered_block.clone());

        // Create a block payload
        let block_payload = BlockPayload::new(
            pipelined_block.block_info(),
            BlockTransactionPayload::empty(),
        );

        // Insert the block and payload into the stores
        observer_block_data.insert_block_payload(block_payload.clone(), true);
        observer_block_data.insert_ordered_block(observed_ordered_block.clone());

        // Verify the block and payload are inserted
        assert!(observer_block_data.existing_payload_entry(&block_payload));
        assert!(observer_block_data
            .get_ordered_block(epoch, round)
            .is_some());

        // Update the blocks for a state sync commit
        let commit_decision = CommitDecision::new(create_ledger_info(epoch, round));
        observer_block_data.update_blocks_for_state_sync_commit(&commit_decision);

        // Verify the root ledger info is updated
        assert_eq!(&observer_block_data.root(), commit_decision.commit_proof());

        // Verify the block and payload are removed
        assert!(!observer_block_data.existing_payload_entry(&block_payload));
        assert!(observer_block_data
            .get_ordered_block(epoch, round)
            .is_none());
    }

    #[test]
    fn test_verify_payloads_against_ordered_block() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Create an observed ordered block
        let pipelined_block = create_pipelined_block(root.commit_info().clone());
        let ordered_block = OrderedBlock::new(
            vec![pipelined_block.clone()],
            create_ledger_info(epoch, round),
        );

        // Verify the payloads against the ordered block (payload not inserted yet)
        assert!(observer_block_data
            .verify_payloads_against_ordered_block(&ordered_block)
            .is_err());
    }

    #[test]
    fn test_verify_payload_signatures() {
        // Create a root ledger info
        let epoch = 10;
        let round = 5;
        let root = create_ledger_info(epoch, round);

        // Create the observer block data
        let mut observer_block_data =
            ObserverBlockData::new_with_root(ConsensusObserverConfig::default(), root.clone());

        // Verify the payload signatures (no payloads inserted yet)
        assert!(observer_block_data
            .verify_payload_signatures(&EpochState::new(epoch, ValidatorVerifier::new(vec![])))
            .is_empty());
    }

    /// Creates and adds the specified number of ordered blocks to the ordered blocks
    fn create_and_add_ordered_blocks(
        observer_block_data: &mut ObserverBlockData,
        num_ordered_blocks: usize,
        epoch: u64,
        starting_round: Round,
    ) -> Vec<OrderedBlock> {
        let mut ordered_blocks = vec![];
        for i in 0..num_ordered_blocks {
            // Create a new block info
            let round = starting_round + (i as Round);
            let block_info = BlockInfo::new(
                epoch,
                round,
                HashValue::random(),
                HashValue::random(),
                i as Version,
                i as u64,
                None,
            );

            // Create a pipelined block
            let block_data = BlockData::new_for_testing(
                block_info.epoch(),
                block_info.round(),
                block_info.timestamp_usecs(),
                QuorumCert::dummy(),
                BlockType::Genesis,
            );
            let block = Block::new_for_testing(block_info.id(), block_data, None);
            let pipelined_block = Arc::new(PipelinedBlock::new_ordered(
                block,
                OrderedBlockWindow::empty(),
            ));

            // Create an ordered block
            let blocks = vec![pipelined_block];
            let ordered_proof =
                create_ledger_info(epoch, i as aptos_consensus_types::common::Round);
            let ordered_block = OrderedBlock::new(blocks, ordered_proof);

            // Create an observed ordered block
            let observed_ordered_block =
                ObservedOrderedBlock::new_for_testing(ordered_block.clone());

            // Insert the block into the ordered block store
            observer_block_data.insert_ordered_block(observed_ordered_block.clone());

            // Add the block to the ordered blocks
            ordered_blocks.push(ordered_block);
        }

        ordered_blocks
    }

    /// Creates and adds payloads for the ordered block
    fn create_and_add_payloads_for_ordered_block(
        observer_block_data: &mut ObserverBlockData,
        ordered_block: &OrderedBlock,
    ) {
        for block in ordered_block.blocks() {
            let block_payload =
                BlockPayload::new(block.block_info(), BlockTransactionPayload::empty());

            observer_block_data.insert_block_payload(block_payload, true);
        }
    }

    /// Creates and returns a new ledger info with the specified epoch and round
    fn create_ledger_info(
        epoch: u64,
        round: aptos_consensus_types::common::Round,
    ) -> LedgerInfoWithSignatures {
        LedgerInfoWithSignatures::new(
            LedgerInfo::new(
                BlockInfo::random_with_epoch(epoch, round),
                HashValue::random(),
            ),
            AggregateSignature::empty(),
        )
    }

    /// Creates and returns a new pipelined block with the given block info
    fn create_pipelined_block(block_info: BlockInfo) -> Arc<PipelinedBlock> {
        let block_data = BlockData::new_for_testing(
            block_info.epoch(),
            block_info.round(),
            block_info.timestamp_usecs(),
            QuorumCert::dummy(),
            BlockType::Genesis,
        );
        let block = Block::new_for_testing(block_info.id(), block_data, None);

        Arc::new(PipelinedBlock::new_ordered(
            block,
            OrderedBlockWindow::empty(),
        ))
    }
}
