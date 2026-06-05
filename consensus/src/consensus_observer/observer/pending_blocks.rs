// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::{
    common::{
        logging::{LogEntry, LogSchema},
        metrics,
    },
    network::observer_message::OrderedBlock,
    observer::{execution_pool::ObservedOrderedBlock, payload_store::BlockPayloadStore},
};
use aptos_config::{config::ConsensusObserverConfig, network_id::PeerNetworkId};
use aptos_crypto::HashValue;
use aptos_logger::{error, info, warn};
use aptos_types::block_info::Round;
use std::{
    collections::{btree_map::Entry, BTreeMap},
    sync::Arc,
    time::Instant,
};

/// payload 尚未齐全的 pending block 及其元数据。
///
/// observer 在收到 ordered proof 但缺少 QS payload 时先缓存该结构。来源 peer 和接收
/// 时间用于后续诊断、订阅健康判断和超时清理，不能作为信任证明。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingBlockWithMetadata {
    peer_network_id: PeerNetworkId, // block 发送者的 peer network id。
    block_receipt_time: Instant,    // block 被接收的时间。
    observed_ordered_block: ObservedOrderedBlock, // observer 接收到的 ordered block。
}

impl PendingBlockWithMetadata {
    pub fn new_with_arc(
        peer_network_id: PeerNetworkId,
        block_receipt_time: Instant,
        observed_ordered_block: ObservedOrderedBlock,
    ) -> Arc<Self> {
        let pending_block_with_metadata = Self {
            peer_network_id,
            block_receipt_time,
            observed_ordered_block,
        };
        Arc::new(pending_block_with_metadata)
    }

    /// 将 pending block 及元数据拆成各个组件。
    ///
    /// 注意：该方法会 clone/copy 所有组件，适合把数据交给异步处理路径。
    pub fn unpack(&self) -> (PeerNetworkId, Instant, ObservedOrderedBlock) {
        (
            self.peer_network_id,
            self.block_receipt_time,
            self.observed_ordered_block.clone(),
        )
    }

    /// 返回内部 ordered block 的引用。
    pub fn ordered_block(&self) -> &OrderedBlock {
        self.observed_ordered_block.ordered_block()
    }
}

/// 等待 payload 的 ordered block 缓存。
///
/// pending store 同时按首个 block 的 epoch/round 和 hash 建索引。两套索引必须指向同
/// 一批 `Arc<PendingBlockWithMetadata>`，否则 payload 到达后无法稳定找到待处理 block。
pub struct PendingBlockStore {
    // observer 配置，用于限制 pending block 缓存大小。
    consensus_observer_config: ConsensusObserverConfig,

    // 缺少 payload 的 ordered blocks，key 是 ordered block 中第一个 block 的 epoch/round。
    blocks_without_payloads: BTreeMap<(u64, Round), Arc<PendingBlockWithMetadata>>,

    // 缺少 payload 的 ordered blocks，key 是 ordered block 中第一个 block 的 hash。
    // 注意：内容必须与 blocks_without_payloads 相同，只是 key 不同。
    blocks_without_payloads_by_hash: BTreeMap<HashValue, Arc<PendingBlockWithMetadata>>,
}

impl PendingBlockStore {
    pub fn new(consensus_observer_config: ConsensusObserverConfig) -> Self {
        Self {
            consensus_observer_config,
            blocks_without_payloads: BTreeMap::new(),
            blocks_without_payloads_by_hash: BTreeMap::new(),
        }
    }

    /// 清空所有等待 payload 的 blocks。
    pub fn clear_missing_blocks(&mut self) {
        self.blocks_without_payloads.clear();
        self.blocks_without_payloads_by_hash.clear();
    }

    /// 当 store 已包含指定 ordered block 时返回 true。
    pub fn existing_pending_block(&self, ordered_block: &OrderedBlock) -> bool {
        // 用第一个 block 的 epoch/round 作为 pending key。
        let first_block = ordered_block.first_block();
        let first_block_epoch_round = (first_block.epoch(), first_block.round());

        // 检查 epoch/round 索引中是否已有该 block。
        self.blocks_without_payloads
            .contains_key(&first_block_epoch_round)
    }

    /// 按首个 block hash 返回 pending block。
    pub fn get_pending_block_by_hash(
        &self,
        block_hash: HashValue,
    ) -> Option<Arc<PendingBlockWithMetadata>> {
        self.blocks_without_payloads_by_hash
            .get(&block_hash)
            .cloned()
    }

    /// 插入一个缺少 payload 的 pending block。
    pub fn insert_pending_block(&mut self, pending_block: Arc<PendingBlockWithMetadata>) {
        // pending 索引使用 ordered block 中的第一个 block。
        let first_block = pending_block.ordered_block().first_block();

        // 按第一个 block 的 epoch/round 插入主索引。
        let first_block_epoch_round = (first_block.epoch(), first_block.round());
        match self.blocks_without_payloads.entry(first_block_epoch_round) {
            Entry::Occupied(_) => {
                // 主索引中已经存在该 pending block。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "A pending block was already found for the given epoch and round: {:?}",
                        first_block_epoch_round
                    ))
                );
            },
            Entry::Vacant(entry) => {
                // 插入主索引。
                entry.insert(pending_block.clone());
            },
        }

        // 按第一个 block 的 hash 插入辅助索引。
        let first_block_hash = first_block.id();
        match self.blocks_without_payloads_by_hash.entry(first_block_hash) {
            Entry::Occupied(_) => {
                // hash 索引中已经存在该 pending block。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "A pending block was already found for the given block hash: {:?}",
                        first_block_hash
                    ))
                );
            },
            Entry::Vacant(entry) => {
                // 插入 hash 索引。
                entry.insert(pending_block);
            },
        }

        // 若缓存过大，执行 pending block GC。
        self.garbage_collect_pending_blocks();
    }

    /// 在 pending store 超过上限时移除最旧 blocks。
    fn garbage_collect_pending_blocks(&mut self) {
        // 两套索引必须保持条目数一致，否则说明 pending store 内部不变量被破坏。
        let num_pending_blocks = self.blocks_without_payloads.len() as u64;
        let num_pending_blocks_by_hash = self.blocks_without_payloads_by_hash.len() as u64;
        if num_pending_blocks != num_pending_blocks_by_hash {
            error!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "The pending block stores have different numbers of entries: {} and {} (by hash)",
                    num_pending_blocks, num_pending_blocks_by_hash
                ))
            );
        }

        // 计算需要移除的最旧 block 数量。
        let max_pending_blocks = self.consensus_observer_config.max_num_pending_blocks;
        let num_blocks_to_remove = num_pending_blocks.saturating_sub(max_pending_blocks);

        // 按 epoch/round 顺序移除最旧 blocks。
        for _ in 0..num_blocks_to_remove {
            if let Some((oldest_epoch_round, pending_block)) =
                self.blocks_without_payloads.pop_first()
            {
                // 记录被 GC 移除的 pending block。
                warn!(
                    LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                        "The pending block store is too large: {:?} blocks. Removing the block for the oldest epoch and round: {:?}",
                        num_pending_blocks, oldest_epoch_round
                    ))
                );

                // 同步从 hash 索引移除。
                let first_block = pending_block.ordered_block().first_block();
                self.blocks_without_payloads_by_hash
                    .remove(&first_block.id());
            }
        }
    }

    /// 在新 payload 到达后，移除并返回已经具备处理条件的 pending block。
    ///
    /// payload round 以前仍未齐全的 pending block 会被视为过期并丢弃；更高 round 的
    /// pending block 会保留，等待后续 payload。
    // TODO: 明确该流程如何与 execution pool blocks 配合。
    pub fn remove_ready_block(
        &mut self,
        received_payload_epoch: u64,
        received_payload_round: Round,
        block_payload_store: &mut BlockPayloadStore,
    ) -> Option<Arc<PendingBlockWithMetadata>> {
        // 用 received payload round + 1 分割更高 round 的 pending blocks。
        let split_round = received_payload_round.saturating_add(1);

        // 暂时取出更高 round 的 blocks，低 round 部分用于寻找 ready block。
        let mut blocks_at_higher_rounds = self
            .blocks_without_payloads
            .split_off(&(received_payload_epoch, split_round));

        // 只检查低 round 部分中最高的 pending block；更早的 block 已经过期，将被丢弃。
        let mut ready_block = None;
        if let Some((epoch_and_round, pending_block)) = self.blocks_without_payloads.pop_last() {
            // 所有 payload 都存在且已验证时，该 pending block 可以继续处理。
            if block_payload_store.all_payloads_exist(pending_block.ordered_block().blocks()) {
                ready_block = Some(pending_block);
            } else {
                // 若该 pending block 仍依赖更高 round payload，则放回更高 round 集合。
                let last_pending_block_round = pending_block.ordered_block().last_block().round();
                if last_pending_block_round > received_payload_round {
                    blocks_at_higher_rounds.insert(epoch_and_round, pending_block);
                }
            }
        }

        // 记录即将丢弃的过期 pending blocks。
        if !self.blocks_without_payloads.is_empty() {
            info!(
                LogSchema::new(LogEntry::ConsensusObserver).message(&format!(
                    "Dropped {:?} out-of-date pending blocks before epoch and round: {:?}",
                    self.blocks_without_payloads.len(),
                    (received_payload_epoch, received_payload_round)
                ))
            );
        }

        // TODO: 优化该流程。

        // 清空两套索引，随后只重建仍需等待的更高 round blocks。
        self.clear_missing_blocks();

        // 只保留更高 round 的 pending blocks，并重建 hash 索引。
        self.blocks_without_payloads = blocks_at_higher_rounds;
        for pending_block in self.blocks_without_payloads.values() {
            let first_block = pending_block.ordered_block().first_block();
            self.blocks_without_payloads_by_hash
                .insert(first_block.id(), pending_block.clone());
        }

        // 返回已经 ready 的 pending block。
        ready_block
    }

    /// 更新 pending block store 指标。
    pub fn update_pending_blocks_metrics(&self) {
        // 更新 epoch/round 索引条目数。
        let num_entries = self.blocks_without_payloads.len() as u64;
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_NUM_PROCESSED_BLOCKS,
            metrics::PENDING_BLOCK_ENTRIES_LABEL,
            num_entries,
        );

        // 更新 hash 索引条目数。
        let num_entries_by_hash = self.blocks_without_payloads_by_hash.len() as u64;
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_NUM_PROCESSED_BLOCKS,
            metrics::PENDING_BLOCK_ENTRIES_BY_HASH_LABEL,
            num_entries_by_hash,
        );

        // 更新 pending ordered block 中实际 block 总数。
        let num_pending_blocks = self
            .blocks_without_payloads
            .values()
            .map(|block| block.ordered_block().blocks().len() as u64)
            .sum();
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_NUM_PROCESSED_BLOCKS,
            metrics::PENDING_BLOCKS_LABEL,
            num_pending_blocks,
        );

        // 更新 hash 索引视角的 pending block 总数。
        let num_pending_blocks_by_hash = self
            .blocks_without_payloads_by_hash
            .values()
            .map(|block| block.ordered_block().blocks().len() as u64)
            .sum();
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_NUM_PROCESSED_BLOCKS,
            metrics::PENDING_BLOCKS_BY_HASH_LABEL,
            num_pending_blocks_by_hash,
        );

        // 更新 pending store 中最高 round。
        let highest_pending_round = self
            .blocks_without_payloads
            .last_key_value()
            .map(|(_, pending_block)| pending_block.ordered_block().last_block().round())
            .unwrap_or(0);
        metrics::set_gauge_with_label(
            &metrics::OBSERVER_PROCESSED_BLOCK_ROUNDS,
            metrics::PENDING_BLOCKS_LABEL,
            highest_pending_round,
        );
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::consensus_observer::{
        network::observer_message::{BlockPayload, BlockTransactionPayload},
        observer::payload_store::BlockPayloadStore,
    };
    use aptos_consensus_types::{
        block::Block,
        block_data::{BlockData, BlockType},
        pipelined_block::{OrderedBlockWindow, PipelinedBlock},
        quorum_cert::QuorumCert,
    };
    use aptos_crypto::HashValue;
    use aptos_infallible::Mutex;
    use aptos_types::{
        aggregate_signature::AggregateSignature,
        block_info::BlockInfo,
        ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    };
    use rand::Rng;

    #[test]
    fn test_clear_missing_blocks() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 0;
        let starting_round = 0;
        let missing_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that the store is not empty
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            &missing_blocks,
        );

        // Clear the missing blocks from the store
        pending_block_store.lock().clear_missing_blocks();

        // Verify that the store is now empty
        assert!(pending_block_store
            .lock()
            .blocks_without_payloads
            .is_empty());

        // Verify that the hash store is now empty
        assert!(pending_block_store
            .lock()
            .blocks_without_payloads_by_hash
            .is_empty());
    }

    #[test]
    fn test_existing_pending_block() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            ConsensusObserverConfig::default(),
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 10;
        let starting_round = 100;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that all blocks were inserted correctly
        for pending_block in &pending_blocks {
            // Verify that the block is in the store
            assert!(pending_block_store
                .lock()
                .existing_pending_block(pending_block));

            // Verify that the block is in the store by hash
            let block_hash = pending_block.first_block().id();
            assert!(pending_block_store
                .lock()
                .get_pending_block_by_hash(block_hash)
                .is_some());
        }

        // Create a new block payload store and insert payloads for the second block
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);
        let second_block = pending_blocks[1].clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &second_block);

        // Remove the second block (which is now ready)
        let payload_round = second_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();
        assert_eq!(ready_block.ordered_block().clone(), second_block);

        // Verify that the first and second blocks were removed
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks - 2,
            &pending_blocks[2..].to_vec(),
        );

        // Verify that the first and second blocks are no longer in the store
        for pending_block in &pending_blocks[..2] {
            // Verify that the block is not in the store
            assert!(!pending_block_store
                .lock()
                .existing_pending_block(pending_block));

            // Verify that the block is not in the store by hash
            let block_hash = pending_block.first_block().id();
            assert!(pending_block_store
                .lock()
                .get_pending_block_by_hash(block_hash)
                .is_none());
        }
    }

    #[test]
    fn test_get_pending_block_by_hash() {
        // Create a new pending block store
        let max_num_pending_blocks = 50;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 10;
        let starting_round = 100;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that all blocks were inserted correctly
        for pending_block in &pending_blocks {
            let pending_block_by_hash = pending_block_store
                .lock()
                .get_pending_block_by_hash(pending_block.first_block().id())
                .unwrap();
            assert_eq!(
                pending_block_by_hash.observed_ordered_block.ordered_block(),
                pending_block
            );
        }

        // Remove the first and second blocks manually
        for block in &pending_blocks[..2] {
            pending_block_store
                .lock()
                .blocks_without_payloads_by_hash
                .remove(&block.first_block().id());
        }

        // Verify that the first and second blocks are no longer in the store
        for pending_block in &pending_blocks[..2] {
            assert!(pending_block_store
                .lock()
                .get_pending_block_by_hash(pending_block.first_block().id())
                .is_none());
        }

        // Verify that the remaining blocks are still in the store by hash
        for pending_block in &pending_blocks[2..] {
            let pending_block_by_hash = pending_block_store
                .lock()
                .get_pending_block_by_hash(pending_block.first_block().id())
                .unwrap();
            assert_eq!(
                pending_block_by_hash.observed_ordered_block.ordered_block(),
                pending_block
            );
        }

        // Clear the blocks from the store
        pending_block_store.lock().clear_missing_blocks();

        // Verify that all blocks are no longer in the store by hash
        for pending_block in &pending_blocks {
            assert!(pending_block_store
                .lock()
                .get_pending_block_by_hash(pending_block.first_block().id())
                .is_none());
        }
    }

    #[test]
    fn test_insert_pending_block() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 0;
        let starting_round = 0;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that all blocks were inserted correctly
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            &pending_blocks,
        );

        // Insert the maximum number of blocks into the store again
        let starting_round = (max_num_pending_blocks * 100) as Round;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that all blocks were inserted correctly
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            &pending_blocks,
        );

        // Insert one more block into the store (for the next epoch)
        let next_epoch = 1;
        let starting_round = 0;
        let new_pending_block = create_and_add_pending_blocks(
            pending_block_store.clone(),
            1,
            next_epoch,
            starting_round,
            5,
        );

        // Verify the new block was inserted correctly
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            &new_pending_block,
        );
    }

    #[test]
    fn test_garbage_collect_pending_blocks() {
        // Create a new pending block store
        let max_num_pending_blocks = 100;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 0;
        let starting_round = 200;
        let mut pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Verify that all blocks were inserted correctly
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            &pending_blocks,
        );

        // Insert multiple blocks into the store (one at a time) and
        // verify that the oldest block is garbage collected each time.
        for i in 0..20 {
            // Insert one more block into the store
            let starting_round = ((max_num_pending_blocks * 10) + (i * 100)) as Round;
            let new_pending_block = create_and_add_pending_blocks(
                pending_block_store.clone(),
                1,
                current_epoch,
                starting_round,
                5,
            );

            // Verify the new block was inserted correctly
            verify_pending_blocks(
                pending_block_store.clone(),
                max_num_pending_blocks,
                &new_pending_block,
            );

            // Get the oldest block (that was garbage collected)
            let oldest_block = pending_blocks.remove(0);

            // Verify that the oldest block was garbage collected
            let oldest_block_round = oldest_block.first_block().round();
            let blocks_without_payloads =
                pending_block_store.lock().blocks_without_payloads.clone();
            assert!(!blocks_without_payloads.contains_key(&(current_epoch, oldest_block_round)));

            // Verify that the oldest block was garbage collected by hash
            let oldest_block_hash = oldest_block.first_block().id();
            let blocks_without_payloads_by_hash = pending_block_store
                .lock()
                .blocks_without_payloads_by_hash
                .clone();
            assert!(!blocks_without_payloads_by_hash.contains_key(&oldest_block_hash));
        }

        // Insert multiple blocks into the store (for the next epoch) and
        // verify that the oldest block is garbage collected each time.
        let next_epoch = 1;
        for i in 0..20 {
            // Insert one more block into the store
            let starting_round = i;
            let new_pending_block = create_and_add_pending_blocks(
                pending_block_store.clone(),
                1,
                next_epoch,
                starting_round,
                5,
            );

            // Verify the new block was inserted correctly
            verify_pending_blocks(
                pending_block_store.clone(),
                max_num_pending_blocks,
                &new_pending_block,
            );

            // Get the oldest block (that was garbage collected)
            let oldest_block = pending_blocks.remove(0);

            // Verify that the oldest block was garbage collected
            let oldest_block_round = oldest_block.first_block().round();
            let blocks_without_payloads =
                pending_block_store.lock().blocks_without_payloads.clone();
            assert!(!blocks_without_payloads.contains_key(&(current_epoch, oldest_block_round)));

            // Verify that the oldest block was garbage collected by hash
            let oldest_block_hash = oldest_block.first_block().id();
            let blocks_without_payloads_by_hash = pending_block_store
                .lock()
                .blocks_without_payloads_by_hash
                .clone();
            assert!(!blocks_without_payloads_by_hash.contains_key(&oldest_block_hash));
        }
    }

    #[test]
    fn test_pending_block_metadata() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of pending blocks into the store
        let mut pending_blocks_with_metadata = vec![];
        for i in 0..max_num_pending_blocks {
            // Create an observed ordered block
            let ordered_block = create_ordered_block(0, 0, 1, i);
            let observed_ordered_block = ObservedOrderedBlock::new(ordered_block.clone());

            // Create a pending block with metadata
            let pending_block_with_metadata = PendingBlockWithMetadata::new_with_arc(
                PeerNetworkId::random(),
                Instant::now(),
                observed_ordered_block.clone(),
            );

            // Insert the ordered block into the pending block store
            pending_block_store
                .lock()
                .insert_pending_block(pending_block_with_metadata.clone());

            // Add the pending block with metadata to the list
            pending_blocks_with_metadata.push(pending_block_with_metadata);
        }

        // Create a new block payload store and insert payloads for all pending blocks
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);
        for pending_block_with_metadata in &pending_blocks_with_metadata {
            insert_payloads_for_ordered_block(
                &mut block_payload_store,
                pending_block_with_metadata.ordered_block(),
            );
        }

        // Remove each of the pending blocks and verify that the metadata is correct
        for expected_block_with_metadata in pending_blocks_with_metadata {
            // Unpack the expected block with metadata into its components
            let (expected_peer_network_id, expected_block_receipt_time, expected_ordered_block) =
                expected_block_with_metadata.unpack();

            // Remove the pending block from the store
            let first_block = expected_ordered_block.ordered_block().first_block();
            let removed_block_with_metadata = pending_block_store
                .lock()
                .remove_ready_block(
                    first_block.epoch(),
                    first_block.round(),
                    &mut block_payload_store,
                )
                .unwrap();

            // Verify that the pending block metadata is correct
            assert_eq!(
                removed_block_with_metadata.peer_network_id,
                expected_peer_network_id
            );
            assert_eq!(
                removed_block_with_metadata.block_receipt_time,
                expected_block_receipt_time
            );
            assert_eq!(
                removed_block_with_metadata.ordered_block(),
                expected_ordered_block.ordered_block()
            );
        }
    }

    #[test]
    fn test_remove_ready_block_multiple_blocks() {
        // Create a new pending block store
        let max_num_pending_blocks = 40;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 0;
        let starting_round = 0;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Create a new block payload store and insert payloads for the second block
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);
        let second_block = pending_blocks[1].clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &second_block);

        // Remove the second block (which is now ready)
        let payload_round = second_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();
        assert_eq!(ready_block.ordered_block().clone(), second_block);

        // Verify that the first and second blocks were removed
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks - 2,
            &pending_blocks[2..].to_vec(),
        );

        // Insert payloads for the last block
        let last_block = pending_blocks.last().unwrap().clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &last_block);

        // Remove the last block (which is now ready)
        let payload_round = last_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();

        // Verify that the last block was removed
        assert_eq!(ready_block.ordered_block().clone(), last_block);

        // Verify that the store is empty
        verify_pending_blocks(pending_block_store.clone(), 0, &vec![]);
    }

    #[test]
    fn test_remove_ready_block_multiple_blocks_missing() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 10;
        let starting_round = 100;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            5,
        );

        // Create an empty block payload store
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);

        // Incrementally insert and process each payload for the first block
        let first_block = pending_blocks.first().unwrap().clone();
        for block in first_block.blocks().clone() {
            // Insert the block
            let block_payload =
                BlockPayload::new(block.block_info(), BlockTransactionPayload::empty());
            block_payload_store.insert_block_payload(block_payload, true);

            // Attempt to remove the block (which might not be ready)
            let payload_round = block.round();
            let ready_block = pending_block_store.lock().remove_ready_block(
                current_epoch,
                payload_round,
                &mut block_payload_store,
            );

            // If the block is ready, verify that it was removed.
            // Otherwise, verify that the block still remains.
            if payload_round == first_block.last_block().round() {
                // The block should be ready
                let ordered_block = ready_block.unwrap().ordered_block().clone();
                assert_eq!(ordered_block, first_block.clone());

                // Verify that the block was removed
                verify_pending_blocks(
                    pending_block_store.clone(),
                    max_num_pending_blocks - 1,
                    &pending_blocks[1..].to_vec(),
                );
            } else {
                // The block should not be ready
                assert!(ready_block.is_none());

                // Verify that the block still remains
                verify_pending_blocks(
                    pending_block_store.clone(),
                    max_num_pending_blocks,
                    &pending_blocks,
                );
            }
        }

        // Incrementally insert and process payloads for the last block (except one)
        let last_block = pending_blocks.last().unwrap().clone();
        for block in last_block.blocks().clone() {
            // Insert the block only if this is not the first block
            let payload_round = block.round();
            if payload_round != last_block.first_block().round() {
                let block_payload =
                    BlockPayload::new(block.block_info(), BlockTransactionPayload::empty());
                block_payload_store.insert_block_payload(block_payload, true);
            }

            // Attempt to remove the block (which might not be ready)
            let ready_block = pending_block_store.lock().remove_ready_block(
                current_epoch,
                payload_round,
                &mut block_payload_store,
            );

            // The block should not be ready
            assert!(ready_block.is_none());

            // Verify that the block still remains or has been removed on the last insert
            if payload_round == last_block.last_block().round() {
                verify_pending_blocks(pending_block_store.clone(), 0, &vec![]);
            } else {
                verify_pending_blocks(pending_block_store.clone(), 1, &vec![last_block.clone()]);
            }
        }

        // Verify that the store is now empty
        verify_pending_blocks(pending_block_store.clone(), 0, &vec![]);
    }

    #[test]
    fn test_remove_ready_block_singular_blocks() {
        // Create a new pending block store
        let max_num_pending_blocks = 10;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 0;
        let starting_round = 0;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            1,
        );

        // Create a new block payload store and insert payloads for the first block
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);
        let first_block = pending_blocks.first().unwrap().clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &first_block);

        // Remove the first block (which is now ready)
        let payload_round = first_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();
        assert_eq!(ready_block.ordered_block().clone(), first_block);

        // Verify that the first block was removed
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks - 1,
            &pending_blocks[1..].to_vec(),
        );

        // Insert payloads for the second block
        let second_block = pending_blocks[1].clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &second_block);

        // Remove the second block (which is now ready)
        let payload_round = second_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();
        assert_eq!(ready_block.ordered_block().clone(), second_block);

        // Verify that the first and second blocks were removed
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks - 2,
            &pending_blocks[2..].to_vec(),
        );

        // Insert payloads for the last block
        let last_block = pending_blocks.last().unwrap().clone();
        insert_payloads_for_ordered_block(&mut block_payload_store, &last_block);

        // Remove the last block (which is now ready)
        let payload_round = last_block.first_block().round();
        let ready_block = pending_block_store
            .lock()
            .remove_ready_block(current_epoch, payload_round, &mut block_payload_store)
            .unwrap();

        // Verify that the last block was removed
        assert_eq!(ready_block.ordered_block().clone(), last_block);

        // Verify that the store is empty
        verify_pending_blocks(pending_block_store.clone(), 0, &vec![]);
    }

    #[test]
    fn test_remove_ready_block_singular_blocks_missing() {
        // Create a new pending block store
        let max_num_pending_blocks = 100;
        let consensus_observer_config = ConsensusObserverConfig {
            max_num_pending_blocks: max_num_pending_blocks as u64,
            ..ConsensusObserverConfig::default()
        };
        let pending_block_store = Arc::new(Mutex::new(PendingBlockStore::new(
            consensus_observer_config,
        )));

        // Insert the maximum number of blocks into the store
        let current_epoch = 10;
        let starting_round = 100;
        let pending_blocks = create_and_add_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks,
            current_epoch,
            starting_round,
            1,
        );

        // Create an empty block payload store
        let mut block_payload_store = BlockPayloadStore::new(consensus_observer_config);

        // Remove the third block (which is not ready)
        let third_block = pending_blocks[2].clone();
        let third_block_round = third_block.first_block().round();
        let ready_block = pending_block_store.lock().remove_ready_block(
            current_epoch,
            third_block_round,
            &mut block_payload_store,
        );
        assert!(ready_block.is_none());

        // Verify that the first three blocks were removed
        verify_pending_blocks(
            pending_block_store.clone(),
            max_num_pending_blocks - 3,
            &pending_blocks[3..].to_vec(),
        );

        // Remove the last block (which is not ready)
        let last_block = pending_blocks.last().unwrap().clone();
        let last_block_round = last_block.first_block().round();
        let ready_block = pending_block_store.lock().remove_ready_block(
            current_epoch,
            last_block_round,
            &mut block_payload_store,
        );
        assert!(ready_block.is_none());

        // Verify that the store is now empty
        verify_pending_blocks(pending_block_store.clone(), 0, &vec![]);
    }

    /// Creates and adds the specified number of blocks to the pending block store
    fn create_and_add_pending_blocks(
        pending_block_store: Arc<Mutex<PendingBlockStore>>,
        num_pending_blocks: usize,
        epoch: u64,
        starting_round: Round,
        max_pipelined_blocks: u64,
    ) -> Vec<OrderedBlock> {
        let mut pending_blocks = vec![];
        for i in 0..num_pending_blocks {
            // Create an ordered block
            let ordered_block =
                create_ordered_block(epoch, starting_round, max_pipelined_blocks, i);

            // Create an observed ordered block
            let observed_ordered_block =
                ObservedOrderedBlock::new_for_testing(ordered_block.clone());

            // Create a pending block with metadata
            let pending_block_with_metadata = PendingBlockWithMetadata::new_with_arc(
                PeerNetworkId::random(),
                Instant::now(),
                observed_ordered_block,
            );

            // Insert the ordered block into the pending block store
            pending_block_store
                .lock()
                .insert_pending_block(pending_block_with_metadata.clone());

            // Add the ordered block to the pending blocks
            pending_blocks.push(ordered_block);
        }

        pending_blocks
    }

    /// Creates and returns an ordered block with the specified maximum number of pipelined blocks
    fn create_ordered_block(
        epoch: u64,
        starting_round: Round,
        max_pipelined_blocks: u64,
        block_index: usize,
    ) -> OrderedBlock {
        // Create the pipelined blocks
        let num_pipelined_blocks = rand::thread_rng().gen_range(1, max_pipelined_blocks + 1);
        let mut pipelined_blocks = vec![];
        for j in 0..num_pipelined_blocks {
            // Calculate the block round
            let round = starting_round + ((block_index as Round) * max_pipelined_blocks) + j; // Ensure gaps between blocks

            // Create a new block info
            let block_info = BlockInfo::new(
                epoch,
                round,
                HashValue::random(),
                HashValue::random(),
                round,
                block_index as u64,
                None,
            );

            // Create the pipelined block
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
                // TODO @bchocho @hariria revisit this, not sure how i would do this right now...
                OrderedBlockWindow::empty(),
            ));

            // Add the pipelined block to the list
            pipelined_blocks.push(pipelined_block);
        }

        // Create and return an ordered block
        let ordered_proof = LedgerInfoWithSignatures::new(
            LedgerInfo::new(
                BlockInfo::random_with_epoch(epoch, starting_round),
                HashValue::random(),
            ),
            AggregateSignature::empty(),
        );
        OrderedBlock::new(pipelined_blocks, ordered_proof.clone())
    }

    /// Inserts payloads into the payload store for the ordered block
    fn insert_payloads_for_ordered_block(
        block_payload_store: &mut BlockPayloadStore,
        ordered_block: &OrderedBlock,
    ) {
        for block in ordered_block.blocks() {
            let block_payload =
                BlockPayload::new(block.block_info(), BlockTransactionPayload::empty());
            block_payload_store.insert_block_payload(block_payload, true);
        }
    }

    /// Verifies that the pending block store contains the expected blocks
    fn verify_pending_blocks(
        pending_block_store: Arc<Mutex<PendingBlockStore>>,
        num_expected_blocks: usize,
        pending_blocks: &Vec<OrderedBlock>,
    ) {
        // Check the number of pending blocks
        assert_eq!(
            pending_block_store.lock().blocks_without_payloads.len(),
            num_expected_blocks
        );

        // Check the number of pending blocks by hash
        assert_eq!(
            pending_block_store
                .lock()
                .blocks_without_payloads_by_hash
                .len(),
            num_expected_blocks
        );

        // Check that all pending blocks are in the stores
        for pending_block in pending_blocks {
            // Lock the pending block store
            let pending_block_store = pending_block_store.lock();

            // Get the pending block in the store
            let first_block = pending_block.first_block();
            let block_in_store = pending_block_store
                .blocks_without_payloads
                .get(&(first_block.epoch(), first_block.round()))
                .unwrap();

            // Verify that the pending block is in the store
            assert_eq!(block_in_store.ordered_block(), pending_block);

            // Get the pending block in the store by hash
            let first_block_hash = first_block.id();
            let block_in_store = pending_block_store
                .blocks_without_payloads_by_hash
                .get(&first_block_hash)
                .unwrap();

            // Verify the pending block is in the store by hash
            assert_eq!(block_in_store.ordered_block(), pending_block);
        }
    }
}
