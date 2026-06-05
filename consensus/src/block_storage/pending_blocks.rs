// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_storage::block_store::sync_manager::TargetBlockRetrieval,
    counters::BLOCK_RETRIEVAL_LOCAL_FULFILL_COUNT,
};
use aptos_consensus_types::{block::Block, common::Round, opt_block_data::OptBlockData};
use aptos_crypto::HashValue;
use aptos_logger::{debug, info, warn};
use aptos_short_hex_str::AsShortHexStr;
use futures_channel::oneshot;
use std::collections::{BTreeMap, HashMap};

/// RoundManager 处理前的本地入站块缓冲。
///
/// 网络消息可能乱序到达：proposal 先进入 pending buffer，后续 sync manager
/// 或 block retriever 请求同一个块时，可以直接从本地补洞，避免向远端重复拉取。
/// 该结构只保存尚未进入 BlockStore 所有权边界的块，不负责持久化或投票安全检查。
pub struct PendingBlocks {
    blocks_by_hash: HashMap<HashValue, Block>,
    blocks_by_round: BTreeMap<Round, Block>,
    opt_blocks_by_round: BTreeMap<Round, OptBlockData>,
    pending_request: Option<(TargetBlockRetrieval, oneshot::Sender<Block>)>,
}

impl PendingBlocks {
    pub fn new() -> Self {
        Self {
            blocks_by_hash: HashMap::new(),
            blocks_by_round: BTreeMap::new(),
            opt_blocks_by_round: BTreeMap::new(),
            pending_request: None,
        }
    }

    pub fn insert_block(&mut self, block: Block) {
        debug!("Pending block inserted: {}", block.id());
        self.blocks_by_hash.insert(block.id(), block.clone());
        self.blocks_by_round.insert(block.round(), block.clone());
        if let Some((target_block_retrieval_payload, tx)) = self.pending_request.take() {
            let is_fulfilled = match target_block_retrieval_payload {
                TargetBlockRetrieval::TargetBlockId(target_block_id) => {
                    target_block_id == block.id()
                },
                TargetBlockRetrieval::TargetRound(target_round) => target_round == block.round(),
            };

            if is_fulfilled {
                info!(
                    "FulFill block request from incoming block: {}",
                    target_block_retrieval_payload
                );
                BLOCK_RETRIEVAL_LOCAL_FULFILL_COUNT.inc();
                tx.send(block).ok();
            } else {
                self.pending_request = Some((target_block_retrieval_payload, tx));
            }
        }
    }

    pub fn insert_opt_block(&mut self, opt_block_data: OptBlockData) {
        debug!(
            "Pending opt block inserted: ({}, {})",
            opt_block_data.author().short_str(),
            opt_block_data.round()
        );
        self.opt_blocks_by_round
            .insert(opt_block_data.round(), opt_block_data.clone());

        let Some(parent_opt_block) = self
            .opt_blocks_by_round
            .remove(&opt_block_data.parent().round())
        else {
            return;
        };

        if parent_opt_block.parent_id() == opt_block_data.grandparent_qc().certified_block().id() {
            let block =
                Block::new_from_opt(parent_opt_block, opt_block_data.grandparent_qc().clone());
            self.insert_block(block);
        } else {
            warn!(
                "Pending Opt Block entry in cache doesn't match QC: {} != {}",
                parent_opt_block, opt_block_data
            );
        }
    }

    pub fn insert_request(
        &mut self,
        target_block_retrieval_payload: TargetBlockRetrieval,
        tx: oneshot::Sender<Block>,
    ) {
        match target_block_retrieval_payload {
            TargetBlockRetrieval::TargetBlockId(target_block_id) => {
                if let Some(block) = self.blocks_by_hash.get(&target_block_id) {
                    info!(
                        "FulFill block request from existing buffer: {}",
                        target_block_id
                    );
                    BLOCK_RETRIEVAL_LOCAL_FULFILL_COUNT.inc();
                    tx.send(block.clone()).ok();
                } else {
                    info!("Insert block request for: {}", target_block_id);
                    self.pending_request = Some((target_block_retrieval_payload, tx));
                }
            },
            TargetBlockRetrieval::TargetRound(target_round) => {
                if let Some(block) = self.blocks_by_round.get(&target_round) {
                    info!(
                        "Fulfill block request from existing buffer: {}",
                        target_round
                    );
                    BLOCK_RETRIEVAL_LOCAL_FULFILL_COUNT.inc();
                    tx.send(block.clone()).ok();
                } else {
                    info!("Insert block request for: {}", target_round);
                    self.pending_request = Some((target_block_retrieval_payload, tx));
                }
            },
        }
    }

    /// 检查指定 round 是否已有尚未转换为普通 block 的 optimistic block。
    pub fn has_opt_block_at_round(&self, round: Round) -> bool {
        self.opt_blocks_by_round.contains_key(&round)
    }

    /// 检查指定 round 是否已有普通 block 在本地缓冲中等待处理。
    pub fn has_regular_block_at_round(&self, round: Round) -> bool {
        self.blocks_by_round.contains_key(&round)
    }

    pub fn gc(&mut self, round: Round) {
        let mut to_remove = vec![];
        for (r, _) in self.blocks_by_round.range(..=round) {
            to_remove.push(*r);
        }
        for r in to_remove {
            self.opt_blocks_by_round.remove(&r);
            if let Some(block) = self.blocks_by_round.remove(&r) {
                self.blocks_by_hash.remove(&block.id());
            }
        }
    }
}
