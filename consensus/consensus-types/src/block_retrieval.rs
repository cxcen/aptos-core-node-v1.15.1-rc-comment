// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::block::Block;
use anyhow::ensure;
use aptos_crypto::hash::HashValue;
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::validator_verifier::ValidatorVerifier;
use serde::{Deserialize, Serialize};
use std::fmt;

pub const NUM_RETRIES: usize = 5;
pub const NUM_PEERS_PER_RETRY: usize = 3;
pub const RETRY_INTERVAL_MSEC: u64 = 500;
pub const RPC_TIMEOUT_MSEC: u64 = 5000;

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum BlockRetrievalRequest {
    V1(BlockRetrievalRequestV1),
    V2(BlockRetrievalRequestV2),
}

impl BlockRetrievalRequest {
    pub fn new_with_target_round(block_id: HashValue, num_blocks: u64, target_round: u64) -> Self {
        Self::V2(BlockRetrievalRequestV2 {
            block_id,
            num_blocks,
            target_round,
        })
    }

    pub fn block_id(&self) -> HashValue {
        match self {
            BlockRetrievalRequest::V1(req) => req.block_id,
            BlockRetrievalRequest::V2(req) => req.block_id,
        }
    }

    pub fn num_blocks(&self) -> u64 {
        match self {
            BlockRetrievalRequest::V1(req) => req.num_blocks,
            BlockRetrievalRequest::V2(req) => req.num_blocks,
        }
    }
}

/// 从指定 block id 开始，通过 RPC 拉取给定长度的区块链片段。
/// TODO @bchocho @hariria: 全网升级到枚举版 `BlockRetrievalRequest` 后更新该兼容说明。
///
/// 兼容说明：
/// 1. 旧的 [`BlockRetrievalRequest`](BlockRetrievalRequest) struct 已改名为
///    [`BlockRetrievalRequestV1`](BlockRetrievalRequestV1)，并进入 deprecated 状态。
/// 2. 新增 [`BlockRetrievalRequest`](BlockRetrievalRequest) enum 来替代旧 struct。
///
/// 该 enum 在下一版本引入后，后续调用方应使用 [`BlockRetrievalRequest`](BlockRetrievalRequest)。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlockRetrievalRequestV1 {
    block_id: HashValue,
    num_blocks: u64,
    target_block_id: Option<HashValue>,
}

impl BlockRetrievalRequestV1 {
    pub fn new(block_id: HashValue, num_blocks: u64) -> Self {
        Self {
            block_id,
            num_blocks,
            target_block_id: None,
        }
    }

    pub fn new_with_target_block_id(
        block_id: HashValue,
        num_blocks: u64,
        target_block_id: HashValue,
    ) -> Self {
        Self {
            block_id,
            num_blocks,
            target_block_id: Some(target_block_id),
        }
    }

    pub fn block_id(&self) -> HashValue {
        self.block_id
    }

    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    pub fn target_block_id(&self) -> Option<HashValue> {
        self.target_block_id
    }

    pub fn match_target_id(&self, hash_value: HashValue) -> bool {
        self.target_block_id == Some(hash_value)
    }
}

impl fmt::Display for BlockRetrievalRequestV1 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "[BlockRetrievalRequestV1 starting from id {} with {} blocks]",
            self.block_id, self.num_blocks
        )
    }
}

/// 从指定 block id 开始，通过 RPC 拉取给定长度的区块链片段。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlockRetrievalRequestV2 {
    block_id: HashValue,
    num_blocks: u64,
    target_round: u64,
}

impl BlockRetrievalRequestV2 {
    pub fn new(block_id: HashValue, num_blocks: u64, target_round: u64) -> Self {
        BlockRetrievalRequestV2 {
            block_id,
            num_blocks,
            target_round,
        }
    }

    pub fn new_with_target_round(block_id: HashValue, num_blocks: u64, target_round: u64) -> Self {
        BlockRetrievalRequestV2 {
            block_id,
            num_blocks,
            target_round,
        }
    }

    pub fn block_id(&self) -> HashValue {
        self.block_id
    }

    pub fn num_blocks(&self) -> u64 {
        self.num_blocks
    }

    pub fn target_round(&self) -> u64 {
        self.target_round
    }

    /// 判断区块是否为目标 round 的窗口起点。
    /// 起点要么正好位于目标 round，要么自身 round 更高且父区块 round 低于目标 round。
    pub fn is_window_start_block(&self, block: &Block) -> bool {
        block.round() == self.target_round()
            || (block.round() > self.target_round()
                && block.quorum_cert().certified_block().round() < self.target_round())
    }
}

impl fmt::Display for BlockRetrievalRequestV2 {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "[BlockRetrievalRequestV2 starting from id {} with {} blocks]",
            self.block_id, self.num_blocks
        )
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum BlockRetrievalStatus {
    // 请求被完整满足。
    Succeeded,
    // 找不到 `block_id` 对应的区块。
    IdNotFound,
    // 找到部分区块，但数量不足。
    NotEnoughBlocks,
    // 成功找到目标区块或目标窗口。
    SucceededWithTarget,
}

/// 区块拉取响应，包含返回的区块列表和状态码。
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct BlockRetrievalResponse {
    status: BlockRetrievalStatus,
    blocks: Vec<Block>,
}

impl BlockRetrievalResponse {
    pub fn new(status: BlockRetrievalStatus, blocks: Vec<Block>) -> Self {
        Self { status, blocks }
    }

    pub fn status(&self) -> BlockRetrievalStatus {
        self.status.clone()
    }

    pub fn blocks(&self) -> &Vec<Block> {
        &self.blocks
    }

    pub fn verify_inner(&self, retrieval_request: &BlockRetrievalRequest) -> anyhow::Result<()> {
        match &retrieval_request {
            BlockRetrievalRequest::V1(retrieval_request) => {
                ensure!(
                    self.status != BlockRetrievalStatus::Succeeded
                        || self.blocks.len() as u64 == retrieval_request.num_blocks(),
                    "not enough blocks returned, expect {}, get {}",
                    retrieval_request.num_blocks(),
                    self.blocks.len(),
                );
                ensure!(
                    self.status == BlockRetrievalStatus::SucceededWithTarget
                        || !self
                            .blocks
                            .iter()
                            .any(|block| retrieval_request.match_target_id(block.id())),
                    "target was found, but response is not marked as SucceededWithTarget",
                );
                ensure!(
                    self.status != BlockRetrievalStatus::SucceededWithTarget
                        || self
                            .blocks
                            .last()
                            .is_some_and(|block| retrieval_request.match_target_id(block.id())),
                    "target not found in blocks returned, expect {:?}",
                    retrieval_request.target_block_id(),
                );
            },
            BlockRetrievalRequest::V2(retrieval_request) => {
                ensure!(
                    self.status != BlockRetrievalStatus::Succeeded
                        || self.blocks.len() as u64 == retrieval_request.num_blocks(),
                    "not enough blocks returned, expect {}, get {}",
                    retrieval_request.num_blocks(),
                    self.blocks.len(),
                );
                ensure!(
                    self.status == BlockRetrievalStatus::SucceededWithTarget
                        || !self.blocks.last().is_some_and(|block| {
                            block.round() < retrieval_request.target_round()
                                || retrieval_request.is_window_start_block(block)
                        }),
                    "smaller than target round or window start block was found, but response is not marked as SucceededWithTarget",
                );
                ensure!(
                    self.status != BlockRetrievalStatus::SucceededWithTarget
                        || self
                            .blocks
                            .last()
                            .is_some_and(|block| retrieval_request.is_window_start_block(block)),
                    "target not found in blocks returned, expect {},",
                    retrieval_request.target_round(),
                );
            },
        }

        Ok(())
    }

    pub fn verify(
        &self,
        retrieval_request: BlockRetrievalRequest,
        sig_verifier: &ValidatorVerifier,
    ) -> anyhow::Result<()> {
        self.verify_inner(&retrieval_request)?;

        self.blocks
            .iter()
            .try_fold(retrieval_request.block_id(), |expected_id, block| {
                ensure!(
                    block.id() == expected_id,
                    "blocks doesn't form a chain: expect {}, get {}",
                    expected_id,
                    block.id()
                );
                block.validate_signature(sig_verifier)?;
                block.verify_well_formed()?;
                Ok(block.parent_id())
            })
            .map(|_| ())
    }
}

impl fmt::Display for BlockRetrievalResponse {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match self.status() {
            BlockRetrievalStatus::Succeeded | BlockRetrievalStatus::SucceededWithTarget => {
                write!(
                    f,
                    "[BlockRetrievalResponse: status: {:?}, num_blocks: {}, block_ids: ",
                    self.status(),
                    self.blocks().len(),
                )?;

                f.debug_list()
                    .entries(self.blocks.iter().map(|b| b.id().short_str()))
                    .finish()?;

                write!(f, "]")
            },
            _ => write!(f, "[BlockRetrievalResponse: status: {:?}]", self.status()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        BlockRetrievalRequest, BlockRetrievalRequestV1, BlockRetrievalResponse,
        BlockRetrievalStatus,
    };
    use crate::block::{block_test_utils::certificate_for_genesis, Block};
    use aptos_crypto::hash::HashValue;
    use aptos_types::validator_verifier::ValidatorVerifier;

    #[test]
    fn verify_rejects_chain_mismatch_before_block_validation() {
        let malformed_nil_block = Block::new_nil(u64::MAX, certificate_for_genesis(), vec![]);
        let retrieval_request =
            BlockRetrievalRequest::V1(BlockRetrievalRequestV1::new(HashValue::random(), 1));
        let response =
            BlockRetrievalResponse::new(BlockRetrievalStatus::Succeeded, vec![malformed_nil_block]);
        let verifier = ValidatorVerifier::new(vec![]);

        let err = response.verify(retrieval_request, &verifier).unwrap_err();
        let err_string = err.to_string();
        assert!(
            err_string.contains("blocks doesn't form a chain"),
            "{err_string}"
        );
        assert!(!err_string.contains("Block round overflow"), "{err_string}");
    }
}
