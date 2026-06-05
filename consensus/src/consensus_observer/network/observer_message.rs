// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::consensus_observer::common::error::Error;
use anyhow::bail;
use aptos_consensus_types::{
    block::Block,
    common::{BatchPayload, Payload},
    payload::{InlineBatches, OptQuorumStorePayload},
    pipelined_block::PipelinedBlock,
    proof_of_store::{BatchInfo, BatchInfoExt, ProofCache, ProofOfStore, TBatchInfo},
};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_types::{
    block_info::{BlockInfo, Round},
    epoch_change::Verifier,
    epoch_state::EpochState,
    ledger_info::LedgerInfoWithSignatures,
    randomness::Randomness,
    secret_sharing::SecretSharedKey,
    transaction::SignedTransaction,
};
use rayon::{
    iter::{IntoParallelRefIterator, ParallelIterator},
    prelude::*,
};
use serde::{Deserialize, Serialize};
use std::{
    fmt::{Display, Formatter},
    sync::Arc,
    vec::IntoIter,
};

/// consensus publisher 和 observer 之间传输的顶层消息。
///
/// `Request/Response` 走 RPC，用于订阅握手；`DirectSend` 走单向推送，用于 ordered
/// block、commit decision 和 payload。observer 必须把所有网络输入都当作未信任
/// 数据，后续按 proof、payload digest 和订阅来源逐层验证。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum ConsensusObserverMessage {
    Request(ConsensusObserverRequest),
    Response(ConsensusObserverResponse),
    DirectSend(ConsensusObserverDirectSend),
}

impl ConsensusObserverMessage {
    /// 使用给定 blocks 和 ordered proof 构造 ordered block 推送消息。
    ///
    /// `use_v2` 为 true 时使用携带 `secret_shared_key` 的 V2 wire format，使 observer
    /// 的解密输入可以和 validator consensus pipeline 保持一致。
    pub fn new_ordered_block_message(
        blocks: Vec<Arc<PipelinedBlock>>,
        ordered_proof: LedgerInfoWithSignatures,
        use_v2: bool,
    ) -> ConsensusObserverDirectSend {
        if use_v2 {
            let ordered_block_v2 = OrderedBlockV2::new(blocks, ordered_proof);
            ConsensusObserverDirectSend::OrderedBlockV2(ordered_block_v2)
        } else {
            let ordered_block = OrderedBlock::new(blocks, ordered_proof);
            ConsensusObserverDirectSend::OrderedBlock(ordered_block)
        }
    }

    /// 使用 commit proof 构造 commit decision 推送消息。
    pub fn new_commit_decision_message(
        commit_proof: LedgerInfoWithSignatures,
    ) -> ConsensusObserverDirectSend {
        let commit_decision = CommitDecision::new(commit_proof);
        ConsensusObserverDirectSend::CommitDecision(commit_decision)
    }

    /// 使用 block info 和交易 payload 构造 block payload 推送消息。
    pub fn new_block_payload_message(
        block: BlockInfo,
        transaction_payload: BlockTransactionPayload,
    ) -> ConsensusObserverDirectSend {
        let block_payload = BlockPayload::new(block, transaction_payload);
        ConsensusObserverDirectSend::BlockPayload(block_payload)
    }
}

impl Display for ConsensusObserverMessage {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ConsensusObserverMessage::Request(request) => {
                write!(f, "ConsensusObserverRequest: {}", request)
            },
            ConsensusObserverMessage::Response(response) => {
                write!(f, "ConsensusObserverResponse: {}", response)
            },
            ConsensusObserverMessage::DirectSend(direct_send) => {
                write!(f, "ConsensusObserverDirectSend: {}", direct_send)
            },
        }
    }
}

/// observer 通过 RPC 发给 publisher 的订阅请求类型。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ConsensusObserverRequest {
    Subscribe,
    Unsubscribe,
}

impl ConsensusObserverRequest {
    /// 返回用于日志和指标的请求标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            ConsensusObserverRequest::Subscribe => "subscribe",
            ConsensusObserverRequest::Unsubscribe => "unsubscribe",
        }
    }
}

impl Display for ConsensusObserverRequest {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_label())
    }
}

/// publisher 对订阅 RPC 返回的响应类型。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum ConsensusObserverResponse {
    SubscribeAck,
    UnsubscribeAck,
}

impl ConsensusObserverResponse {
    /// 返回用于日志和指标的响应标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            ConsensusObserverResponse::SubscribeAck => "subscribe_ack",
            ConsensusObserverResponse::UnsubscribeAck => "unsubscribe_ack",
        }
    }
}

impl Display for ConsensusObserverResponse {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.get_label())
    }
}

/// publisher 通过 direct send 推给 observer 的共识数据类型。
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub enum ConsensusObserverDirectSend {
    OrderedBlock(OrderedBlock),
    CommitDecision(CommitDecision),
    BlockPayload(BlockPayload),
    OrderedBlockWithWindow(OrderedBlockWithWindow),
    OrderedBlockV2(OrderedBlockV2),
}

impl ConsensusObserverDirectSend {
    /// 返回用于日志和指标的 direct send 标签。
    pub fn get_label(&self) -> &'static str {
        match self {
            ConsensusObserverDirectSend::OrderedBlock(_) => "ordered_block",
            ConsensusObserverDirectSend::CommitDecision(_) => "commit_decision",
            ConsensusObserverDirectSend::BlockPayload(_) => "block_payload",
            ConsensusObserverDirectSend::OrderedBlockWithWindow(_) => "ordered_block_with_window",
            ConsensusObserverDirectSend::OrderedBlockV2(_) => "ordered_block_v2",
        }
    }
}

impl Display for ConsensusObserverDirectSend {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        match self {
            ConsensusObserverDirectSend::OrderedBlock(ordered_block) => {
                write!(f, "OrderedBlock: {}", ordered_block.proof_block_info())
            },
            ConsensusObserverDirectSend::CommitDecision(commit_decision) => {
                write!(f, "CommitDecision: {}", commit_decision.proof_block_info())
            },
            ConsensusObserverDirectSend::BlockPayload(block_payload) => {
                write!(
                    f,
                    "BlockPayload: {}. Number of transactions: {}, limit: {:?}, proofs: {:?}",
                    block_payload.block,
                    block_payload.transaction_payload.transactions().len(),
                    block_payload.transaction_payload.transaction_limit(),
                    block_payload.transaction_payload.payload_proofs(),
                )
            },
            ConsensusObserverDirectSend::OrderedBlockWithWindow(ordered_block_with_window) => {
                write!(
                    f,
                    "OrderedBlockWithWindow: {}",
                    ordered_block_with_window.ordered_block.proof_block_info(),
                )
            },
            ConsensusObserverDirectSend::OrderedBlockV2(ordered_block_v2) => {
                write!(
                    f,
                    "OrderedBlockV2: {}",
                    ordered_block_v2.ordered_proof.commit_info(),
                )
            },
        }
    }
}

/// 已排序 block 及其排序证明。
///
/// 该消息来自 publisher 网络路径，不等同于本地 validator consensus 已接受的 block。
/// observer 在使用前必须验证 block 链接关系和 `ordered_proof` 签名。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OrderedBlock {
    blocks: Vec<Arc<PipelinedBlock>>,
    ordered_proof: LedgerInfoWithSignatures,
}

impl OrderedBlock {
    pub fn new(blocks: Vec<Arc<PipelinedBlock>>, ordered_proof: LedgerInfoWithSignatures) -> Self {
        Self {
            blocks,
            ordered_proof,
        }
    }

    /// 返回 ordered blocks 的引用。
    pub fn blocks(&self) -> &Vec<Arc<PipelinedBlock>> {
        &self.blocks
    }

    /// 返回第一个 ordered block 的 `Arc` 克隆。
    pub fn first_block(&self) -> Arc<PipelinedBlock> {
        self.blocks
            .first()
            .cloned()
            .expect("At least one block is expected!")
    }

    /// 返回最后一个 ordered block 的 `Arc` 克隆。
    pub fn last_block(&self) -> Arc<PipelinedBlock> {
        self.blocks
            .last()
            .cloned()
            .expect("At least one block is expected!")
    }

    /// 返回排序证明的引用。
    pub fn ordered_proof(&self) -> &LedgerInfoWithSignatures {
        &self.ordered_proof
    }

    /// 返回排序证明中的 commit block info。
    pub fn proof_block_info(&self) -> &BlockInfo {
        self.ordered_proof.commit_info()
    }

    /// 校验 ordered blocks 自身结构，数据无效时返回错误。
    ///
    /// 注意：这里不校验 `ordered_proof` 签名，只检查非空、最后一个 block ID 和 proof
    /// commit ID 一致，以及 block 之间 parent 链接连续。
    pub fn verify_ordered_blocks(&self) -> Result<(), Error> {
        // ordered block 不能为空，否则无法建立 proof 和执行窗口的锚点。
        if self.blocks.is_empty() {
            return Err(Error::InvalidMessageError(
                "Received empty ordered block!".to_string(),
            ));
        }

        // 最后一个 block 必须正好是 ordered proof 指向的 block。
        if self.last_block().id() != self.proof_block_info().id() {
            return Err(Error::InvalidMessageError(
                format!(
                    "Last ordered block ID does not match the ordered proof ID! Number of blocks: {:?}, Last ordered block ID: {:?}, Ordered proof ID: {:?}",
                    self.blocks.len(),
                    self.last_block().id(),
                    self.proof_block_info().id()
                )
            ));
        }

        // 从尾到头校验 parent 链，保证消息中的 block 序列是一条连续分支。
        let mut expected_parent_id = None;
        for block in self.blocks.iter().rev() {
            if let Some(expected_parent_id) = expected_parent_id {
                if block.id() != expected_parent_id {
                    return Err(Error::InvalidMessageError(
                        format!(
                            "Block parent ID does not match the expected parent ID! Block ID: {:?}, Expected parent ID: {:?}",
                            block.id(),
                            expected_parent_id
                        )
                    ));
                }
            }

            expected_parent_id = Some(block.parent_id());
        }

        Ok(())
    }

    /// 使用当前 epoch verifier 校验 ordered proof，签名无效时返回错误。
    pub fn verify_ordered_proof(&self, epoch_state: &EpochState) -> Result<(), Error> {
        epoch_state.verify(&self.ordered_proof).map_err(|error| {
            Error::InvalidMessageError(format!(
                "Failed to verify ordered proof ledger info: {:?}, Error: {:?}",
                self.proof_block_info(),
                error
            ))
        })
    }
}

/// 携带 execution pool window 的 ordered block 消息。
///
/// window 描述 observer 执行该 ordered block 时需要参考的父 block 集合，用来和
/// validator consensus 路径中的 execution pool 依赖边界对齐。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct OrderedBlockWithWindow {
    ordered_block: OrderedBlock,
    execution_pool_window: ExecutionPoolWindow,
}

impl OrderedBlockWithWindow {
    pub fn new(ordered_block: OrderedBlock, execution_pool_window: ExecutionPoolWindow) -> Self {
        Self {
            ordered_block,
            execution_pool_window,
        }
    }

    /// 返回 execution pool window 的引用。
    pub fn execution_pool_window(&self) -> &ExecutionPoolWindow {
        &self.execution_pool_window
    }

    /// 消费消息并拆出 ordered block 与 execution pool window。
    pub fn into_parts(self) -> (OrderedBlock, ExecutionPoolWindow) {
        (self.ordered_block, self.execution_pool_window)
    }

    /// 返回内部 ordered block 的引用。
    pub fn ordered_block(&self) -> &OrderedBlock {
        &self.ordered_block
    }
}

/// ordered block 的 execution pool window 信息。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ExecutionPoolWindow {
    // TODO: 明确 execution pool window 实际需要携带哪些信息。
    block_ids: Vec<HashValue>, // 按时间顺序排列的父 block hash 列表。
}

impl ExecutionPoolWindow {
    pub fn new(block_ids: Vec<HashValue>) -> Self {
        Self { block_ids }
    }

    /// 返回 window 中的 block ID 列表。
    pub fn block_ids(&self) -> &Vec<HashValue> {
        &self.block_ids
    }

    /// 校验 execution pool window 内容，数据无效时返回错误。
    pub fn verify_window_contents(&self, _expected_window_size: u64) -> Result<(), Error> {
        Ok(()) // TODO: Implement this method!
    }
}

/// V2 序列化时使用的借用型 wire format，避免克隆 `PipelinedBlock` 字段。
#[derive(Serialize)]
struct PipelinedBlockV2Ref<'a> {
    block: &'a Block,
    randomness: Option<&'a Randomness>,
    secret_shared_key: Option<&'a SecretSharedKey>,
    decrypted_txns: Vec<SignedTransaction>,
}

/// V2 反序列化时使用的 owned wire format。
#[derive(Deserialize)]
struct PipelinedBlockV2Owned {
    block: Block,
    randomness: Option<Randomness>,
    secret_shared_key: Option<SecretSharedKey>,
    decrypted_txns: Vec<SignedTransaction>,
}

impl PipelinedBlockV2Owned {
    fn into_pipelined_block(self) -> Arc<PipelinedBlock> {
        let block = PipelinedBlock::new(
            self.block,
            Vec::new(),
            aptos_executor_types::state_compute_result::StateComputeResult::new_dummy(),
        );
        if let Some(r) = self.randomness {
            block.set_randomness(r);
        }
        if let Some(key) = self.secret_shared_key {
            block.set_decryption_key(key);
        }
        // decrypted_txns 独立于 secret_shared_key：validator pipeline 可能在未设置解密
        // key 时产生 FailedDecryption 变体（TrustedSetupExhausted、EpochEndRetry、
        // BatchLimitReached、DecryptionKeyUnavailable 等）。这里不能丢弃这些交易，
        // 否则 observer 的 prepare 输入会偏离 validator，进而改变 executed-txn count
        // 和 block_approx_output_size。
        block.set_decrypted_txns(self.decrypted_txns);
        Arc::new(block)
    }
}

/// V2 ordered block 在 wire 上携带包含 `secret_shared_key` 的 `PipelinedBlock`。
///
/// 自定义 Serialize/Deserialize 让发送侧序列化时借用字段、接收侧反序列化时重新
/// 构造 owned block，避免 publisher 额外复制，同时保留 observer 执行所需的解密边界。
#[derive(Clone, Debug, PartialEq)]
pub struct OrderedBlockV2 {
    blocks: Vec<Arc<PipelinedBlock>>,
    ordered_proof: LedgerInfoWithSignatures,
}

impl OrderedBlockV2 {
    pub fn new(blocks: Vec<Arc<PipelinedBlock>>, ordered_proof: LedgerInfoWithSignatures) -> Self {
        Self {
            blocks,
            ordered_proof,
        }
    }

    /// 将 V2 ordered block 转为 V1 `OrderedBlock` 结构。
    pub fn into_ordered_block(self) -> OrderedBlock {
        OrderedBlock::new(self.blocks, self.ordered_proof)
    }
}

impl Serialize for OrderedBlockV2 {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        #[derive(Serialize)]
        struct Wire<'a> {
            blocks: Vec<PipelinedBlockV2Ref<'a>>,
            ordered_proof: &'a LedgerInfoWithSignatures,
        }

        let wire = Wire {
            blocks: self
                .blocks
                .iter()
                .map(|pb| PipelinedBlockV2Ref {
                    block: pb.block(),
                    randomness: pb.randomness(),
                    secret_shared_key: pb.secret_shared_key(),
                    decrypted_txns: pb.decrypted_txns().unwrap_or_default(),
                })
                .collect(),
            ordered_proof: &self.ordered_proof,
        };
        wire.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for OrderedBlockV2 {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        #[derive(Deserialize)]
        struct Wire {
            blocks: Vec<PipelinedBlockV2Owned>,
            ordered_proof: LedgerInfoWithSignatures,
        }

        let wire = Wire::deserialize(deserializer)?;
        Ok(Self {
            blocks: wire
                .blocks
                .into_iter()
                .map(|w| w.into_pipelined_block())
                .collect(),
            ordered_proof: wire.ordered_proof,
        })
    }
}

/// commit decision 消息，携带 commit proof。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct CommitDecision {
    commit_proof: LedgerInfoWithSignatures,
}

impl CommitDecision {
    pub fn new(commit_proof: LedgerInfoWithSignatures) -> Self {
        Self { commit_proof }
    }

    /// 返回 commit proof 的引用。
    pub fn commit_proof(&self) -> &LedgerInfoWithSignatures {
        &self.commit_proof
    }

    /// 返回 commit proof 所属 epoch。
    pub fn epoch(&self) -> u64 {
        self.commit_proof.ledger_info().epoch()
    }

    /// 返回 commit proof 中的 block info。
    pub fn proof_block_info(&self) -> &BlockInfo {
        self.commit_proof.commit_info()
    }

    /// 返回 commit proof 所属 round。
    pub fn round(&self) -> Round {
        self.commit_proof.ledger_info().round()
    }

    /// 使用当前 epoch verifier 校验 commit proof，签名无效时返回错误。
    pub fn verify_commit_proof(&self, epoch_state: &EpochState) -> Result<(), Error> {
        epoch_state.verify(&self.commit_proof).map_err(|error| {
            Error::InvalidMessageError(format!(
                "Failed to verify commit proof ledger info: {:?}, Error: {:?}",
                self.proof_block_info(),
                error
            ))
        })
    }
}

/// 单个 block 的交易列表及对应 ProofOfStore。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PayloadWithProof<T: TBatchInfo> {
    transactions: Vec<SignedTransaction>,
    proofs: Vec<ProofOfStore<T>>,
}

impl<T: TBatchInfo> PayloadWithProof<T> {
    pub fn new(transactions: Vec<SignedTransaction>, proofs: Vec<ProofOfStore<T>>) -> Self {
        Self {
            transactions,
            proofs,
        }
    }

    #[cfg(test)]
    /// 返回空 payload 与 proof（仅测试使用）。
    pub fn empty() -> Self {
        Self {
            transactions: vec![],
            proofs: vec![],
        }
    }
}

/// 携带交易数上限的 block 交易列表及 ProofOfStore。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PayloadWithProofAndLimit<T: TBatchInfo> {
    payload_with_proof: PayloadWithProof<T>,
    transaction_limit: Option<u64>,
}

impl<T: TBatchInfo> PayloadWithProofAndLimit<T> {
    pub fn new(payload_with_proof: PayloadWithProof<T>, limit: Option<u64>) -> Self {
        Self {
            payload_with_proof,
            transaction_limit: limit,
        }
    }

    #[cfg(test)]
    /// 返回空 payload、proof 和 limit（仅测试使用）。
    pub fn empty() -> Self {
        Self {
            payload_with_proof: PayloadWithProof::empty(),
            transaction_limit: None,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum TransactionsWithProof<T: TBatchInfo> {
    TransactionsWithProofAndLimits(TransactionsWithProofAndLimits<T>),
}

impl<T: TBatchInfo> TransactionsWithProof<T> {
    pub fn transactions(&self) -> Vec<SignedTransaction> {
        match self {
            TransactionsWithProof::TransactionsWithProofAndLimits(payload) => {
                payload.payload_with_proof.transactions.clone()
            },
        }
    }

    pub fn proofs(&self) -> Vec<ProofOfStore<T>> {
        match self {
            TransactionsWithProof::TransactionsWithProofAndLimits(payload) => {
                payload.payload_with_proof.proofs.clone()
            },
        }
    }

    pub fn transaction_limit(&self) -> Option<u64> {
        match self {
            TransactionsWithProof::TransactionsWithProofAndLimits(payload) => {
                payload.transaction_limit
            },
        }
    }

    pub fn gas_limit(&self) -> Option<u64> {
        match self {
            TransactionsWithProof::TransactionsWithProofAndLimits(payload) => payload.gas_limit,
        }
    }
}

/// 携带交易数上限和 block gas 上限的 block 交易列表及 ProofOfStore。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TransactionsWithProofAndLimits<T: TBatchInfo> {
    payload_with_proof: PayloadWithProof<T>,
    transaction_limit: Option<u64>,
    gas_limit: Option<u64>,
}

impl<T: TBatchInfo> TransactionsWithProofAndLimits<T> {
    pub fn new(
        payload_with_proof: PayloadWithProof<T>,
        transaction_limit: Option<u64>,
        gas_limit: Option<u64>,
    ) -> Self {
        Self {
            payload_with_proof,
            transaction_limit,
            gas_limit,
        }
    }

    #[cfg(test)]
    /// 返回空 payload、proof 和 limit（仅测试使用）。
    pub fn empty() -> Self {
        Self {
            payload_with_proof: PayloadWithProof::empty(),
            transaction_limit: None,
            gas_limit: None,
        }
    }
}

/// observer wire format 中的 block 交易 payload。
///
/// 这里显式保留历史 QS 变体和 V1/V2 OptQS 变体，以便 observer 能验证 publisher
/// 发送的 payload 是否和 ordered block 内声明的 payload 完全一致。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub enum BlockTransactionPayload {
    // TODO: 废弃 InQuorumStore* 历史变体。
    DeprecatedInQuorumStore(PayloadWithProof<BatchInfo>),
    DeprecatedInQuorumStoreWithLimit(PayloadWithProofAndLimit<BatchInfo>),
    QuorumStoreInlineHybrid(PayloadWithProofAndLimit<BatchInfo>, Vec<BatchInfo>),
    OptQuorumStore(
        TransactionsWithProof<BatchInfo>,
        /* OptQS and Inline Batches */ Vec<BatchInfo>,
    ),
    QuorumStoreInlineHybridV2(TransactionsWithProof<BatchInfo>, Vec<BatchInfo>),
    OptQuorumStoreV2(TransactionsWithProof<BatchInfoExt>, Vec<BatchInfoExt>),
}

impl BlockTransactionPayload {
    /// 创建旧版 InQuorumStore transaction payload。
    pub fn new_in_quorum_store(
        transactions: Vec<SignedTransaction>,
        proofs: Vec<ProofOfStore<BatchInfo>>,
    ) -> Self {
        let payload_with_proof = PayloadWithProof::new(transactions, proofs);
        Self::DeprecatedInQuorumStore(payload_with_proof)
    }

    /// 创建旧版带交易数上限的 InQuorumStore transaction payload。
    pub fn new_in_quorum_store_with_limit(
        transactions: Vec<SignedTransaction>,
        proofs: Vec<ProofOfStore<BatchInfo>>,
        limit: Option<u64>,
    ) -> Self {
        let payload_with_proof = PayloadWithProof::new(transactions, proofs);
        let proof_with_limit = PayloadWithProofAndLimit::new(payload_with_proof, limit);
        Self::DeprecatedInQuorumStoreWithLimit(proof_with_limit)
    }

    /// 创建 QuorumStoreInlineHybrid transaction payload。
    pub fn new_quorum_store_inline_hybrid(
        transactions: Vec<SignedTransaction>,
        proofs: Vec<ProofOfStore<BatchInfo>>,
        transaction_limit: Option<u64>,
        gas_limit: Option<u64>,
        inline_batches: Vec<BatchInfo>,
        enable_payload_v2: bool,
    ) -> Self {
        let payload_with_proof = PayloadWithProof::new(transactions, proofs);
        if enable_payload_v2 {
            let proof_with_limits = TransactionsWithProof::TransactionsWithProofAndLimits(
                TransactionsWithProofAndLimits::new(
                    payload_with_proof,
                    transaction_limit,
                    gas_limit,
                ),
            );
            Self::QuorumStoreInlineHybridV2(proof_with_limits, inline_batches)
        } else {
            let proof_with_limit =
                PayloadWithProofAndLimit::new(payload_with_proof, transaction_limit);
            Self::QuorumStoreInlineHybrid(proof_with_limit, inline_batches)
        }
    }

    pub fn new_opt_quorum_store(
        transactions: Vec<SignedTransaction>,
        proofs: Vec<ProofOfStore<BatchInfo>>,
        transaction_limit: Option<u64>,
        gas_limit: Option<u64>,
        batch_infos: Vec<BatchInfo>,
    ) -> Self {
        let payload_with_proof = PayloadWithProof::new(transactions, proofs);
        let proof_with_limits = TransactionsWithProof::TransactionsWithProofAndLimits(
            TransactionsWithProofAndLimits::new(payload_with_proof, transaction_limit, gas_limit),
        );
        Self::OptQuorumStore(proof_with_limits, batch_infos)
    }

    pub fn new_opt_quorum_store_v2(
        transactions: Vec<SignedTransaction>,
        proofs: Vec<ProofOfStore<BatchInfoExt>>,
        transaction_limit: Option<u64>,
        gas_limit: Option<u64>,
        batch_infos: Vec<BatchInfoExt>,
    ) -> Self {
        let payload_with_proof = PayloadWithProof::new(transactions, proofs);
        let proof_with_limits = TransactionsWithProof::TransactionsWithProofAndLimits(
            TransactionsWithProofAndLimits::new(payload_with_proof, transaction_limit, gas_limit),
        );
        Self::OptQuorumStoreV2(proof_with_limits, batch_infos)
    }

    #[cfg(test)]
    /// 返回空 transaction payload（仅测试使用）。
    pub fn empty() -> Self {
        Self::QuorumStoreInlineHybrid(PayloadWithProofAndLimit::empty(), vec![])
    }

    /// 返回 V1 payload 中 inline batches 与 optimistic batches 的列表。
    pub fn optqs_and_inline_batches(&self) -> &[BatchInfo] {
        match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(_)
            | BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(_) => &[],
            BlockTransactionPayload::QuorumStoreInlineHybrid(_, inline_batches)
            | BlockTransactionPayload::QuorumStoreInlineHybridV2(_, inline_batches)
            | BlockTransactionPayload::OptQuorumStore(_, inline_batches) => inline_batches,
            BlockTransactionPayload::OptQuorumStoreV2(_, _) => unreachable!(),
        }
    }

    /// 返回 payload 的交易数上限。
    pub fn transaction_limit(&self) -> Option<u64> {
        match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(_) => None,
            BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(payload) => {
                payload.transaction_limit
            },
            BlockTransactionPayload::QuorumStoreInlineHybrid(payload, _) => {
                payload.transaction_limit
            },
            BlockTransactionPayload::QuorumStoreInlineHybridV2(payload, _)
            | BlockTransactionPayload::OptQuorumStore(payload, _) => payload.transaction_limit(),
            BlockTransactionPayload::OptQuorumStoreV2(payload, _) => payload.transaction_limit(),
        }
    }

    /// 返回 payload 的 block gas 上限。
    pub fn gas_limit(&self) -> Option<u64> {
        match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(_)
            | BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(_)
            | BlockTransactionPayload::QuorumStoreInlineHybrid(_, _) => None,
            BlockTransactionPayload::QuorumStoreInlineHybridV2(payload, _)
            | BlockTransactionPayload::OptQuorumStore(payload, _) => payload.gas_limit(),
            BlockTransactionPayload::OptQuorumStoreV2(payload, _) => payload.gas_limit(),
        }
    }

    /// 返回 V1 transaction payload 的 proofs。
    pub fn payload_proofs(&self) -> anyhow::Result<Vec<ProofOfStore<BatchInfo>>> {
        match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(payload) => Ok(payload.proofs.clone()),
            BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(payload) => {
                Ok(payload.payload_with_proof.proofs.clone())
            },
            BlockTransactionPayload::QuorumStoreInlineHybrid(payload, _) => {
                Ok(payload.payload_with_proof.proofs.clone())
            },
            BlockTransactionPayload::QuorumStoreInlineHybridV2(payload, _)
            | BlockTransactionPayload::OptQuorumStore(payload, _) => Ok(payload.proofs()),
            BlockTransactionPayload::OptQuorumStoreV2(_, _) => bail!("OptQSV2 not supported"),
        }
    }

    /// 返回 V2 transaction payload 的 proofs。
    pub fn payload_proofs_v2(&self) -> Vec<ProofOfStore<BatchInfoExt>> {
        match self {
            BlockTransactionPayload::OptQuorumStoreV2(payload, _) => payload.proofs(),
            _ => unreachable!(),
        }
    }

    /// 返回 payload 中的交易列表。
    pub fn transactions(&self) -> Vec<SignedTransaction> {
        match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(payload) => {
                payload.transactions.clone()
            },
            BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(payload) => {
                payload.payload_with_proof.transactions.clone()
            },
            BlockTransactionPayload::QuorumStoreInlineHybrid(payload, _) => {
                payload.payload_with_proof.transactions.clone()
            },
            BlockTransactionPayload::QuorumStoreInlineHybridV2(payload, _)
            | BlockTransactionPayload::OptQuorumStore(payload, _) => payload.transactions(),
            BlockTransactionPayload::OptQuorumStoreV2(payload, _) => payload.transactions(),
        }
    }

    /// 对照 ordered block 中声明的 payload 校验网络传入的 transaction payload。
    pub fn verify_against_ordered_payload(
        &self,
        ordered_block_payload: &Payload,
    ) -> Result<(), Error> {
        match ordered_block_payload {
            Payload::DirectMempool(_) => {
                return Err(Error::InvalidMessageError(
                    "Direct mempool payloads are not supported for consensus observer!".into(),
                ));
            },
            Payload::DeprecatedInQuorumStore(_)
            | Payload::DeprecatedInQuorumStoreWithLimit(_)
            | Payload::DeprecatedQuorumStoreInlineHybrid(..)
            | Payload::DeprecatedQuorumStoreInlineHybridV2(..) => {
                return Err(Error::InvalidMessageError(
                    "Deprecated payload variants are not supported!".into(),
                ));
            },
            Payload::OptQuorumStore(OptQuorumStorePayload::V1(p)) => {
                // 校验 requested block 中的 proof batches。
                self.verify_batches(p.proof_with_data())?;

                // 校验 OptQS batches 与 inline batches。
                self.verify_optqs_and_inline_batches(p.opt_batches(), p.inline_batches())?;

                // 校验交易数上限。
                self.verify_transaction_limit(p.max_txns_to_execute())?;
            },
            Payload::OptQuorumStore(OptQuorumStorePayload::V2(p)) => {
                // 校验 requested block 中的 proof batches。
                self.verify_batches_v2(p.proof_with_data())?;

                // 校验 OptQS batches 与 inline batches。
                self.verify_optqs_and_inline_batches_v2(p.opt_batches(), p.inline_batches())?;

                // 校验交易数上限。
                self.verify_transaction_limit(p.max_txns_to_execute())?;
            },
        }

        Ok(())
    }

    /// 对照期望 proof batches 校验 payload batches。
    fn verify_batches(&self, expected_proofs: &[ProofOfStore<BatchInfo>]) -> Result<(), Error> {
        // 取出网络 payload 中声明的 proof batches。
        let payload_proofs = self
            .payload_proofs()
            .expect("non-OptQSV2 batch is expected");
        let payload_batches: Vec<&BatchInfo> =
            payload_proofs.iter().map(|proof| proof.info()).collect();

        // 将 ordered block 里的期望 batches 与网络 payload 中的 batches 做精确比较。
        let expected_batches: Vec<&BatchInfo> =
            expected_proofs.iter().map(|proof| proof.info()).collect();
        if expected_batches != payload_batches {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed batch verification! Expected batches {:?}, but found {:?}!",
                expected_batches, payload_batches
            )));
        }

        Ok(())
    }

    /// 对照期望 inline batches 校验 payload 中的 inline batches。
    fn verify_inline_batches(
        &self,
        expected_inline_batches: &[(BatchInfo, Vec<SignedTransaction>)],
    ) -> Result<(), Error> {
        // 取出 ordered block 中声明的 inline batches。
        let expected_inline_batches: Vec<&BatchInfo> = expected_inline_batches
            .iter()
            .map(|(batch_info, _)| batch_info)
            .collect();

        // 取出网络 payload 中携带的 inline batches。
        let inline_batches: Vec<&BatchInfo> = match self {
            BlockTransactionPayload::QuorumStoreInlineHybrid(_, inline_batches)
            | BlockTransactionPayload::QuorumStoreInlineHybridV2(_, inline_batches) => {
                inline_batches.iter().collect()
            },
            _ => {
                return Err(Error::InvalidMessageError(
                    "Transaction payload does not contain inline batches!".to_string(),
                ))
            },
        };

        // 精确比较期望 inline batches 和 payload inline batches。
        if expected_inline_batches != inline_batches {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed inline batch verification! Expected inline batches {:?} but found {:?}",
                expected_inline_batches, inline_batches
            )));
        }

        Ok(())
    }

    fn verify_optqs_and_inline_batches(
        &self,
        expected_opt_batches: &Vec<BatchInfo>,
        expected_inline_batches: &InlineBatches<BatchInfo>,
    ) -> Result<(), Error> {
        let optqs_and_inline_batches: &Vec<BatchInfo> = match self {
            BlockTransactionPayload::OptQuorumStore(_, optqs_and_inline_batches) => {
                optqs_and_inline_batches
            },
            _ => {
                return Err(Error::InvalidMessageError(
                    "Transaction payload is not an OptQS Payload".to_string(),
                ))
            },
        };

        let expected_opt_and_inline_batches = expected_opt_batches.iter().chain(
            expected_inline_batches
                .iter()
                .map(|inline_batch| inline_batch.info()),
        );

        if !expected_opt_and_inline_batches.eq(optqs_and_inline_batches.iter()) {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed batch verification! Expected optimistic batches {:?}, inline batches {:?} but found {:?}",
                expected_opt_batches, expected_inline_batches, optqs_and_inline_batches
            )));
        }
        Ok(())
    }

    /// 对照期望 V2 proof batches 校验 payload batches。
    fn verify_batches_v2(
        &self,
        expected_proofs: &[ProofOfStore<BatchInfoExt>],
    ) -> Result<(), Error> {
        // 取出网络 payload 中声明的 V2 proof batches。
        let payload_proofs = self.payload_proofs_v2();
        let payload_batches: Vec<&BatchInfoExt> =
            payload_proofs.iter().map(|proof| proof.info()).collect();

        // 将 ordered block 里的期望 batches 与网络 payload 中的 batches 做精确比较。
        let expected_batches: Vec<&BatchInfoExt> =
            expected_proofs.iter().map(|proof| proof.info()).collect();
        if expected_batches != payload_batches {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed batch verification! Expected batches {:?}, but found {:?}!",
                expected_batches, payload_batches
            )));
        }

        Ok(())
    }

    fn verify_optqs_and_inline_batches_v2(
        &self,
        expected_opt_batches: &Vec<BatchInfoExt>,
        expected_inline_batches: &InlineBatches<BatchInfoExt>,
    ) -> Result<(), Error> {
        let optqs_and_inline_batches: &Vec<BatchInfoExt> = match self {
            BlockTransactionPayload::OptQuorumStoreV2(_, optqs_and_inline_batches) => {
                optqs_and_inline_batches
            },
            _ => {
                return Err(Error::InvalidMessageError(
                    "Transaction payload is not an OptQSV2 Payload".to_string(),
                ))
            },
        };

        let expected_opt_and_inline_batches = expected_opt_batches.iter().chain(
            expected_inline_batches
                .iter()
                .map(|inline_batch| inline_batch.info()),
        );

        if !expected_opt_and_inline_batches.eq(optqs_and_inline_batches.iter()) {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed batch verification! Expected optimistic batches {:?}, inline batches {:?} but found {:?}",
                expected_opt_batches, expected_inline_batches, optqs_and_inline_batches
            )));
        }
        Ok(())
    }

    /// 对照 ordered block 中的上限校验 payload limit。
    fn verify_transaction_limit(
        &self,
        expected_transaction_limit: Option<u64>,
    ) -> Result<(), Error> {
        // 取出网络 payload 中声明的 limit。
        let limit = match self {
            BlockTransactionPayload::DeprecatedInQuorumStore(_) => {
                return Err(Error::InvalidMessageError(
                    "Transaction payload does not contain a limit!".to_string(),
                ))
            },
            BlockTransactionPayload::DeprecatedInQuorumStoreWithLimit(payload) => {
                payload.transaction_limit
            },
            BlockTransactionPayload::QuorumStoreInlineHybrid(payload, _) => {
                payload.transaction_limit
            },
            BlockTransactionPayload::QuorumStoreInlineHybridV2(payload, _)
            | BlockTransactionPayload::OptQuorumStore(payload, _) => payload.transaction_limit(),
            BlockTransactionPayload::OptQuorumStoreV2(payload, _) => payload.transaction_limit(),
        };

        // 精确比较期望 limit 和 payload limit。
        if expected_transaction_limit != limit {
            return Err(Error::InvalidMessageError(format!(
                "Transaction payload failed limit verification! Expected limit: {:?}, Found limit: {:?}",
                expected_transaction_limit, limit
            )));
        }

        Ok(())
    }
}

/// block payload 消息，携带 block info 和对应交易 payload。
///
/// 该消息补齐 Quorum Store 场景中 ordered block 之外的交易内容。observer 只有在
/// digest 和 proof signature 都通过后，才会把 payload 标记为 verified。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct BlockPayload {
    block: BlockInfo,
    transaction_payload: BlockTransactionPayload,
}

impl BlockPayload {
    pub fn new(block: BlockInfo, transaction_payload: BlockTransactionPayload) -> Self {
        Self {
            block,
            transaction_payload,
        }
    }

    /// 返回 block info 的引用。
    pub fn block(&self) -> &BlockInfo {
        &self.block
    }

    /// 返回 block info 所属 epoch。
    pub fn epoch(&self) -> u64 {
        self.block.epoch()
    }

    /// 返回 block info 所属 round。
    pub fn round(&self) -> Round {
        self.block.round()
    }

    /// 返回 block transaction payload 的引用。
    pub fn transaction_payload(&self) -> &BlockTransactionPayload {
        &self.transaction_payload
    }

    /// 校验 block payload digest，数据无效时返回错误。
    pub fn verify_payload_digests(&self) -> Result<(), Error> {
        // 取出 block info 和交易序列，后续按 batch 边界重建 digest。
        let block_info = self.block.clone();
        let transactions = self.transaction_payload.transactions();

        // 根据 payload 类型收集 proof batches 与 inline/opt batches。
        // 这里收集 owned BatchInfo，避免 match 分支中的生命周期互相牵连。
        let (proof_batch_infos, inline_batch_infos) = match &self.transaction_payload {
            BlockTransactionPayload::OptQuorumStoreV2(payload, inline_batches) => {
                let proofs: Vec<_> = payload
                    .proofs()
                    .iter()
                    .map(|p| p.info().as_batch_info().clone())
                    .collect();
                let inlines: Vec<_> = inline_batches
                    .iter()
                    .map(|b| b.as_batch_info().clone())
                    .collect();
                (proofs, inlines)
            },
            _ => {
                let proofs = self
                    .transaction_payload
                    .payload_proofs()
                    .expect("non-OptQSV2 expected")
                    .iter()
                    .map(|p| p.info().clone())
                    .collect();
                let inlines = self.transaction_payload.optqs_and_inline_batches().to_vec();
                (proofs, inlines)
            },
        };
        let num_transactions = transactions.len();
        let num_payload_proofs = proof_batch_infos.len();
        let num_opt_and_inline_batches = inline_batch_infos.len();

        // 按 proof batch 的 num_txns 从交易序列中切分交易。
        let mut batches_and_transactions: Vec<(BatchInfo, Vec<SignedTransaction>)> = vec![];
        let mut transactions_iter = transactions.into_iter();

        for batch_info in &proof_batch_infos {
            match reconstruct_batch(&block_info, &mut transactions_iter, batch_info, true) {
                Ok(Some(batch_transactions)) => {
                    batches_and_transactions.push((batch_info.clone(), batch_transactions));
                },
                Ok(None) => { /* Nothing needs to be done (the batch was expired) */ },
                Err(error) => {
                    return Err(Error::InvalidMessageError(format!(
                        "Failed to reconstruct payload proof batch! Num transactions: {:?}, \
                        num batches: {:?}, num inline batches: {:?}, failed batch: {:?}, Error: {:?}",
                        num_transactions, num_payload_proofs, num_opt_and_inline_batches, batch_info, error
                    )));
                },
            }
        }

        // 按 inline/opt batch 的 num_txns 从交易序列中切分交易。
        for batch_info in &inline_batch_infos {
            match reconstruct_batch(&block_info, &mut transactions_iter, batch_info, false) {
                Ok(Some(batch_transactions)) => {
                    batches_and_transactions.push((batch_info.clone(), batch_transactions));
                },
                Ok(None) => {
                    return Err(Error::UnexpectedError(format!(
                        "Failed to reconstruct inline/opt batch! Batch was unexpectedly skipped: {:?}",
                        batch_info
                    )));
                },
                Err(error) => {
                    return Err(Error::InvalidMessageError(format!(
                        "Failed to reconstruct inline/opt batch! Num transactions: {:?}, \
                        num batches: {:?}, num opt/inline batches: {:?}, failed batch: {:?}, Error: {:?}",
                        num_transactions, num_payload_proofs, num_opt_and_inline_batches, batch_info, error
                    )));
                },
            }
        }

        // 并行校验所有重建 batch 的 digest。
        batches_and_transactions
            .into_par_iter()
            .with_min_len(2)
            .try_for_each(|(batch_info, transactions)| verify_batch(&batch_info, transactions))
            .map_err(|error| {
                Error::InvalidMessageError(format!(
                    "Failed to verify the payload batches and transactions! Error: {:?}",
                    error
                ))
            })?;

        // 所有交易都必须被 batch 消耗，剩余交易表示 payload 和 batch 元数据不一致。
        let remaining_transactions = transactions_iter.as_slice();
        if !remaining_transactions.is_empty() {
            return Err(Error::InvalidMessageError(format!(
                "Failed to verify payload transactions! Num transactions: {:?}, \
                transactions remaining: {:?}. Expected: 0",
                num_transactions,
                remaining_transactions.len()
            )));
        }

        Ok(()) // All digests match
    }

    /// 按当前 epoch state 校验 block payload proofs 的签名。
    ///
    /// 这一步是 publisher/observer 的信任边界：网络发送者不能仅靠连接身份被信任，
    /// ProofOfStore 必须由当前 epoch verifier 验签通过。
    pub fn verify_payload_signatures(&self, epoch_state: &EpochState) -> Result<(), Error> {
        // 创建 proof cache 用于批量验签。
        let proof_cache = ProofCache::new(1);

        // 并行校验每个 proof 签名。
        if let Ok(payload_proofs) = self.transaction_payload.payload_proofs() {
            let validator_verifier = &epoch_state.verifier;
            payload_proofs
                .par_iter()
                .with_min_len(2)
                .try_for_each(|proof| proof.verify(validator_verifier, &proof_cache))
                .map_err(|error| {
                    Error::InvalidMessageError(format!(
                        "Failed to verify the payload proof signatures! Error: {:?}",
                        error
                    ))
                })?;
        } else {
            let payload_proofs = self.transaction_payload.payload_proofs_v2();
            let validator_verifier = &epoch_state.verifier;
            payload_proofs
                .par_iter()
                .with_min_len(2)
                .try_for_each(|proof| proof.verify(validator_verifier, &proof_cache))
                .map_err(|error| {
                    Error::InvalidMessageError(format!(
                        "Failed to verify the payload proof signatures! Error: {:?}",
                        error
                    ))
                })?;
        }

        Ok(()) // All proofs are correctly signed
    }
}

/// 使用交易序列和期望 batch info 重建 batch。
///
/// `skip_expired_batches` 为 true 且 batch 已过期时跳过重建，因为 QS 过期 batch 的
/// 交易不会随 payload 发送；inline batch 不能走该跳过路径。
fn reconstruct_batch(
    block_info: &BlockInfo,
    transactions_iter: &mut IntoIter<SignedTransaction>,
    expected_batch_info: &BatchInfo,
    skip_expired_batches: bool,
) -> Result<Option<Vec<SignedTransaction>>, Error> {
    // QS batch 过期时不应再期待交易内容；inline batch 不应被跳过。
    if skip_expired_batches && block_info.timestamp_usecs() > expected_batch_info.expiration() {
        return Ok(None);
    }

    // 按 batch 声明的交易数量从迭代器中取出交易。
    let mut batch_transactions = vec![];
    for i in 0..expected_batch_info.num_txns() {
        let batch_transaction = match transactions_iter.next() {
            Some(transaction) => transaction,
            None => {
                return Err(Error::InvalidMessageError(format!(
                    "Failed to extract transaction during batch reconstruction! Batch: {:?}, transaction index: {:?}",
                    expected_batch_info, i
                )));
            },
        };
        batch_transactions.push(batch_transaction);
    }

    Ok(Some(batch_transactions))
}

/// 使用给定交易和期望 batch info 校验 batch digest。
fn verify_batch(
    expected_batch_info: &BatchInfo,
    batch_transactions: Vec<SignedTransaction>,
) -> Result<(), Error> {
    // 用 author 和交易内容重新计算 batch digest。
    let batch_payload = BatchPayload::new(expected_batch_info.author(), batch_transactions);
    let batch_digest = batch_payload.hash();

    // 将重建 digest 与 ProofOfStore/inline batch 中声明的 digest 对比。
    let expected_digest = expected_batch_info.digest();
    if batch_digest != *expected_digest {
        return Err(Error::InvalidMessageError(format!(
            "The reconstructed batch digest does not match the expected digest! \
             Batch: {:?}, Expected digest: {:?}, Reconstructed digest: {:?}",
            expected_batch_info, expected_digest, batch_digest
        )));
    }

    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_bitvec::BitVec;
    use aptos_consensus_types::{
        block::Block,
        block_data::{BlockData, BlockType},
        common::Author,
        payload::{
            BatchPointer, InlineBatch, OptBatches, OptQuorumStorePayload, PayloadExecutionLimit,
            ProofBatches,
        },
        pipelined_block::OrderedBlockWindow,
        quorum_cert::QuorumCert,
    };
    use aptos_crypto::{ed25519::Ed25519PrivateKey, HashValue, PrivateKey, SigningKey, Uniform};
    use aptos_types::{
        aggregate_signature::AggregateSignature,
        chain_id::ChainId,
        ledger_info::LedgerInfo,
        quorum_store::BatchId,
        transaction::{RawTransaction, Script, TransactionPayload},
        validator_signer::ValidatorSigner,
        validator_verifier::{ValidatorConsensusInfo, ValidatorVerifier},
        PeerId,
    };
    use claims::{assert_matches, assert_ok};
    use move_core_types::account_address::AccountAddress;
    use std::ops::Deref;

    #[test]
    fn test_verify_against_ordered_payload_mempool() {
        // Create an empty transaction payload
        let transaction_payload = BlockTransactionPayload::new_in_quorum_store(vec![], vec![]);

        // Create a direct mempool payload
        let ordered_payload = Payload::DirectMempool(vec![]);

        // Verify the transaction payload and ensure it fails (mempool payloads are not supported)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_against_ordered_payload_in_qs() {
        // Create an empty transaction payload with no proofs
        let proofs = vec![];
        let transaction_payload =
            BlockTransactionPayload::new_in_quorum_store(vec![], proofs.clone());

        // Create a deprecated quorum store payload
        let ordered_payload = Payload::DeprecatedInQuorumStore(());

        // Verify the transaction payload and ensure it fails (deprecated payloads are not supported)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_against_ordered_payload_in_qs_limit() {
        // Create an empty transaction payload with no proofs
        let proofs = vec![];
        let transaction_limit = Some(10);
        let transaction_payload = BlockTransactionPayload::new_in_quorum_store_with_limit(
            vec![],
            proofs.clone(),
            transaction_limit,
        );

        // Create a deprecated quorum store payload
        let ordered_payload = Payload::DeprecatedInQuorumStoreWithLimit(());

        // Verify the transaction payload and ensure it fails (deprecated payloads are not supported)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_against_ordered_payload_in_qs_hybrid() {
        // Create an empty transaction payload with no proofs and no inline batches
        let proofs = vec![];
        let transaction_limit = Some(100);
        let gas_limit = Some(10_000);
        let inline_batches = vec![];
        let transaction_payload = BlockTransactionPayload::new_quorum_store_inline_hybrid(
            vec![],
            proofs.clone(),
            transaction_limit,
            gas_limit,
            inline_batches.clone(),
            true,
        );

        // Create a deprecated quorum store payload
        let ordered_payload = Payload::DeprecatedQuorumStoreInlineHybrid(());

        // Verify the transaction payload and ensure it fails (deprecated payloads are not supported)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_against_ordered_payload_optqs() {
        // Create an empty transaction payload with no proofs and no inline batches
        let proofs = vec![];
        let transaction_limit = Some(100);
        let opt_and_inline_batches = vec![];
        let transaction_payload = BlockTransactionPayload::new_opt_quorum_store(
            vec![],
            proofs.clone(),
            transaction_limit,
            None,
            opt_and_inline_batches.clone(),
        );

        // Create a quorum store payload with a single proof
        let inline_batches = InlineBatches::from(Vec::<InlineBatch<BatchInfo>>::new());
        let opt_batches: BatchPointer<BatchInfo> = Vec::new().into();
        let batch_info = create_batch_info();
        let proof_with_data: ProofBatches<BatchInfo> =
            vec![ProofOfStore::new(batch_info, AggregateSignature::empty())].into();
        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            inline_batches.clone(),
            opt_batches.clone(),
            proof_with_data,
            PayloadExecutionLimit::None,
        ));

        // Verify the transaction payload and ensure it fails (the batch infos don't match)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a quorum store payload with no transaction limit
        let proof_with_data: ProofBatches<BatchInfo> = Vec::new().into();
        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            inline_batches,
            opt_batches,
            proof_with_data,
            PayloadExecutionLimit::None,
        ));

        // Verify the transaction payload and ensure it fails (the transaction limit doesn't match)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a quorum store payload with a single inline batch
        let proof_with_data: ProofBatches<BatchInfo> = Vec::new().into();
        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            vec![(create_batch_info(), vec![])].into(),
            Vec::new().into(),
            proof_with_data,
            PayloadExecutionLimit::None,
        ));

        // Verify the transaction payload and ensure it fails (the inline batches don't match)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a quorum store payload with a single opt batch
        let proof_with_data: ProofBatches<BatchInfo> = Vec::new().into();
        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            Vec::<InlineBatch<BatchInfo>>::new().into(),
            vec![create_batch_info()].into(),
            proof_with_data,
            PayloadExecutionLimit::None,
        ));

        // Verify the transaction payload and ensure it fails (the opt batches don't match)
        let error = transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create an empty opt quorum store payload
        let proof_with_data = Vec::new().into();
        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            Vec::<InlineBatch<BatchInfo>>::new().into(),
            Vec::new().into(),
            proof_with_data,
            PayloadExecutionLimit::MaxTransactionsToExecute(100),
        ));

        // Verify the transaction payload and ensure it passes
        transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap();

        // Create an opt quorum store payload with a inline batch, opt batch, and proof batch
        let proofs = vec![ProofOfStore::new(
            create_batch_info(),
            AggregateSignature::empty(),
        )];
        let inline_batches: InlineBatches<BatchInfo> = vec![(create_batch_info(), vec![])].into();
        let opt_batches: OptBatches<BatchInfo> = vec![create_batch_info()].into();
        let opt_and_inline_batches =
            [opt_batches.deref().clone(), inline_batches.batch_infos()].concat();

        let ordered_payload = Payload::OptQuorumStore(OptQuorumStorePayload::new(
            inline_batches,
            opt_batches,
            proofs.clone().into(),
            PayloadExecutionLimit::MaxTransactionsToExecute(100),
        ));

        let transaction_payload = BlockTransactionPayload::new_opt_quorum_store(
            vec![],
            proofs,
            Some(100),
            None,
            opt_and_inline_batches,
        );

        // Verify the transaction payload and ensure it passes
        transaction_payload
            .verify_against_ordered_payload(&ordered_payload)
            .unwrap();
    }

    #[test]
    fn test_verify_commit_proof() {
        // Create a ledger info with an empty signature set
        let current_epoch = 0;
        let ledger_info = create_empty_ledger_info(current_epoch);

        // Create an epoch state for the current epoch (with an empty verifier)
        let epoch_state = EpochState::new(current_epoch, ValidatorVerifier::new(vec![]));

        // Create a commit decision message with the ledger info
        let commit_decision = CommitDecision::new(ledger_info);

        // Verify the commit proof and ensure it passes
        commit_decision.verify_commit_proof(&epoch_state).unwrap();

        // Create an epoch state for the current epoch (with a non-empty verifier)
        let validator_signer = ValidatorSigner::random(None);
        let validator_consensus_info = ValidatorConsensusInfo::new(
            validator_signer.author(),
            validator_signer.public_key(),
            100,
        );
        let validator_verifier = ValidatorVerifier::new(vec![validator_consensus_info]);
        let epoch_state = EpochState::new(current_epoch, validator_verifier);

        // Verify the commit proof and ensure it fails (the signature set is insufficient)
        let error = commit_decision
            .verify_commit_proof(&epoch_state)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_ordered_blocks() {
        // Create an ordered block with no internal blocks
        let current_epoch = 0;
        let ordered_block = OrderedBlock::new(vec![], create_empty_ledger_info(current_epoch));

        // Verify the ordered blocks and ensure it fails (there are no internal blocks)
        let error = ordered_block.verify_ordered_blocks().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a pipelined block with a random block ID
        let block_id = HashValue::random();
        let block_info = create_block_info(current_epoch, block_id);
        let pipelined_block = create_pipelined_block(block_info.clone());

        // Create an ordered block with the pipelined block and random proof
        let ordered_block = OrderedBlock::new(
            vec![pipelined_block.clone()],
            create_empty_ledger_info(current_epoch),
        );

        // Verify the ordered blocks and ensure it fails (the block IDs don't match)
        let error = ordered_block.verify_ordered_blocks().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create an ordered block proof with the same block ID
        let ordered_proof = LedgerInfoWithSignatures::new(
            LedgerInfo::new(block_info, HashValue::random()),
            AggregateSignature::empty(),
        );

        // Create an ordered block with the correct proof
        let ordered_block = OrderedBlock::new(vec![pipelined_block], ordered_proof);

        // Verify the ordered block and ensure it passes
        ordered_block.verify_ordered_blocks().unwrap();
    }

    #[test]
    fn test_verify_ordered_blocks_chained() {
        // Create multiple pipelined blocks not chained together
        let current_epoch = 0;
        let mut pipelined_blocks = vec![];
        for _ in 0..3 {
            // Create the pipelined block
            let block_id = HashValue::random();
            let block_info = create_block_info(current_epoch, block_id);
            let pipelined_block = create_pipelined_block(block_info);

            // Add the pipelined block to the list
            pipelined_blocks.push(pipelined_block);
        }

        // Create an ordered block proof with the same block ID as the last pipelined block
        let last_block_info = pipelined_blocks.last().unwrap().block_info().clone();
        let ordered_proof = LedgerInfoWithSignatures::new(
            LedgerInfo::new(last_block_info, HashValue::random()),
            AggregateSignature::empty(),
        );

        // Create an ordered block with the pipelined blocks and proof
        let ordered_block = OrderedBlock::new(pipelined_blocks, ordered_proof);

        // Verify the ordered block and ensure it fails (the blocks are not chained)
        let error = ordered_block.verify_ordered_blocks().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create multiple pipelined blocks that are chained together
        let mut pipelined_blocks = vec![];
        let mut expected_parent_id = None;
        for _ in 0..5 {
            // Create the pipelined block
            let block_id = HashValue::random();
            let block_info = create_block_info(current_epoch, block_id);
            let pipelined_block = create_pipelined_block_with_parent(
                block_info,
                expected_parent_id.unwrap_or_default(),
            );

            // Add the pipelined block to the list
            pipelined_blocks.push(pipelined_block);

            // Update the expected parent ID
            expected_parent_id = Some(block_id);
        }

        // Create an ordered block proof with the same block ID as the last pipelined block
        let last_block_info = pipelined_blocks.last().unwrap().block_info().clone();
        let ordered_proof = LedgerInfoWithSignatures::new(
            LedgerInfo::new(last_block_info, HashValue::random()),
            AggregateSignature::empty(),
        );

        // Create an ordered block with the pipelined blocks and proof
        let ordered_block = OrderedBlock::new(pipelined_blocks, ordered_proof);

        // Verify the ordered block and ensure it passes
        ordered_block.verify_ordered_blocks().unwrap();
    }

    #[test]
    fn test_verify_ordered_proof() {
        // Create a ledger info with an empty signature set
        let current_epoch = 100;
        let ledger_info = create_empty_ledger_info(current_epoch);

        // Create an epoch state for the current epoch (with an empty verifier)
        let epoch_state = EpochState::new(current_epoch, ValidatorVerifier::new(vec![]));

        // Create an ordered block message with an empty block and ordered proof
        let ordered_block = OrderedBlock::new(vec![], ledger_info);

        // Verify the ordered proof and ensure it passes
        ordered_block.verify_ordered_proof(&epoch_state).unwrap();

        // Create an epoch state for the current epoch (with a non-empty verifier)
        let validator_signer = ValidatorSigner::random(None);
        let validator_consensus_info = ValidatorConsensusInfo::new(
            validator_signer.author(),
            validator_signer.public_key(),
            100,
        );
        let validator_verifier = ValidatorVerifier::new(vec![validator_consensus_info]);
        let epoch_state = EpochState::new(current_epoch, validator_verifier);

        // Verify the ordered proof and ensure it fails (the signature set is insufficient)
        let error = ordered_block
            .verify_ordered_proof(&epoch_state)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_payload_digests() {
        // Create multiple signed transactions
        let num_signed_transactions = 10;
        let mut signed_transactions = create_signed_transactions(num_signed_transactions);
        let signed_transactions_for_optqs: Vec<_> = signed_transactions
            .iter()
            .cloned()
            .chain(std::iter::once(signed_transactions.last().unwrap().clone()))
            .collect();

        // Create multiple batch proofs with random digests
        let num_batches = num_signed_transactions - 1;
        let mut proofs = vec![];
        for _ in 0..num_batches {
            let batch_info = create_batch_info_with_digest(HashValue::random(), 1, 1000);
            let proof = ProofOfStore::new(batch_info, AggregateSignature::empty());
            proofs.push(proof);
        }

        // Create a single inline batch with a random digest
        let inline_batch = create_batch_info_with_digest(HashValue::random(), 1, 1000);
        let inline_batches = vec![inline_batch.clone()];

        // Create a single optqs batch with a random digest
        let opt_batch = create_batch_info_with_digest(HashValue::zero(), 1, 1000);
        let opt_and_inline_batches = vec![opt_batch, inline_batch];

        // Create a block hybrid payload (with the transactions, proofs and inline batches)
        let block_payload =
            create_block_payload(None, &signed_transactions, &proofs, &inline_batches);

        // Verify the block hybrid payload digests and ensure it fails (the batch digests don't match)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block optqs payload (with the transactions, proofs and inline batches)
        let block_payload = create_block_optqs_payload(
            None,
            &signed_transactions_for_optqs,
            &proofs,
            &opt_and_inline_batches,
        );

        // Verify the block optqs payload digests and ensure it fails (the batch digests don't match)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create multiple batch proofs with the correct digests
        let mut proofs = vec![];
        for transaction in &signed_transactions[0..num_batches] {
            let batch_payload = BatchPayload::new(PeerId::ZERO, vec![transaction.clone()]);
            let batch_info = create_batch_info_with_digest(batch_payload.hash(), 1, 1000);
            let proof = ProofOfStore::new(batch_info, AggregateSignature::empty());
            proofs.push(proof);
        }

        // Create a block payload (with the transactions, correct proofs and inline batches)
        let block_payload =
            create_block_payload(None, &signed_transactions, &proofs, &inline_batches);

        // Verify the block payload digests and ensure it fails (the inline batch digests don't match)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block optqs payload (with the transactions, correct proofs and optqs and inline batches)
        let block_payload = create_block_optqs_payload(
            None,
            &signed_transactions_for_optqs,
            &proofs,
            &opt_and_inline_batches,
        );

        // Verify the block optqs payload digests and ensure it fails (the inline batch digests don't match)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a single inline batch with the correct digest
        let inline_batch_payload = BatchPayload::new(PeerId::ZERO, vec![signed_transactions
            .last()
            .unwrap()
            .clone()]);
        let inline_batch_info = create_batch_info_with_digest(inline_batch_payload.hash(), 1, 1000);
        let inline_batches = vec![inline_batch_info.clone()];

        // Create a single opt batch with the correct digest
        let opt_batch_payload = BatchPayload::new(PeerId::ZERO, vec![signed_transactions
            .last()
            .unwrap()
            .clone()]);
        let opt_batch_info = create_batch_info_with_digest(opt_batch_payload.hash(), 1, 1000);
        let opt_and_inline_batches = vec![opt_batch_info, inline_batch_info];

        // Create a block payload (with the transactions, correct proofs and correct inline batches)
        let block_payload =
            create_block_payload(None, &signed_transactions, &proofs, &inline_batches);

        // Verify the block payload digests and ensure it passes
        block_payload.verify_payload_digests().unwrap();

        // Create a block payload (with the transactions, correct proofs and correct inline batches)
        let block_payload = create_block_optqs_payload(
            None,
            &signed_transactions_for_optqs,
            &proofs,
            &opt_and_inline_batches,
        );

        // Verify the block payload digests and ensure it passes
        block_payload.verify_payload_digests().unwrap();

        // Create a block payload (with too many transactions)
        signed_transactions.append(&mut create_signed_transactions(1));
        let block_payload =
            create_block_payload(None, &signed_transactions, &proofs, &inline_batches);

        // Verify the block payload digests and ensure it fails (there are too many transactions)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block optqs payload (with too many transactions)
        let signed_transactions_for_optqs: Vec<_> = signed_transactions
            .iter()
            .cloned()
            .chain(std::iter::once(signed_transactions.last().unwrap().clone()))
            .collect();
        let block_payload = create_block_optqs_payload(
            None,
            &signed_transactions_for_optqs,
            &proofs,
            &opt_and_inline_batches,
        );

        // Verify the block payload digests and ensure it fails (there are too many transactions)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block payload (with too few transactions)
        for _ in 0..3 {
            signed_transactions.pop();
        }
        let block_payload =
            create_block_payload(None, &signed_transactions, &proofs, &inline_batches);

        // Verify the block payload digests and ensure it fails (there are too few transactions)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block optqs payload (with too few transactions)
        let signed_transactions_for_optqs: Vec<_> = signed_transactions
            .iter()
            .cloned()
            .chain(std::iter::once(signed_transactions.last().unwrap().clone()))
            .collect();
        let block_payload = create_block_optqs_payload(
            None,
            &signed_transactions_for_optqs,
            &proofs,
            &opt_and_inline_batches,
        );

        // Verify the block payload digests and ensure it fails (there are too few transactions)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_verify_payload_digests_expired() {
        // Create a new block info with the specified timestamp
        let block_timestamp = 1000;
        let block_info = BlockInfo::new(
            0,
            0,
            HashValue::random(),
            HashValue::random(),
            0,
            block_timestamp,
            None,
        );

        // Create multiple signed transactions
        let num_signed_transactions = 100;
        let signed_transactions = create_signed_transactions(num_signed_transactions);

        // Create multiple batch proofs (where some batches are expired)
        let (proofs, non_expired_transactions) =
            create_mixed_expiration_proofs(block_timestamp, &signed_transactions);

        // Create a block payload (with non-expired transactions, all proofs and no inline batches)
        let block_payload = create_block_payload(
            Some(block_info.clone()),
            &non_expired_transactions,
            &proofs,
            &[],
        );

        // Verify the block payload digests and ensure it passes
        assert_ok!(block_payload.verify_payload_digests());

        // Create multiple inline transactions
        let num_inline_transactions = 25;
        let inline_transactions = create_signed_transactions(num_inline_transactions);

        // Create multiple inline batches (where some batches are expired)
        let (inline_batches, non_expired_inline_transactions) =
            create_mixed_expiration_proofs(block_timestamp, &inline_transactions);

        // Create a block payload (with all non-expired inline transactions, no proofs and inline batches)
        let inline_batches: Vec<_> = inline_batches
            .iter()
            .map(|proof| proof.info().clone())
            .collect();
        let block_payload = create_block_payload(
            Some(block_info.clone()),
            &non_expired_inline_transactions,
            &[],
            &inline_batches,
        );

        // Verify the block payload digests and ensure it fails (expired inline batches are still checked)
        let error = block_payload.verify_payload_digests().unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));

        // Create a block payload (with all inline transactions, no proofs and inline batches)
        let block_payload = create_block_payload(
            Some(block_info.clone()),
            &inline_transactions,
            &[],
            &inline_batches,
        );

        // Verify the block payload digests and ensure it now passes
        assert_ok!(block_payload.verify_payload_digests());

        // Gather all transactions (from both QS and inline batches)
        let all_transactions: Vec<_> = non_expired_transactions
            .iter()
            .chain(inline_transactions.iter())
            .cloned()
            .collect();

        // Create a block payload (with all transactions, all proofs and inline batches)
        let block_payload = create_block_payload(
            Some(block_info),
            &all_transactions,
            &proofs,
            &inline_batches,
        );

        // Verify the block payload digests and ensure it passes
        assert_ok!(block_payload.verify_payload_digests());
    }

    #[test]
    fn test_verify_payload_signatures() {
        // Create multiple batch info proofs (with empty signatures)
        let mut proofs = vec![];
        for _ in 0..3 {
            let batch_info = create_batch_info();
            let proof = ProofOfStore::new(batch_info, AggregateSignature::empty());
            proofs.push(proof);
        }

        // Create a transaction payload (with the proofs)
        let transaction_payload = BlockTransactionPayload::new_quorum_store_inline_hybrid(
            vec![],
            proofs.clone(),
            None,
            None,
            vec![],
            true,
        );

        // Create a block payload
        let current_epoch = 50;
        let block_info = create_block_info(current_epoch, HashValue::random());
        let block_payload = BlockPayload::new(block_info, transaction_payload);

        // Create an epoch state for the current epoch (with an empty verifier)
        let epoch_state = EpochState::new(current_epoch, ValidatorVerifier::new(vec![]));

        // Verify the block payload signatures and ensure it passes
        block_payload
            .verify_payload_signatures(&epoch_state)
            .unwrap();

        // Create an epoch state for the current epoch (with a non-empty verifier)
        let validator_signer = ValidatorSigner::random(None);
        let validator_consensus_info = ValidatorConsensusInfo::new(
            validator_signer.author(),
            validator_signer.public_key(),
            100,
        );
        let validator_verifier = ValidatorVerifier::new(vec![validator_consensus_info]);
        let epoch_state = EpochState::new(current_epoch, validator_verifier);

        // Verify the block payload signatures and ensure it fails (the signature set is insufficient)
        let error = block_payload
            .verify_payload_signatures(&epoch_state)
            .unwrap_err();
        assert_matches!(error, Error::InvalidMessageError(_));
    }

    #[test]
    fn test_ordered_block_v2_preserves_decrypted_txns_when_secret_shared_key_is_none() {
        // Regression test: the validator's decryption pipeline emits non-empty
        // decrypted_txns (FailedDecryption variants like TrustedSetupExhausted,
        // EpochEndRetry, BatchLimitReached, DecryptionKeyUnavailable) without
        // ever setting a secret_shared_key on the block. The observer-side
        // deserializer must not gate `set_decrypted_txns` on the key being
        // present, otherwise the observer's prepare input drops those txns and
        // diverges from the validator (different executed-txn count, different
        // block_approx_output_size).
        let block_info = create_block_info(0, HashValue::random());
        let pipelined_block = create_pipelined_block(block_info.clone());

        // Populate decrypted_txns; leave secret_shared_key unset.
        let decrypted_txns = create_signed_transactions(3);
        pipelined_block.set_decrypted_txns(decrypted_txns.clone());
        assert!(pipelined_block.secret_shared_key().is_none());

        let ordered_proof = LedgerInfoWithSignatures::new(
            LedgerInfo::new(block_info, HashValue::random()),
            AggregateSignature::empty(),
        );
        let ordered_block_v2 = OrderedBlockV2::new(vec![pipelined_block], ordered_proof);

        // Round-trip through bcs (the wire format used by the consensus observer).
        let bytes = bcs::to_bytes(&ordered_block_v2).unwrap();
        let decoded: OrderedBlockV2 = bcs::from_bytes(&bytes).unwrap();

        let blocks = decoded.into_ordered_block().blocks().clone();
        assert_eq!(blocks.len(), 1);
        assert!(
            blocks[0].secret_shared_key().is_none(),
            "secret_shared_key should remain unset after round-trip"
        );
        assert_eq!(
            blocks[0].decrypted_txns(),
            Some(decrypted_txns),
            "decrypted_txns must survive deserialization even when secret_shared_key is None"
        );
    }

    /// Creates and returns a new batch info with random data
    fn create_batch_info() -> BatchInfo {
        create_batch_info_with_digest(HashValue::random(), 0, 0)
    }

    /// Creates and returns a new batch info with the specified digest and properties
    fn create_batch_info_with_digest(
        digest: HashValue,
        num_transactions: u64,
        batch_expiration: u64,
    ) -> BatchInfo {
        BatchInfo::new(
            PeerId::ZERO,
            BatchId::new(0),
            10,
            batch_expiration,
            digest,
            num_transactions,
            1,
            0,
        )
    }

    /// Creates and returns a new ordered block with the given block ID
    fn create_block_info(epoch: u64, block_id: HashValue) -> BlockInfo {
        BlockInfo::new(epoch, 0, block_id, HashValue::random(), 0, 0, None)
    }

    /// Creates and returns a hybrid quorum store payload using the given data
    fn create_block_payload(
        block_info: Option<BlockInfo>,
        signed_transactions: &[SignedTransaction],
        proofs: &[ProofOfStore<BatchInfo>],
        inline_batches: &[BatchInfo],
    ) -> BlockPayload {
        // Create the transaction payload
        let transaction_payload = BlockTransactionPayload::new_quorum_store_inline_hybrid(
            signed_transactions.to_vec(),
            proofs.to_vec(),
            None,
            None,
            inline_batches.to_vec(),
            true,
        );

        // Determine the block info to use
        let block_info = block_info.unwrap_or_else(|| create_block_info(0, HashValue::random()));

        // Create the block payload
        BlockPayload::new(block_info, transaction_payload)
    }

    /// Creates and returns a opt quorum store payload using the given data
    fn create_block_optqs_payload(
        block_info: Option<BlockInfo>,
        signed_transactions: &[SignedTransaction],
        proofs: &[ProofOfStore<BatchInfo>],
        opt_and_inline_batches: &[BatchInfo],
    ) -> BlockPayload {
        // Create the transaction payload
        let transaction_payload = BlockTransactionPayload::new_opt_quorum_store(
            signed_transactions.to_vec(),
            proofs.to_vec(),
            None,
            None,
            opt_and_inline_batches.to_vec(),
        );

        // Determine the block info to use
        let block_info = block_info.unwrap_or_else(|| create_block_info(0, HashValue::random()));

        // Create the block payload
        BlockPayload::new(block_info, transaction_payload)
    }

    /// Creates and returns a new ledger info with an empty signature set
    fn create_empty_ledger_info(epoch: u64) -> LedgerInfoWithSignatures {
        LedgerInfoWithSignatures::new(
            LedgerInfo::new(BlockInfo::random_with_epoch(epoch, 0), HashValue::random()),
            AggregateSignature::empty(),
        )
    }

    /// Creates and returns a set of batch proofs using the given block
    /// timestamp and transactions. Note: some batches will be expired.
    fn create_mixed_expiration_proofs(
        block_timestamp: u64,
        signed_transactions: &[SignedTransaction],
    ) -> (Vec<ProofOfStore<BatchInfo>>, Vec<SignedTransaction>) {
        let mut proofs = vec![];
        let mut non_expired_transactions = vec![];

        // Create multiple batch proofs (each batch has 1 transaction, and some batches are expired)
        for (i, transaction) in signed_transactions.iter().enumerate() {
            // Expire every other (odd) batch and transaction
            let is_batch_expired = i % 2 != 0;

            // Determine the expiration time for the batch
            let batch_expiration = if is_batch_expired {
                block_timestamp - 1 // Older than the block timestamp
            } else {
                block_timestamp + 1 // Newer than the block timestamp
            };

            // Create and store the batch proof
            let batch_payload = BatchPayload::new(PeerId::ZERO, vec![transaction.clone()]);
            let batch_info =
                create_batch_info_with_digest(batch_payload.hash(), 1, batch_expiration);
            let proof = ProofOfStore::new(batch_info, AggregateSignature::empty());
            proofs.push(proof);

            // Save the non-expired transactions
            if !is_batch_expired {
                non_expired_transactions.push(transaction.clone());
            }
        }

        (proofs, non_expired_transactions)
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

    /// Creates and returns a new pipelined block with the given block info and parent ID
    fn create_pipelined_block_with_parent(
        block_info: BlockInfo,
        parent_block_id: HashValue,
    ) -> Arc<PipelinedBlock> {
        // Create the block type
        let block_type = BlockType::DAGBlock {
            author: Author::random(),
            failed_authors: vec![],
            validator_txns: vec![],
            payload: Payload::DirectMempool(vec![]),
            node_digests: vec![],
            parent_block_id,
            parents_bitvec: BitVec::with_num_bits(0),
        };

        // Create the block data
        let block_data = BlockData::new_for_testing(
            block_info.epoch(),
            block_info.round(),
            block_info.timestamp_usecs(),
            QuorumCert::dummy(),
            block_type,
        );

        // Create the pipelined block
        let block = Block::new_for_testing(block_info.id(), block_data, None);
        Arc::new(PipelinedBlock::new_ordered(
            block,
            OrderedBlockWindow::empty(),
        ))
    }

    /// Creates a returns multiple signed transactions
    fn create_signed_transactions(num_transactions: usize) -> Vec<SignedTransaction> {
        // Create a random sender and keypair
        let private_key = Ed25519PrivateKey::generate_for_testing();
        let public_key = private_key.public_key();
        let sender = AccountAddress::random();

        // Create multiple signed transactions
        let mut transactions = vec![];
        for i in 0..num_transactions {
            // Create the raw transaction
            // TODO[Orderless]: Change this to transaction payload v2 format
            let transaction_payload =
                TransactionPayload::Script(Script::new(vec![], vec![], vec![]));
            let raw_transaction = RawTransaction::new(
                sender,
                i as u64,
                transaction_payload,
                0,
                0,
                0,
                ChainId::new(10),
            );

            // Create the signed transaction
            let signed_transaction = SignedTransaction::new(
                raw_transaction.clone(),
                public_key.clone(),
                private_key.sign(&raw_transaction).unwrap(),
            );

            // Save the signed transaction
            transactions.push(signed_transaction)
        }

        transactions
    }
}
