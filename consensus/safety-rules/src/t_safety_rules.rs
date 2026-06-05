// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{ConsensusState, Error};
use aptos_consensus_types::{
    block_data::BlockData,
    order_vote::OrderVote,
    order_vote_proposal::OrderVoteProposal,
    timeout_2chain::{TwoChainTimeout, TwoChainTimeoutCertificate},
    vote::Vote,
    vote_proposal::VoteProposal,
};
use aptos_crypto::bls12381;
use aptos_types::{
    epoch_change::EpochChangeProof,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
};

/// SafetyRules 对外暴露的签名与状态查询接口。
///
/// 实现方持有 consensus 私钥，调用方只能通过这些方法请求签名；每个签名入口都应先完成对应的
/// epoch、round、QC/TC 和本地持久化状态检查。
pub trait TSafetyRules {
    /// 返回 SafetyRules 内部状态的公开视图，供监控和调试使用。
    /// 该视图不包含私钥等敏感数据。
    fn consensus_state(&mut self) -> Result<ConsensusState, Error>;

    /// 使用 epoch 结束处的 LedgerInfo 初始化 SafetyRules。
    /// EpochChangeProof 允许 SafetyRules 在落后于 consensus 时验证并追上新的 epoch，同时刷新
    /// ValidatorSet 和本地签名密钥。
    fn initialize(&mut self, proof: &EpochChangeProof) -> Result<(), Error>;

    /// 为提案的 BlockData 签名。
    /// 该入口要求 author 与本地 validator signer 匹配，并且 proposal round 高于 last_voted_round。
    fn sign_proposal(&mut self, block_data: &BlockData) -> Result<bls12381::Signature, Error>;

    /// 为 2-chain timeout 签名，签名内容包含 timeout 及其最高 QC 信息。
    fn sign_timeout_with_qc(
        &mut self,
        timeout: &TwoChainTimeout,
        timeout_cert: Option<&TwoChainTimeoutCertificate>,
    ) -> Result<bls12381::Signature, Error>;

    /// 按 2-chain 协议规则尝试为给定提案构造并签名 vote。
    fn construct_and_sign_vote_two_chain(
        &mut self,
        vote_proposal: &VoteProposal,
        timeout_cert: Option<&TwoChainTimeoutCertificate>,
    ) -> Result<Vote, Error>;

    /// 基于区块的一链 QC 尝试创建 order vote。
    fn construct_and_sign_order_vote(
        &mut self,
        order_vote_proposal: &OrderVoteProposal,
    ) -> Result<OrderVote, Error>;

    /// 为 commit vote 签名并返回签名结果。
    /// 该入口仍只返回签名，不向调用方暴露私钥。
    fn sign_commit_vote(
        &mut self,
        ledger_info: LedgerInfoWithSignatures,
        new_ledger_info: LedgerInfo,
    ) -> Result<bls12381::Signature, Error>;
}
