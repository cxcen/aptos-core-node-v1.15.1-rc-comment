// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `PendingVotes` 保存固定 epoch/round 内观察到的待聚合投票。
//!
//! 它由 `RoundState` 持有；当普通 vote 或 timeout vote 达到足够 voting power 时，
//! 本模块负责生成 QC 或 TC。`RoundState` 进入新 round 后会丢弃旧实例，旧投票随之释放。

use crate::counters;
use aptos_bitvec::BitVec;
use aptos_consensus_types::{
    common::Author,
    quorum_cert::QuorumCert,
    round_timeout::{RoundTimeout, RoundTimeoutReason},
    timeout_2chain::{
        TwoChainTimeout, TwoChainTimeoutCertificate, TwoChainTimeoutWithPartialSignatures,
    },
    vote::Vote,
};
use aptos_crypto::{bls12381, hash::CryptoHash, HashValue};
use aptos_logger::prelude::*;
use aptos_types::{
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures, SignatureAggregator},
    validator_verifier::{ValidatorVerifier, VerifyError},
};
use std::{collections::HashMap, fmt, sync::Arc};

/// vote 处理结果；验证类失败通过枚举中的错误分支返回。
#[derive(Debug, PartialEq, Eq)]
pub enum VoteReceptionResult {
    /// vote 已加入，但尚未形成 QC；返回当前累计 voting power。
    VoteAdded(u128),
    /// 完全相同的 vote 之前已经处理过。
    DuplicateVote,
    /// 同一 author 已在本 round 为另一个 proposal 投票，属于 equivocation。
    EquivocateVote,
    /// 加入该 vote 后，block 刚形成新的 QC。
    NewQuorumCertificate(Arc<QuorumCert>),
    /// 该 vote 形成新的 2-chain TC。
    New2ChainTimeoutCertificate(Arc<TwoChainTimeoutCertificate>),
    /// 加入 vote 时发生验证问题。
    ErrorAddingVote(VerifyError),
    /// 聚合普通签名时发生错误。
    ErrorAggregatingSignature(VerifyError),
    /// 聚合 timeout certificate 时发生错误。
    ErrorAggregatingTimeoutCertificate(VerifyError),
    /// vote 不属于当前 round。
    UnexpectedRound(u64, u64),
    /// 收到 f+1 timeout，可触发本地 timeout；返回当前 TC 累计 voting power。
    EchoTimeout(u128),
    /// vote author 不在当前 validator set 中。
    UnknownAuthor(Author),
}

#[derive(Debug, PartialEq, Eq)]
pub enum VoteStatus {
    EnoughVotes(LedgerInfoWithSignatures),
    NotEnoughVotes(SignatureAggregator<LedgerInfo>),
}

#[derive(Debug)]
pub(super) struct TwoChainTimeoutVotes {
    timeout_reason: HashMap<Author, RoundTimeoutReason>,
    partial_2chain_tc: TwoChainTimeoutWithPartialSignatures,
}

impl TwoChainTimeoutVotes {
    pub(super) fn new(timeout: TwoChainTimeout) -> Self {
        Self {
            partial_2chain_tc: TwoChainTimeoutWithPartialSignatures::new(timeout.clone()),
            timeout_reason: HashMap::new(),
        }
    }

    pub(super) fn add(
        &mut self,
        author: Author,
        timeout: TwoChainTimeout,
        signature: bls12381::Signature,
        reason: RoundTimeoutReason,
    ) {
        self.partial_2chain_tc.add(author, timeout, signature);
        self.timeout_reason.entry(author).or_insert(reason);
    }

    pub(super) fn partial_2chain_tc_mut(&mut self) -> &mut TwoChainTimeoutWithPartialSignatures {
        &mut self.partial_2chain_tc
    }

    fn aggregated_timeout_reason(&self, verifier: &ValidatorVerifier) -> RoundTimeoutReason {
        let mut reason_voting_power: HashMap<RoundTimeoutReason, u128> = HashMap::new();
        let mut missing_batch_authors: HashMap<usize, u128> = HashMap::new();
        // let ordered_authors = verifier.get_ordered_account_addresses();
        for (author, reason) in &self.timeout_reason {
            // 聚合 reason 时先只看 enum 变体类型，暂时忽略变体内部数据。
            let reason_key = match reason {
                reason @ RoundTimeoutReason::Unknown
                | reason @ RoundTimeoutReason::ProposalNotReceived
                | reason @ RoundTimeoutReason::NoQC => reason.clone(),
                RoundTimeoutReason::PayloadUnavailable { missing_authors } => {
                    for missing_idx in missing_authors.iter_ones() {
                        *missing_batch_authors.entry(missing_idx).or_default() +=
                            verifier.get_voting_power(author).unwrap_or_default() as u128;
                    }
                    RoundTimeoutReason::PayloadUnavailable {
                        // 这里只保留变体类型，因此用占位 bitvec 替换原始数据。
                        missing_authors: BitVec::with_num_bits(verifier.len() as u16),
                    }
                },
            };
            *reason_voting_power.entry(reason_key).or_default() +=
                verifier.get_voting_power(author).unwrap_or_default() as u128;
        }
        // 聚合后的 timeout reason 取拥有最多 voting power、且至少达到 f+1 voting power
        // 的原因；如果不存在这样的原因，则为 Unknown。

        reason_voting_power
            .into_iter()
            .max_by_key(|(_, voting_power)| *voting_power)
            .filter(|(_, voting_power)| {
                verifier
                    .check_aggregated_voting_power(*voting_power, false)
                    .is_ok()
            })
            .map(|(reason, _)| {
                // 如果聚合原因是 payload unavailable，则重新计算 missing authors bitvec：
                // 只有被至少 f+1 voting power 报告缺失的 batch author 才会保留。
                if matches!(reason, RoundTimeoutReason::PayloadUnavailable { .. }) {
                    let mut aggregated_bitvec = BitVec::with_num_bits(verifier.len() as u16);
                    for (author_idx, voting_power) in missing_batch_authors {
                        if verifier
                            .check_aggregated_voting_power(voting_power, false)
                            .is_ok()
                        {
                            aggregated_bitvec.set(author_idx as u16);
                        }
                    }
                    RoundTimeoutReason::PayloadUnavailable {
                        missing_authors: aggregated_bitvec,
                    }
                } else {
                    reason
                }
            })
            .unwrap_or(RoundTimeoutReason::Unknown)
    }

    pub(crate) fn unpack_aggregate(
        self,
        verifier: &ValidatorVerifier,
    ) -> (TwoChainTimeoutWithPartialSignatures, RoundTimeoutReason) {
        let aggregated_reason = self.aggregated_timeout_reason(verifier);
        (self.partial_2chain_tc, aggregated_reason)
    }
}

/// 当前 round 的 vote/timeout vote 聚合状态。
pub struct PendingVotes {
    /// LedgerInfo digest 到签名聚合状态的映射。
    ///
    /// 同一 round 可能存在多个 LedgerInfo：可能是 Byzantine 行为产生的不同 proposal，
    /// 也可能是不同节点对 NIL proposal 扩展目标有不同视图。
    li_digest_to_votes: HashMap<HashValue /* LedgerInfo digest */, (usize, VoteStatus)>,
    /// 当前 round 的 2-chain timeout 签名聚合状态。
    maybe_2chain_timeout_votes: Option<TwoChainTimeoutVotes>,
    /// author 到 `(vote, li_digest)` 的映射，用于丢弃重复投票并检测 equivocation。
    author_to_vote: HashMap<Author, (Vote, HashValue)>,
    /// 本地是否已经为该 round echo 过 timeout。
    echo_timeout: bool,
}

impl PendingVotes {
    /// 创建空的当前 round 投票聚合状态。
    pub fn new() -> Self {
        PendingVotes {
            li_digest_to_votes: HashMap::new(),
            maybe_2chain_timeout_votes: None,
            author_to_vote: HashMap::new(),
            echo_timeout: false,
        }
    }

    /// 插入 `RoundTimeout`，如果 voting power 足够则返回新 TC。
    pub fn insert_round_timeout(
        &mut self,
        round_timeout: &RoundTimeout,
        validator_verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        //
        // 检查是否可以形成 TC。
        //

        let timeout = round_timeout.two_chain_timeout();
        let signature = round_timeout.signature();

        let validator_voting_power = validator_verifier
            .get_voting_power(&round_timeout.author())
            .unwrap_or(0);
        if validator_voting_power == 0 {
            warn!(
                "Received vote with no voting power, from {}",
                round_timeout.author()
            );
        }
        let cur_epoch = round_timeout.epoch();
        let cur_round = round_timeout.round();

        counters::CONSENSUS_CURRENT_ROUND_TIMEOUT_VOTED_POWER
            .with_label_values(&[&round_timeout.author().to_string()])
            .set(validator_voting_power as f64);
        counters::CONSENSUS_LAST_TIMEOUT_VOTE_EPOCH
            .with_label_values(&[&round_timeout.author().to_string()])
            .set(cur_epoch as i64);
        counters::CONSENSUS_LAST_TIMEOUT_VOTE_ROUND
            .with_label_values(&[&round_timeout.author().to_string()])
            .set(cur_round as i64);

        let two_chain_votes = self
            .maybe_2chain_timeout_votes
            .get_or_insert_with(|| TwoChainTimeoutVotes::new(timeout.clone()));
        two_chain_votes.add(
            round_timeout.author(),
            timeout.clone(),
            signature.clone(),
            round_timeout.reason().clone(),
        );

        let partial_tc = two_chain_votes.partial_2chain_tc_mut();
        let tc_voting_power =
            match validator_verifier.check_voting_power(partial_tc.signers(), true) {
                Ok(_) => {
                    return match partial_tc.aggregate_signatures(validator_verifier) {
                        Ok(tc_with_sig) => {
                            VoteReceptionResult::New2ChainTimeoutCertificate(Arc::new(tc_with_sig))
                        },
                        Err(e) => VoteReceptionResult::ErrorAggregatingTimeoutCertificate(e),
                    };
                },
                Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => voting_power,
                Err(error) => {
                    error!(
                        "MUST_FIX: 2-chain timeout vote received could not be added: {}, vote: {}",
                        error, timeout
                    );
                    return VoteReceptionResult::ErrorAddingVote(error);
                },
            };

        // 收到 f+1 timeout voting power 时 echo timeout。
        if !self.echo_timeout {
            let f_plus_one = validator_verifier.total_voting_power()
                - validator_verifier.quorum_voting_power()
                + 1;
            if tc_voting_power >= f_plus_one {
                self.echo_timeout = true;
                return VoteReceptionResult::EchoTimeout(tc_voting_power);
            }
        }

        //
        // 尚未形成 TC，返回当前 TC voting power。
        //

        VoteReceptionResult::VoteAdded(tc_voting_power)
    }

    /// 插入 vote；如果 vote 有效且能形成证书，优先返回 QC，其次返回 TC。
    pub fn insert_vote(
        &mut self,
        vote: &Vote,
        validator_verifier: &ValidatorVerifier,
    ) -> VoteReceptionResult {
        // 从 vote 派生聚合 key。
        let li_digest = vote.ledger_info().hash();

        //
        // 1. 检查该 author 是否已经在本 round 投过票。
        //

        if let Some((previously_seen_vote, previous_li_digest)) =
            self.author_to_vote.get(&vote.author())
        {
            // 是否是同一个 vote？
            if &li_digest == previous_li_digest {
                // 之前已经见过等价 vote。
                let new_timeout_vote = vote.is_timeout() && !previously_seen_vote.is_timeout();
                if !new_timeout_vote {
                    // 不是新增 timeout 签名的 vote。
                    return VoteReceptionResult::DuplicateVote;
                }
            } else {
                // 同一 author 在同一 round 对不同结果投票。
                error!(
                    SecurityEvent::ConsensusEquivocatingVote,
                    remote_peer = vote.author(),
                    vote = vote,
                    previous_vote = previously_seen_vote
                );

                return VoteReceptionResult::EquivocateVote;
            }
        }

        //
        // 2. 保存新 vote；如果是为已有 vote 补 timeout 签名，则更新记录。
        //

        self.author_to_vote
            .insert(vote.author(), (vote.clone(), li_digest));

        //
        // 3. 检查是否可以形成 QC。
        //

        let len = self.li_digest_to_votes.len() + 1;
        // 取得该 vote 的 LedgerInfo 对应的签名聚合状态。
        let (hash_index, status) = self.li_digest_to_votes.entry(li_digest).or_insert_with(|| {
            (
                len,
                VoteStatus::NotEnoughVotes(SignatureAggregator::new(vote.ledger_info().clone())),
            )
        });

        let validator_voting_power = validator_verifier.get_voting_power(&vote.author());

        if validator_voting_power.is_none() {
            warn!("Received vote from an unknown author: {}", vote.author());
            return VoteReceptionResult::UnknownAuthor(vote.author());
        }
        let validator_voting_power =
            validator_voting_power.expect("Author must exist in the validator set.");
        if validator_voting_power == 0 {
            warn!("Received vote with no voting power, from {}", vote.author());
        }
        let cur_epoch = vote.vote_data().proposed().epoch() as i64;
        let cur_round = vote.vote_data().proposed().round() as i64;
        counters::CONSENSUS_CURRENT_ROUND_QUORUM_VOTING_POWER
            .set(validator_verifier.quorum_voting_power() as f64);

        if !vote.is_timeout() {
            counters::CONSENSUS_CURRENT_ROUND_VOTED_POWER
                .with_label_values(&[&vote.author().to_string(), &hash_index_to_str(*hash_index)])
                .set(validator_voting_power as f64);
            counters::CONSENSUS_LAST_VOTE_EPOCH
                .with_label_values(&[&vote.author().to_string()])
                .set(cur_epoch);
            counters::CONSENSUS_LAST_VOTE_ROUND
                .with_label_values(&[&vote.author().to_string()])
                .set(cur_round);
        }

        let voting_power = match status {
            VoteStatus::EnoughVotes(li_with_sig) => {
                return VoteReceptionResult::NewQuorumCertificate(Arc::new(QuorumCert::new(
                    vote.vote_data().clone(),
                    li_with_sig.clone(),
                )));
            },
            VoteStatus::NotEnoughVotes(sig_aggregator) => {
                // 将该 vote 加入签名聚合器。
                sig_aggregator.add_signature(vote.author(), vote.signature_with_status());

                // 检查是否已有足够签名形成 QC。
                match sig_aggregator.check_voting_power(validator_verifier, true) {
                    // 已达到 quorum voting power，可以形成新 QC。
                    Ok(aggregated_voting_power) => {
                        assert!(
                                aggregated_voting_power >= validator_verifier.quorum_voting_power(),
                                "QC aggregation should not be triggered if we don't have enough votes to form a QC"
                            );
                        let verification_result = {
                            let _timer = counters::VERIFY_MSG
                                .with_label_values(&["vote_aggregate_and_verify"])
                                .start_timer();

                            sig_aggregator.aggregate_and_verify(validator_verifier).map(
                                |(ledger_info, aggregated_sig)| {
                                    LedgerInfoWithSignatures::new(ledger_info, aggregated_sig)
                                },
                            )
                        };
                        match verification_result {
                            Ok(ledger_info_with_sig) => {
                                *status = VoteStatus::EnoughVotes(ledger_info_with_sig.clone());
                                return VoteReceptionResult::NewQuorumCertificate(Arc::new(
                                    QuorumCert::new(vote.vote_data().clone(), ledger_info_with_sig),
                                ));
                            },
                            Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => {
                                voting_power
                            },
                            Err(e) => return VoteReceptionResult::ErrorAggregatingSignature(e),
                        }
                    },

                    // voting power 不足。
                    Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => voting_power,

                    // 其他验证错误。
                    Err(error) => {
                        error!(
                            "MUST_FIX: vote received could not be added: {}, vote: {}",
                            error, vote
                        );
                        return VoteReceptionResult::ErrorAddingVote(error);
                    },
                }
            },
        };

        //
        // 4. 未能形成 QC，继续检查是否可以形成 TC。
        //

        if let Some((timeout, signature)) = vote.two_chain_timeout() {
            counters::CONSENSUS_CURRENT_ROUND_TIMEOUT_VOTED_POWER
                .with_label_values(&[&vote.author().to_string()])
                .set(validator_voting_power as f64);
            counters::CONSENSUS_LAST_TIMEOUT_VOTE_EPOCH
                .with_label_values(&[&vote.author().to_string()])
                .set(cur_epoch);
            counters::CONSENSUS_LAST_TIMEOUT_VOTE_ROUND
                .with_label_values(&[&vote.author().to_string()])
                .set(cur_round);

            let two_chain_votes = self
                .maybe_2chain_timeout_votes
                .get_or_insert_with(|| TwoChainTimeoutVotes::new(timeout.clone()));
            two_chain_votes.add(
                vote.author(),
                timeout.clone(),
                signature.clone(),
                RoundTimeoutReason::Unknown,
            );

            let partial_tc = two_chain_votes.partial_2chain_tc_mut();
            let tc_voting_power =
                match validator_verifier.check_voting_power(partial_tc.signers(), true) {
                    Ok(_) => {
                        return match partial_tc.aggregate_signatures(validator_verifier) {
                            Ok(tc_with_sig) => VoteReceptionResult::New2ChainTimeoutCertificate(
                                Arc::new(tc_with_sig),
                            ),
                            Err(e) => VoteReceptionResult::ErrorAggregatingTimeoutCertificate(e),
                        };
                    },
                    Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => voting_power,
                    Err(error) => {
                        error!(
                        "MUST_FIX: 2-chain timeout vote received could not be added: {}, vote: {}",
                        error, vote
                    );
                        return VoteReceptionResult::ErrorAddingVote(error);
                    },
                };

            // 收到 f+1 timeout voting power 时 echo timeout。
            if !self.echo_timeout {
                let f_plus_one = validator_verifier.total_voting_power()
                    - validator_verifier.quorum_voting_power()
                    + 1;
                if tc_voting_power >= f_plus_one {
                    self.echo_timeout = true;
                    return VoteReceptionResult::EchoTimeout(tc_voting_power);
                }
            }
        }

        //
        // 5. QC/TC 都未形成，返回当前 QC voting power。
        //

        VoteReceptionResult::VoteAdded(voting_power)
    }

    pub fn drain_votes(&mut self) -> (Vec<(HashValue, VoteStatus)>, Option<TwoChainTimeoutVotes>) {
        for (hash_index, _) in self.li_digest_to_votes.values() {
            let hash_index_str = hash_index_to_str(*hash_index);
            for author in self.author_to_vote.keys() {
                counters::CONSENSUS_CURRENT_ROUND_VOTED_POWER
                    .with_label_values(&[&author.to_string(), &hash_index_str])
                    .set(0_f64);
            }
        }
        if let Some(votes) = &self.maybe_2chain_timeout_votes {
            for author in votes.partial_2chain_tc.signers() {
                counters::CONSENSUS_CURRENT_ROUND_TIMEOUT_VOTED_POWER
                    .with_label_values(&[&author.to_string()])
                    .set(0_f64);
            }
        }

        (
            self.li_digest_to_votes
                .drain()
                .map(|(key, (_, vote_status))| (key, vote_status))
                .collect(),
            self.maybe_2chain_timeout_votes.take(),
        )
    }
}

fn hash_index_to_str(hash_index: usize) -> String {
    if hash_index <= 2 {
        hash_index.to_string()
    } else {
        "other".to_string()
    }
}

//
// 便于日志输出的 trait 实现。
//

impl fmt::Display for PendingVotes {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "PendingVotes: [")?;

        for (li_digest, (_, status)) in self.li_digest_to_votes.iter() {
            match status {
                VoteStatus::EnoughVotes(_li) => {
                    write!(f, "LI {} has aggregated QC", li_digest)?;
                },
                VoteStatus::NotEnoughVotes(sig_aggregator) => {
                    write!(
                        f,
                        "LI {} has {} verified votes, {} unverified votes",
                        li_digest,
                        sig_aggregator.verified_voters().count(),
                        sig_aggregator.unverified_voters().count(),
                    )?;
                },
            }
        }

        // 收集 timeout votes。
        let timeout_votes = self
            .maybe_2chain_timeout_votes
            .as_ref()
            .map(|votes| votes.partial_2chain_tc.signers().collect::<Vec<_>>());

        if let Some(authors) = timeout_votes {
            write!(f, "{} timeout {:?}", authors.len(), authors)?;
        }

        write!(f, "]")
    }
}

//
// 测试。
//

#[cfg(test)]
mod tests {
    use super::{PendingVotes, VoteReceptionResult, VoteStatus};
    use aptos_consensus_types::{
        block::block_test_utils::certificate_for_genesis, vote::Vote, vote_data::VoteData,
    };
    use aptos_crypto::{bls12381, hash::CryptoHash, HashValue};
    use aptos_types::{
        aggregate_signature::PartialSignatures, block_info::BlockInfo, ledger_info::LedgerInfo,
        validator_verifier::random_validator_verifier,
    };
    use itertools::Itertools;

    /// 创建 epoch 1、round 1 的随机 ledger info。
    fn random_ledger_info() -> LedgerInfo {
        LedgerInfo::new(
            BlockInfo::new(1, 0, HashValue::random(), HashValue::random(), 0, 0, None),
            HashValue::random(),
        )
    }

    /// 创建 epoch 1、round 1 的随机 VoteData，扩展 epoch 1、round 0 的随机 block。
    fn random_vote_data() -> VoteData {
        VoteData::new(BlockInfo::random(1), BlockInfo::random(0))
    }

    #[test]
    /// 验证 votes 会按 LedgerInfo digest 正确聚合为 QC。
    fn test_qc_aggregation() {
        ::aptos_logger::Logger::init_for_testing();

        // 设置 4 个 validators。
        let (signers, validator_verifier) = random_validator_verifier(4, Some(2), false);
        let mut pending_votes = PendingVotes::new();

        // 创建来自 validator[0] 的随机 vote。
        let li1 = random_ledger_info();
        let vote_data_1 = random_vote_data();
        let vote_data_1_author_0 =
            Vote::new(vote_data_1, signers[0].author(), li1, &signers[0]).unwrap();

        // 首次加入新 vote -> VoteAdded。
        assert_eq!(
            pending_votes.insert_vote(&vote_data_1_author_0, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );

        // 同一 author 为同一结果投票 -> DuplicateVote。
        assert_eq!(
            pending_votes.insert_vote(&vote_data_1_author_0, &validator_verifier),
            VoteReceptionResult::DuplicateVote
        );

        // 同一 author 为不同结果投票 -> EquivocateVote。
        let li2 = random_ledger_info();
        let vote_data_2 = random_vote_data();
        let vote_data_2_author_0 = Vote::new(
            vote_data_2.clone(),
            signers[0].author(),
            li2.clone(),
            &signers[0],
        )
        .unwrap();
        assert_eq!(
            pending_votes.insert_vote(&vote_data_2_author_0, &validator_verifier),
            VoteReceptionResult::EquivocateVote
        );

        // 不同 author 为不同结果投票 -> VoteAdded。
        let vote_data_2_author_1 = Vote::new(
            vote_data_2.clone(),
            signers[1].author(),
            li2.clone(),
            &signers[1],
        )
        .unwrap();
        assert_eq!(
            pending_votes.insert_vote(&vote_data_2_author_1, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );

        // 同一 ledger info 获得足够 votes -> NewQuorumCertificate。
        let vote_data_2_author_2 =
            Vote::new(vote_data_2, signers[2].author(), li2, &signers[2]).unwrap();
        match pending_votes.insert_vote(&vote_data_2_author_2, &validator_verifier) {
            VoteReceptionResult::NewQuorumCertificate(qc) => {
                assert!(qc
                    .ledger_info()
                    .check_voting_power(&validator_verifier)
                    .is_ok());
            },
            _ => {
                panic!("No QC formed.");
            },
        };
    }

    #[test]
    fn test_qc_aggregation_with_unverified_votes() {
        ::aptos_logger::Logger::init_for_testing();

        // 设置 validators。
        let (signers, validator_verifier) = random_validator_verifier(7, Some(3), false);
        let mut pending_votes = PendingVotes::new();

        // 创建来自 validator[0] 的随机 vote。
        let mut li = random_ledger_info();
        let vote_data = random_vote_data();
        li.set_consensus_data_hash(vote_data.hash());
        let li_hash = li.hash();

        let mut partial_sigs = PartialSignatures::empty();

        let vote_0 = Vote::new(
            vote_data.clone(),
            signers[0].author(),
            li.clone(),
            &signers[0],
        )
        .unwrap();

        let vote_1 = Vote::new(
            vote_data.clone(),
            signers[1].author(),
            li.clone(),
            &signers[1],
        )
        .unwrap();

        let vote_2 = Vote::new_with_signature(
            vote_data.clone(),
            signers[2].author(),
            li.clone(),
            bls12381::Signature::dummy_signature(),
        );

        let vote_3 = Vote::new(
            vote_data.clone(),
            signers[3].author(),
            li.clone(),
            &signers[3],
        )
        .unwrap();

        let vote_4 = Vote::new(
            vote_data.clone(),
            signers[4].author(),
            li.clone(),
            &signers[4],
        )
        .unwrap();

        // 首次加入新 vote -> VoteAdded。
        assert_eq!(
            pending_votes.insert_vote(&vote_0, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );
        partial_sigs.add_signature(signers[0].author(), vote_0.signature().clone());

        // 同一 author 为同一结果投票 -> DuplicateVote。
        assert_eq!(
            pending_votes.insert_vote(&vote_0, &validator_verifier),
            VoteReceptionResult::DuplicateVote
        );

        assert_eq!(
            pending_votes.insert_vote(&vote_1, &validator_verifier),
            VoteReceptionResult::VoteAdded(2)
        );
        partial_sigs.add_signature(signers[1].author(), vote_1.signature().clone());

        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 0);

        assert_eq!(
            pending_votes.insert_vote(&vote_2, &validator_verifier),
            VoteReceptionResult::VoteAdded(2)
        );

        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 1);
        let (_, vote_status) = pending_votes.li_digest_to_votes.get(&li_hash).unwrap();
        match vote_status {
            VoteStatus::NotEnoughVotes(sig_aggregator) => {
                assert_eq!(sig_aggregator.verified_voters().count(), 2);
                assert_eq!(sig_aggregator.unverified_voters().count(), 0);
            },
            _ => {
                panic!("QC should not be formed yet.");
            },
        }

        partial_sigs.add_signature(signers[3].author(), vote_3.signature().clone());
        let aggregated_sig = validator_verifier
            .aggregate_signatures(partial_sigs.signatures_iter())
            .unwrap();
        match pending_votes.insert_vote(&vote_3, &validator_verifier) {
            VoteReceptionResult::NewQuorumCertificate(qc) => {
                assert!(qc
                    .ledger_info()
                    .check_voting_power(&validator_verifier)
                    .is_ok());
                assert_eq!(
                    qc.ledger_info().signatures().clone(),
                    aggregated_sig.clone()
                );
            },
            _ => {
                panic!("No QC formed.");
            },
        };

        match pending_votes.insert_vote(&vote_4, &validator_verifier) {
            VoteReceptionResult::NewQuorumCertificate(qc) => {
                assert!(qc
                    .ledger_info()
                    .check_voting_power(&validator_verifier)
                    .is_ok());
                assert_eq!(
                    qc.ledger_info().signatures().clone(),
                    aggregated_sig.clone()
                );
            },
            _ => {
                panic!("No QC formed.");
            },
        };

        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 1);
    }

    #[test]
    fn test_2chain_tc_aggregation() {
        ::aptos_logger::Logger::init_for_testing();

        // 设置 4 个 validators。
        let (signers, validator_verifier) = random_validator_verifier(4, None, false);
        let mut pending_votes = PendingVotes::new();

        // 提交来自 validator[0] 的新 vote -> VoteAdded。
        let li0 = random_ledger_info();
        let vote0 = random_vote_data();
        let mut vote0_author_0 = Vote::new(vote0, signers[0].author(), li0, &signers[0]).unwrap();

        assert_eq!(
            pending_votes.insert_vote(&vote0_author_0, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );

        // 提交同一 vote，但补充 timeout 签名 -> VoteAdded。
        let timeout = vote0_author_0.generate_2chain_timeout(certificate_for_genesis());
        let signature = timeout.sign(&signers[0]).unwrap();
        vote0_author_0.add_2chain_timeout(timeout, signature);

        assert_eq!(
            pending_votes.insert_vote(&vote0_author_0, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );

        // 另一个 block 的 vote 如果没有 timeout 签名，不能形成 TC。
        let li1 = random_ledger_info();
        let vote1 = random_vote_data();
        let mut vote1_author_1 = Vote::new(vote1, signers[1].author(), li1, &signers[1]).unwrap();
        assert_eq!(
            pending_votes.insert_vote(&vote1_author_1, &validator_verifier),
            VoteReceptionResult::VoteAdded(1)
        );

        // 如果该 vote 现在补充 timeout 签名 -> EchoTimeout。
        let timeout = vote1_author_1.generate_2chain_timeout(certificate_for_genesis());
        let signature = timeout.sign(&signers[1]).unwrap();
        vote1_author_1.add_2chain_timeout(timeout, signature);
        match pending_votes.insert_vote(&vote1_author_1, &validator_verifier) {
            VoteReceptionResult::EchoTimeout(voting_power) => {
                assert_eq!(voting_power, 2);
            },
            _ => {
                panic!("Should echo timeout");
            },
        };

        let li2 = random_ledger_info();
        let vote2 = random_vote_data();
        let mut vote2_author_2 = Vote::new(vote2, signers[2].author(), li2, &signers[2]).unwrap();

        // 如果该 vote 现在补充 timeout 签名 -> NewTimeoutCertificate。
        let timeout = vote2_author_2.generate_2chain_timeout(certificate_for_genesis());
        let signature = timeout.sign(&signers[2]).unwrap();
        vote2_author_2.add_2chain_timeout(timeout, signature);
        match pending_votes.insert_vote(&vote2_author_2, &validator_verifier) {
            VoteReceptionResult::New2ChainTimeoutCertificate(tc) => {
                assert!(validator_verifier
                    .check_voting_power(
                        tc.signatures_with_rounds()
                            .get_voters(
                                &validator_verifier
                                    .get_ordered_account_addresses_iter()
                                    .collect_vec()
                            )
                            .iter(),
                        true
                    )
                    .is_ok());
            },
            _ => {
                panic!("Should form TC");
            },
        };
    }
}
