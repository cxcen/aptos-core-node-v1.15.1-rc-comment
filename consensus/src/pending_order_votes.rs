// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::counters;
use aptos_consensus_types::{common::Author, order_vote::OrderVote, quorum_cert::QuorumCert};
use aptos_crypto::{hash::CryptoHash, HashValue};
use aptos_logger::prelude::*;
use aptos_types::{
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures, SignatureAggregator},
    validator_verifier::{ValidatorVerifier, VerifyError},
};
use std::{collections::HashMap, sync::Arc};

/// order vote 处理结果；验证类失败通过枚举中的错误分支返回。
#[derive(Debug, PartialEq, Eq)]
pub enum OrderVoteReceptionResult {
    /// vote 已加入，但尚未形成 order certificate；返回当前累计 voting power。
    VoteAdded(u128),
    /// 加入该 vote 后刚形成 order certificate。
    /// 返回新建的 order certificate 以及它所基于的 QC。
    NewLedgerInfoWithSignatures((Arc<QuorumCert>, LedgerInfoWithSignatures)),
    /// 加入 vote 时发生验证问题。
    ErrorAddingVote(VerifyError),
    /// 聚合签名时发生错误。
    ErrorAggregatingSignature(VerifyError),
    /// order vote author 不在当前 validator set 中。
    UnknownAuthor(Author),
}

#[derive(Debug, PartialEq, Eq)]
enum OrderVoteStatus {
    EnoughVotes(LedgerInfoWithSignatures),
    NotEnoughVotes(SignatureAggregator<LedgerInfo>),
}

/// 最近若干 round 的 order vote 聚合状态。
pub struct PendingOrderVotes {
    /// LedgerInfo digest 到签名聚合状态的映射。
    ///
    /// 状态缓存是否已有足够 vote 形成 order certificate，并保存这些 order vote
    /// 所认证的 QC。
    li_digest_to_votes:
        HashMap<HashValue /* LedgerInfo digest */, (QuorumCert, OrderVoteStatus)>,
}

impl PendingOrderVotes {
    /// 创建空的 order vote 聚合状态。
    pub fn new() -> Self {
        Self {
            li_digest_to_votes: HashMap::new(),
        }
    }

    pub fn exists(&self, li_digest: &HashValue) -> bool {
        self.li_digest_to_votes.contains_key(li_digest)
    }

    /// 将 order vote 加入待聚合集合。
    // TODO: 评估这里是否需要增加指标。
    pub fn insert_order_vote(
        &mut self,
        order_vote: &OrderVote,
        validator_verifier: &ValidatorVerifier,
        verified_quorum_cert: Option<QuorumCert>,
    ) -> OrderVoteReceptionResult {
        // 从 order vote 派生聚合 key。
        let li_digest = order_vote.ledger_info().hash();

        // 取得该 order vote 对应 LedgerInfo 的签名聚合状态。
        let (quorum_cert, status) = self.li_digest_to_votes.entry(li_digest).or_insert_with(|| {
            // 首次看到该 LedgerInfo 时创建聚合器，并保存其基础 QC。
            (
                verified_quorum_cert.expect(
                    "Quorum Cert is expected when creating a new entry in pending order votes",
                ),
                OrderVoteStatus::NotEnoughVotes(SignatureAggregator::new(
                    order_vote.ledger_info().clone(),
                )),
            )
        });

        match status {
            OrderVoteStatus::EnoughVotes(li_with_sig) => {
                // 该 LedgerInfo 已有足够 vote，直接返回缓存结果。
                OrderVoteReceptionResult::NewLedgerInfoWithSignatures((
                    Arc::new(quorum_cert.clone()),
                    li_with_sig.clone(),
                ))
            },
            OrderVoteStatus::NotEnoughVotes(sig_aggregator) => {
                // 该 LedgerInfo 尚未达到足够 voting power，继续聚合。
                let validator_voting_power =
                    validator_verifier.get_voting_power(&order_vote.author());
                if validator_voting_power.is_none() {
                    warn!(
                        "Received order vote from an unknown author: {}",
                        order_vote.author()
                    );
                    return OrderVoteReceptionResult::UnknownAuthor(order_vote.author());
                }
                let validator_voting_power =
                    validator_voting_power.expect("Author must exist in the validator set.");

                if validator_voting_power == 0 {
                    warn!(
                        "Received vote with no voting power, from {}",
                        order_vote.author()
                    );
                }
                sig_aggregator
                    .add_signature(order_vote.author(), order_vote.signature_with_status());
                match sig_aggregator.check_voting_power(validator_verifier, true) {
                    Ok(aggregated_voting_power) => {
                        assert!(
                            aggregated_voting_power >= validator_verifier.quorum_voting_power(),
                            "QC aggregation should not be triggered if we don't have enough votes to form a QC"
                        );
                        let verification_result = {
                            let _timer = counters::VERIFY_MSG
                                .with_label_values(&["order_vote_aggregate_and_verify"])
                                .start_timer();
                            sig_aggregator.aggregate_and_verify(validator_verifier).map(
                                |(ledger_info, aggregated_sig)| {
                                    LedgerInfoWithSignatures::new(ledger_info, aggregated_sig)
                                },
                            )
                        };
                        match verification_result {
                            Ok(ledger_info_with_sig) => {
                                *status =
                                    OrderVoteStatus::EnoughVotes(ledger_info_with_sig.clone());
                                OrderVoteReceptionResult::NewLedgerInfoWithSignatures((
                                    Arc::new(quorum_cert.clone()),
                                    ledger_info_with_sig,
                                ))
                            },
                            Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => {
                                OrderVoteReceptionResult::VoteAdded(voting_power)
                            },
                            Err(e) => OrderVoteReceptionResult::ErrorAggregatingSignature(e),
                        }
                    },
                    Err(VerifyError::TooLittleVotingPower { voting_power, .. }) => {
                        OrderVoteReceptionResult::VoteAdded(voting_power)
                    },
                    Err(error) => {
                        error!(
                            "MUST_FIX: order vote received could not be added: {}, order vote: {}",
                            error, order_vote
                        );
                        OrderVoteReceptionResult::ErrorAddingVote(error)
                    },
                }
            },
        }
    }

    // 移除不高于 `highest_ordered_round` 的旧 order votes。
    pub fn garbage_collect(&mut self, highest_ordered_round: u64) {
        self.li_digest_to_votes
            .retain(|_, (_, status)| match status {
                OrderVoteStatus::EnoughVotes(li_with_sig) => {
                    li_with_sig.ledger_info().round() > highest_ordered_round
                },
                OrderVoteStatus::NotEnoughVotes(sig_aggregator) => {
                    sig_aggregator.data().round() > highest_ordered_round
                },
            });
    }

    pub fn has_enough_order_votes(&self, ledger_info: &LedgerInfo) -> bool {
        let li_digest = ledger_info.hash();
        if let Some((_, OrderVoteStatus::EnoughVotes(_))) = self.li_digest_to_votes.get(&li_digest)
        {
            return true;
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::{OrderVoteReceptionResult, OrderVoteStatus, PendingOrderVotes};
    use aptos_consensus_types::{order_vote::OrderVote, quorum_cert::QuorumCert};
    use aptos_crypto::{bls12381, hash::CryptoHash, HashValue};
    use aptos_types::{
        aggregate_signature::PartialSignatures, block_info::BlockInfo, ledger_info::LedgerInfo,
        validator_verifier::random_validator_verifier,
    };

    /// 创建 epoch 1、round 1 的随机 ledger info。
    fn random_ledger_info() -> LedgerInfo {
        LedgerInfo::new(
            BlockInfo::new(1, 0, HashValue::random(), HashValue::random(), 0, 0, None),
            HashValue::random(),
        )
    }

    #[test]
    fn order_vote_aggregation() {
        ::aptos_logger::Logger::init_for_testing();
        // 设置 4 个 validators。
        let (signers, verifier) = random_validator_verifier(4, Some(2), false);

        let mut pending_order_votes = PendingOrderVotes::new();

        // 创建来自 validator[0] 的随机 order vote。
        let li1 = random_ledger_info();
        let qc = QuorumCert::dummy();
        let order_vote_1_author_0 = OrderVote::new_with_signature(
            signers[0].author(),
            li1.clone(),
            signers[0].sign(&li1).expect("Unable to sign ledger info"),
        );

        // 首次加入新 order vote -> VoteAdded。
        assert_eq!(
            pending_order_votes.insert_order_vote(
                &order_vote_1_author_0,
                &verifier,
                Some(qc.clone())
            ),
            OrderVoteReceptionResult::VoteAdded(1)
        );

        // 同一 author 为同一结果投票 -> VoteAdded。
        assert_eq!(
            pending_order_votes.insert_order_vote(&order_vote_1_author_0, &verifier, None),
            OrderVoteReceptionResult::VoteAdded(1)
        );

        // 不同 author 为不同结果投票 -> VoteAdded。
        let li2 = random_ledger_info();
        let order_vote_2_author_1 = OrderVote::new_with_signature(
            signers[1].author(),
            li2.clone(),
            signers[1].sign(&li2).expect("Unable to sign ledger info"),
        );
        assert_eq!(
            pending_order_votes.insert_order_vote(
                &order_vote_2_author_1,
                &verifier,
                Some(qc.clone())
            ),
            OrderVoteReceptionResult::VoteAdded(1)
        );

        assert!(!pending_order_votes.has_enough_order_votes(&li1));
        assert!(!pending_order_votes.has_enough_order_votes(&li2));

        let order_vote_2_author_2 = OrderVote::new_with_signature(
            signers[2].author(),
            li2.clone(),
            signers[2].sign(&li2).expect("Unable to sign ledger info"),
        );
        match pending_order_votes.insert_order_vote(&order_vote_2_author_2, &verifier, None) {
            OrderVoteReceptionResult::NewLedgerInfoWithSignatures((_qc, li_with_sig)) => {
                assert!(li_with_sig.check_voting_power(&verifier).is_ok());
            },
            _ => {
                panic!("No QC formed.");
            },
        };
        assert!(!pending_order_votes.has_enough_order_votes(&li1));
        assert!(pending_order_votes.has_enough_order_votes(&li2));

        pending_order_votes.garbage_collect(0);
        assert!(!pending_order_votes.has_enough_order_votes(&li1));
        assert!(!pending_order_votes.has_enough_order_votes(&li2));
    }

    #[test]
    fn order_vote_aggregation_with_unverified_votes() {
        ::aptos_logger::Logger::init_for_testing();

        let (signers, verifier) = random_validator_verifier(5, Some(3), false);
        let mut pending_order_votes = PendingOrderVotes::new();
        let mut partial_signatures = PartialSignatures::empty();
        let qc = QuorumCert::dummy();

        // 创建来自 validator[0] 的随机 order vote。
        let li = random_ledger_info();
        let li_hash = li.hash();
        let vote_0 = OrderVote::new_with_signature(
            signers[0].author(),
            li.clone(),
            signers[0].sign(&li).expect("Unable to sign ledger info"),
        );
        partial_signatures.add_signature(signers[0].author(), vote_0.signature().clone());

        let vote_1 = OrderVote::new_with_signature(
            signers[1].author(),
            li.clone(),
            signers[1].sign(&li).expect("Unable to sign ledger info"),
        );
        partial_signatures.add_signature(signers[1].author(), vote_1.signature().clone());

        let vote_2 = OrderVote::new_with_signature(
            signers[2].author(),
            li.clone(),
            bls12381::Signature::dummy_signature(),
        );

        let vote_3 = OrderVote::new_with_signature(
            signers[3].author(),
            li.clone(),
            signers[3].sign(&li).expect("Unable to sign ledger info"),
        );
        partial_signatures.add_signature(signers[3].author(), vote_3.signature().clone());

        let vote_4 = OrderVote::new_with_signature(
            signers[4].author(),
            li.clone(),
            signers[4].sign(&li).expect("Unable to sign ledger info"),
        );

        assert_eq!(
            pending_order_votes.insert_order_vote(&vote_0, &verifier, Some(qc.clone())),
            OrderVoteReceptionResult::VoteAdded(1)
        );

        assert_eq!(
            pending_order_votes.insert_order_vote(&vote_0, &verifier, None),
            OrderVoteReceptionResult::VoteAdded(1)
        );

        assert_eq!(
            pending_order_votes.insert_order_vote(&vote_1, &verifier, None),
            OrderVoteReceptionResult::VoteAdded(2)
        );

        assert_eq!(verifier.pessimistic_verify_set().len(), 0);
        assert_eq!(
            pending_order_votes.insert_order_vote(&vote_2, &verifier, None),
            OrderVoteReceptionResult::VoteAdded(2)
        );
        assert_eq!(verifier.pessimistic_verify_set().len(), 1);
        let (_, order_vote_status) = pending_order_votes
            .li_digest_to_votes
            .get(&li_hash)
            .unwrap();
        match order_vote_status {
            OrderVoteStatus::NotEnoughVotes(sig_aggregator) => {
                assert_eq!(sig_aggregator.verified_voters().count(), 2);
                assert_eq!(sig_aggregator.unverified_voters().count(), 0);
            },
            _ => {
                panic!("QC should not be formed yet.");
            },
        }

        let aggregate_sig = verifier
            .aggregate_signatures(partial_signatures.signatures_iter())
            .unwrap();
        match pending_order_votes.insert_order_vote(&vote_3, &verifier, None) {
            OrderVoteReceptionResult::NewLedgerInfoWithSignatures((_qc, li_with_sig)) => {
                assert!(li_with_sig.check_voting_power(&verifier).is_ok());

                assert_eq!(li_with_sig.signatures().clone(), aggregate_sig.clone());
            },
            _ => {
                panic!("No QC formed.");
            },
        };

        match pending_order_votes.insert_order_vote(&vote_4, &verifier, None) {
            OrderVoteReceptionResult::NewLedgerInfoWithSignatures((_qc, li_with_sig)) => {
                assert!(li_with_sig.check_voting_power(&verifier).is_ok());

                assert_eq!(li_with_sig.signatures().clone(), aggregate_sig.clone());
            },
            _ => {
                panic!("No QC formed.");
            },
        };
    }
}
