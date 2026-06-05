// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::proposer_election::ProposerElection;
use aptos_consensus_types::{
    block::Block,
    common::{Author, Round},
};
use aptos_crypto::HashValue;
use aptos_infallible::Mutex;
use aptos_logger::{error, warn, SecurityEvent};
use std::{cmp::Ordering, sync::Arc};

// `ProposerElection` 的安全包装层：记录每个 round 已接受的 proposal，
// 拒绝同一 leader 在同一 round 提出不同 block。
pub struct UnequivocalProposerElection {
    proposer_election: Arc<dyn ProposerElection + Send + Sync>,
    already_proposed: Mutex<(Round, HashValue)>,
}

impl ProposerElection for UnequivocalProposerElection {
    fn get_valid_proposer(&self, round: Round) -> Author {
        self.proposer_election.get_valid_proposer(round)
    }

    fn get_voting_power_participation_ratio(&self, round: Round) -> f64 {
        self.proposer_election
            .get_voting_power_participation_ratio(round)
    }
}

impl UnequivocalProposerElection {
    pub fn new(proposer_election: Arc<dyn ProposerElection + Send + Sync>) -> Self {
        Self {
            proposer_election,
            already_proposed: Mutex::new((0, HashValue::zero())),
        }
    }

    // 判断 proposal 是否有效：
    // - author 是该 round 的合法 proposer；
    // - proposer 在该 round 首次提交这个 block；
    // - proposal 不是旧 round 的过期消息。
    pub fn is_valid_proposal(&self, block: &Block) -> bool {
        block.author().is_some_and(|author| {
            let valid_author = self.is_valid_proposer(author, block.round());
            if !valid_author {
                warn!(
                    SecurityEvent::InvalidConsensusProposal,
                    "Proposal is not from valid author {}, expected {} for round {} and id {}",
                    author,
                    self.get_valid_proposer(block.round()),
                    block.round(),
                    block.id()
                );

                return false;
            }
            let mut already_proposed = self.already_proposed.lock();
            // 检测 leader 是否在同一 round 内提出多个不同 block。
            match block.round().cmp(&already_proposed.0) {
                Ordering::Greater => {
                    already_proposed.0 = block.round();
                    already_proposed.1 = block.id();
                    true
                },
                Ordering::Equal => {
                    if already_proposed.1 != block.id() {
                        error!(
                            SecurityEvent::InvalidConsensusProposal,
                            "Multiple proposals from {} for round {}: {} and {}",
                            author,
                            block.round(),
                            already_proposed.1,
                            block.id()
                        );
                        false
                    } else {
                        true
                    }
                },
                Ordering::Less => false,
            }
        })
    }
}
