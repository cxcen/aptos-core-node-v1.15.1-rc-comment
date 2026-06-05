// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::liveness::proposer_election::ProposerElection;
use aptos_consensus_types::common::{Author, Round};
use std::collections::HashMap;

/// 使用显式表将 round 映射到 proposer。
pub struct RoundProposer {
    // 预定义的 per-round proposer 表。
    proposers: HashMap<Round, Author>,
    // 某个 round 未配置 proposer 时使用的默认 proposer；测试中通常固定为第一个 proposer。
    default_proposer: Author,
}

impl RoundProposer {
    pub fn new(proposers: HashMap<Round, Author>, default_proposer: Author) -> Self {
        Self {
            proposers,
            default_proposer,
        }
    }
}

impl ProposerElection for RoundProposer {
    fn get_valid_proposer(&self, round: Round) -> Author {
        match self.proposers.get(&round) {
            None => self.default_proposer,
            Some(round_proposer) => *round_proposer,
        }
    }
}
