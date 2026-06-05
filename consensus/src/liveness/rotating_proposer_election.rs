// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::liveness::proposer_election::ProposerElection;
use aptos_consensus_types::common::{Author, Round};

/// 按 round-robin 将 round 映射到 proposer。
///
/// 固定 proposer 下，唯一 proposer 宕机会直接损害 liveness；轮换 proposer
/// 把机器故障或 Byzantine proposer 的影响分散到其负责的 round。
pub struct RotatingProposer {
    // proposer 轮换顺序；所有诚实副本必须使用同一顺序。
    proposers: Vec<Author>,
    // 同一 proposer 连续负责的 round 数。
    contiguous_rounds: u32,
}

/// 为 mock 固定 proposer 选出唯一 leader。
pub fn choose_leader(peers: Vec<Author>) -> Author {
    // 临时测试策略：选择最小 PeerId 作为 proposer。
    peers.into_iter().min().expect("No trusted peers found!")
}

impl RotatingProposer {
    /// 当列表中只有一个 proposer 时，行为等价于固定 proposer。
    pub fn new(proposers: Vec<Author>, contiguous_rounds: u32) -> Self {
        Self {
            proposers,
            contiguous_rounds,
        }
    }
}

impl ProposerElection for RotatingProposer {
    fn get_valid_proposer(&self, round: Round) -> Author {
        self.proposers
            [((round / u64::from(self.contiguous_rounds)) % self.proposers.len() as u64) as usize]
    }
}
