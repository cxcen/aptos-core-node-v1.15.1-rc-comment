// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::proposer_election::ProposerElection;
use crate::counters::PROPOSER_ELECTION_DURATION;
use aptos_consensus_types::common::{Author, Round};
use aptos_infallible::Mutex;
use aptos_logger::prelude::debug;
use std::collections::BTreeMap;

// `ProposerElection` 的缓存包装层。`get_valid_proposer` 可能读取历史声誉并计算权重，
// 同一 round 只应计算一次，避免主循环内重复付出成本。
pub struct CachedProposerElection {
    epoch: u64,
    proposer_election: Box<dyn ProposerElection + Send + Sync>,
    // 使用 BTreeMap 是因为调用方需要按 round 保留固定窗口。LRU 会按访问顺序淘汰，
    // 可能删除之后仍需要回看的 round。
    recent_elections: Mutex<BTreeMap<Round, (Author, f64)>>,
    window: usize,
}

impl CachedProposerElection {
    pub fn new(
        epoch: u64,
        proposer_election: Box<dyn ProposerElection + Send + Sync>,
        window: usize,
    ) -> Self {
        Self {
            epoch,
            proposer_election,
            recent_elections: Mutex::new(BTreeMap::new()),
            window,
        }
    }

    pub fn get_or_compute_entry(&self, round: Round) -> (Author, f64) {
        let mut recent_elections = self.recent_elections.lock();

        if round > self.window as u64 {
            *recent_elections = recent_elections.split_off(&(round - self.window as u64));
        }

        *recent_elections.entry(round).or_insert_with(|| {
            let _timer = PROPOSER_ELECTION_DURATION.start_timer();
            let result = self
                .proposer_election
                .get_valid_proposer_and_voting_power_participation_ratio(round);
            debug!(
                "ProposerElection for epoch {} and round {}: {:?}",
                self.epoch, round, result
            );
            result
        })
    }
}

impl ProposerElection for CachedProposerElection {
    fn get_valid_proposer(&self, round: Round) -> Author {
        self.get_or_compute_entry(round).0
    }

    fn get_voting_power_participation_ratio(&self, round: Round) -> f64 {
        self.get_or_compute_entry(round).1
    }
}
