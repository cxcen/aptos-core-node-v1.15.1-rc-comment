// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! DAG anchor 选择接口和实现集合。
//!
//! `OrderRule` 通过这里选择每个 anchor round 的候选 author，并在 commit event 回放时更新
//! reputation。实现必须只依赖已提交历史或确定性 round 规则，不能读取未验证的网络消息。

use crate::{dag::storage::CommitEvent, liveness::leader_reputation::VotingPowerRatio};
use aptos_consensus_types::common::{Author, Round};

/// 为给定 round 选择 anchor author，并接收已提交 anchor 的反馈。
pub trait AnchorElection: Send + Sync {
    fn get_anchor(&self, round: Round) -> Author;

    fn update_reputation(&self, commit_event: CommitEvent);
}

/// 向 proposal backoff 暴露历史参与度。
///
/// 返回值只影响提案节奏和 payload 限制，不改变已经排序 block 的执行义务。
pub trait CommitHistory: Send + Sync {
    fn get_voting_power_participation_ratio(&self, round: Round) -> VotingPowerRatio;
}

mod leader_reputation_adapter;
mod round_robin;

pub use leader_reputation_adapter::{LeaderReputationAdapter, MetadataBackendAdapter};
pub use round_robin::RoundRobinAnchorElection;
