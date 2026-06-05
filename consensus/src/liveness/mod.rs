// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识活性模块。
//!
//! 这里聚合 leader 选择、proposal 生成、round 推进和 proposal 状态追踪。模块只
//! 负责“何时由谁提案、何时进入下一轮”的活性策略；投票安全、执行提交和持久化
//! 不在这里做最终裁决。各 proposer election 实现必须只影响 leader 排序和选择，
//! 不能绕过 SafetyRules 或 block storage 的安全不变量。

pub(crate) mod cached_proposer_election;
pub(crate) mod leader_reputation;
pub(crate) mod proposal_generator;
pub(crate) mod proposal_status_tracker;
pub(crate) mod proposer_election;
pub(crate) mod rotating_proposer_election;
pub(crate) mod round_proposer_election;
pub(crate) mod round_state;
pub(crate) mod unequivocal_proposer_election;

#[cfg(test)]
mod cached_proposer_election_test;
#[cfg(test)]
mod leader_reputation_test;
#[cfg(test)]
mod rotating_proposer_test;
#[cfg(test)]
mod round_proposer_test;
#[cfg(test)]
mod round_state_test;
#[cfg(test)]
mod unequivocal_proposer_election_test;
