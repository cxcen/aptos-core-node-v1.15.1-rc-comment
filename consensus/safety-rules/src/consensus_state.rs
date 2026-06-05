// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_consensus_types::{common::Round, safety_data::SafetyData};
use aptos_types::waypoint::Waypoint;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// SafetyRules 内部状态的公开视图，用于监控和调试。
/// 这里刻意不包含私钥等敏感数据；持久化的 SafetyData 只暴露共识安全判断需要观测的字段。
/// TODO：补充 LedgerInfo 哈希（waypoint）相关信息。
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct ConsensusState {
    safety_data: SafetyData,
    waypoint: Waypoint,
    in_validator_set: bool,
}

impl Display for ConsensusState {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "ConsensusState: [\n\
             \tepoch = {},
             \tlast_voted_round = {},\n\
             \tpreferred_round = {}\n\
             \twaypoint = {}\n\
             \tin_validator_set = {}\n\
             ]",
            self.epoch(),
            self.last_voted_round(),
            self.preferred_round(),
            self.waypoint,
            self.in_validator_set,
        )
    }
}

impl ConsensusState {
    pub fn new(safety_data: SafetyData, waypoint: Waypoint, in_validator_set: bool) -> Self {
        Self {
            safety_data,
            waypoint,
            in_validator_set,
        }
    }

    /// 返回当前持久化的 epoch。
    pub fn epoch(&self) -> u64 {
        self.safety_data.epoch
    }

    /// 返回本节点已经投过票的最后一个 round，用于保证投票 round 单调递增。
    pub fn last_voted_round(&self) -> Round {
        self.safety_data.last_voted_round
    }

    /// preferred block 是当前见过的最高 two-chain head。
    /// 新提案的父块 round 需要不低于 preferred_round，避免为过旧分支投票。
    pub fn preferred_round(&self) -> Round {
        self.safety_data.preferred_round
    }

    /// 返回最高 1-chain QuorumCert 对应的 round。
    pub fn one_chain_round(&self) -> Round {
        self.safety_data.one_chain_round
    }

    /// 返回最近一次已知 checkpoint；它应映射到包含新 ValidatorSet 的 LedgerInfo。
    pub fn waypoint(&self) -> Waypoint {
        self.waypoint
    }

    /// 返回当前 author 是否能在已初始化的 validator set 中找到匹配签名密钥。
    pub fn in_validator_set(&self) -> bool {
        self.in_validator_set
    }

    /// 返回 SafetyData 的副本，调用方不能通过该值直接修改持久化状态。
    pub fn safety_data(&mut self) -> SafetyData {
        self.safety_data.clone()
    }
}
