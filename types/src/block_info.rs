// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    epoch_state::EpochState, on_chain_config::ValidatorSet, transaction::Version,
    validator_verifier::ValidatorVerifier,
};
use aptos_crypto::hash::{HashValue, ACCUMULATOR_PLACEHOLDER_HASH};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// 区块 round 是共识内部计数器，从 0 开始并单调递增。
pub type Round = u64;

// 初始 genesis 区块使用的常量。
pub const GENESIS_EPOCH: u64 = 0;
pub const GENESIS_ROUND: Round = 0;
pub const GENESIS_VERSION: Version = 0;
pub const GENESIS_TIMESTAMP_USECS: u64 = 0;

/// 在不访问区块本体或其执行输出状态的情况下，用于跟踪区块所需的信息。
///
/// 该结构假设当前区块是账本内最近执行的区块；`executed_state_id` 和 `version` 描述执行后的
/// 输出边界，而 `epoch`、`round`、`id`、`timestamp_usecs` 来自排序/共识输入。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct BlockInfo {
    /// 区块所属的 epoch。
    epoch: u64,
    /// 共识协议按 round 执行，round 在每个 epoch 内单调递增。
    round: Round,
    /// 区块标识符（哈希）。
    id: HashValue,
    /// 执行该区块后的 accumulator 根哈希。
    executed_state_id: HashValue,
    /// 执行该区块后最新交易的版本。
    version: Version,
    /// proposer 提议该区块时的时间戳。
    timestamp_usecs: u64,
    /// 可选的下一 epoch 信息；存在时表示该区块触发 reconfiguration。
    next_epoch_state: Option<EpochState>,
}

impl BlockInfo {
    pub fn new(
        epoch: u64,
        round: Round,
        id: HashValue,
        executed_state_id: HashValue,
        version: Version,
        timestamp_usecs: u64,
        next_epoch_state: Option<EpochState>,
    ) -> Self {
        Self {
            epoch,
            round,
            id,
            executed_state_id,
            version,
            timestamp_usecs,
            next_epoch_state,
        }
    }

    pub fn empty() -> Self {
        Self {
            epoch: 0,
            round: 0,
            id: HashValue::zero(),
            executed_state_id: HashValue::zero(),
            version: 0,
            timestamp_usecs: 0,
            next_epoch_state: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        *self == Self::empty()
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn random(round: Round) -> Self {
        Self {
            epoch: 1,
            round,
            id: HashValue::zero(),
            executed_state_id: HashValue::zero(),
            version: 0,
            timestamp_usecs: 0,
            next_epoch_state: None,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn random_with_epoch(epoch: u64, round: Round) -> Self {
        Self {
            epoch,
            round,
            id: HashValue::zero(),
            executed_state_id: HashValue::zero(),
            version: 0,
            timestamp_usecs: 0,
            next_epoch_state: None,
        }
    }

    /// 创建新的 genesis 区块。genesis 区块实际表示执行初始 genesis 交易后的链状态。
    ///
    /// * `genesis_state_root_hash` - 执行初始 genesis 交易后的状态树根哈希。
    ///
    /// * `validator_set` - 初始验证者集合，在生成 genesis 交易时配置，并在执行 genesis
    ///   交易后发出。使用该 genesis 区块表示用此 `validator_set` 进入新 epoch
    ///   （GENESIS_EPOCH + 1）。
    pub fn genesis(genesis_state_root_hash: HashValue, validator_set: ValidatorSet) -> Self {
        let verifier: ValidatorVerifier = (&validator_set).into();
        Self {
            epoch: GENESIS_EPOCH,
            round: GENESIS_ROUND,
            id: HashValue::zero(),
            executed_state_id: genesis_state_root_hash,
            version: GENESIS_VERSION,
            timestamp_usecs: GENESIS_TIMESTAMP_USECS,
            next_epoch_state: Some(EpochState {
                epoch: 1,
                verifier: verifier.into(),
            }),
        }
    }

    /// 创建状态树和验证者集合都为空的模拟 genesis `BlockInfo`。
    #[cfg(any(test, feature = "fuzzing"))]
    pub fn mock_genesis(validator_set: Option<ValidatorSet>) -> Self {
        let validator_set = validator_set.unwrap_or_else(ValidatorSet::empty);
        Self::genesis(*ACCUMULATOR_PLACEHOLDER_HASH, validator_set)
    }

    /// 该区块提交后的 epoch。
    pub fn next_block_epoch(&self) -> u64 {
        self.next_epoch_state().map_or(self.epoch, |e| e.epoch)
    }

    pub fn change_timestamp(&mut self, timestamp: u64) {
        assert!(self.allow_timestamp_change(timestamp));
        self.timestamp_usecs = timestamp;
    }

    /// 仅用于 reconfiguration suffix blocks。采用解耦执行时，proposal generator 无法保证 suffix
    /// block 与父区块拥有相同时间戳，这会破坏 block.timestamp 必须等于链上时间戳的不变量。
    /// 因此允许这里把时间戳向后更新为实际 reconfiguration 区块的时间戳。
    fn allow_timestamp_change(&self, timestamp: u64) -> bool {
        self.has_reconfiguration() && self.timestamp_usecs >= timestamp
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn executed_state_id(&self) -> HashValue {
        self.executed_state_id
    }

    pub fn has_reconfiguration(&self) -> bool {
        self.next_epoch_state.is_some()
    }

    pub fn id(&self) -> HashValue {
        self.id
    }

    pub fn next_epoch_state(&self) -> Option<&EpochState> {
        self.next_epoch_state.as_ref()
    }

    pub fn round(&self) -> Round {
        self.round
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.timestamp_usecs
    }

    pub fn version(&self) -> Version {
        self.version
    }

    /// 检查当前 `BlockInfo` 与给定 `BlockInfo` 在执行后不会变化的字段上是否完全一致。
    pub fn match_ordered_only(&self, executed_block_info: &BlockInfo) -> bool {
        self.epoch == executed_block_info.epoch
            && self.round == executed_block_info.round
            && self.id == executed_block_info.id
            && (self.timestamp_usecs == executed_block_info.timestamp_usecs
            // 已执行区块信息因 reconfiguration suffix 调整了时间戳。
                || (self.timestamp_usecs > executed_block_info.timestamp_usecs
                    && executed_block_info.has_reconfiguration()))
    }

    /// 检查当前 `BlockInfo` 是否与 ordering state computer 中放入的占位值一致，且不是空值。
    pub fn is_ordered_only(&self) -> bool {
        *self != BlockInfo::empty()
            && self.next_epoch_state.is_none()
            && self.executed_state_id == *ACCUMULATOR_PLACEHOLDER_HASH
            && self.version == 0
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn set_executed_state_id(&mut self, id: HashValue) {
        self.executed_state_id = id
    }
}

impl Display for BlockInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "BlockInfo: [epoch: {}, round: {}, id: {}, executed_state_id: {}, version: {}, timestamp (us): {}, next_epoch_state: {}]",
            self.epoch(),
            self.round(),
            self.id(),
            self.executed_state_id(),
            self.version(),
            self.timestamp_usecs(),
            self.next_epoch_state.as_ref().map_or_else(|| "None".to_string(), |epoch_state| format!("{}", epoch_state)),
        )
    }
}

/// 已提交区块的连续递增序号。
pub type BlockHeight = u64;
