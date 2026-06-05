// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::hash::HashValue;
use aptos_types::{
    account_address::AccountAddress, account_config::NewBlockEvent, transaction::Version,
};
use serde::{Deserialize, Serialize};
use std::ops::Deref;

/// 从 `NewBlockEvent` 中抽取出的轻量块信息。
///
/// 该结构随交易版本一起存储，帮助读取侧把账本版本映射回共识块边界。
/// `Version` 仍然是交易级递增序号；这里的 `first_version` 表示该块第一笔交易
/// 在账本中的版本，因此它不能单独代表块是否已经完成提交。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
pub enum BlockInfo {
    V0(BlockInfoV0),
}

impl BlockInfo {
    pub fn from_new_block_event(version: Version, new_block_event: &NewBlockEvent) -> Self {
        let NewBlockEvent {
            hash,
            epoch,
            round,
            height: _,
            previous_block_votes_bitvec: _,
            proposer,
            failed_proposer_indices: _,
            timestamp,
        } = new_block_event;

        Self::V0(BlockInfoV0 {
            id: HashValue::from_slice(hash.as_slice()).unwrap(),
            epoch: *epoch,
            round: *round,
            proposer: *proposer,
            first_version: version,
            timestamp_usecs: *timestamp,
        })
    }
}

impl Deref for BlockInfo {
    type Target = BlockInfoV0;

    fn deref(&self) -> &Self::Target {
        match self {
            BlockInfo::V0(v0) => v0,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
pub struct BlockInfoV0 {
    /// 块哈希，对应 `NewBlockEvent::hash`。
    id: HashValue,
    /// 块所属 epoch，用于和 LedgerInfo 的 epoch 边界对齐。
    epoch: u64,
    /// 共识轮次；同一 epoch 内递增但不等同于交易版本。
    round: u64,
    /// 提议该块的验证者地址。
    proposer: AccountAddress,
    /// 该块第一笔交易的账本版本，是块信息与交易序列之间的连接点。
    first_version: Version,
    /// 块时间戳，单位为微秒，来自链上 new block event。
    timestamp_usecs: u64,
}

impl BlockInfoV0 {
    pub fn id(&self) -> HashValue {
        self.id
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn round(&self) -> u64 {
        self.round
    }

    pub fn proposer(&self) -> AccountAddress {
        self.proposer
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.timestamp_usecs
    }

    pub fn first_version(&self) -> Version {
        self.first_version
    }
}
