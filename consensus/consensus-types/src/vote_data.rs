// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use aptos_types::block_info::BlockInfo;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// `VoteData` 记录被投票区块及其父区块的 `BlockInfo`。
/// 它是 QC 中排序关系的核心哈希输入；本地执行结果只通过 `BlockInfo` 字段被纳入，
/// 不携带交易输出本身。
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq, CryptoHasher, BCSCryptoHash)]
pub struct VoteData {
    /// 被投票区块的完整 `BlockInfo`。
    proposed: BlockInfo,
    /// proposal 所扩展的父区块 `BlockInfo`。
    parent: BlockInfo,
}

impl Display for VoteData {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "VoteData: [block id: {}, epoch: {}, round: {:02}, timestamp: {},\
             parent_block_id: {}, parent_block_round: {:02}, parent_timestamp: {}]",
            self.proposed().id(),
            self.proposed().epoch(),
            self.proposed().round(),
            self.proposed().timestamp_usecs(),
            self.parent().id(),
            self.parent().round(),
            self.parent.timestamp_usecs()
        )
    }
}

impl VoteData {
    /// 根据 proposed block 及其父区块的 `BlockInfo` 构造 `VoteData`。
    pub fn new(proposed: BlockInfo, parent: BlockInfo) -> Self {
        Self { proposed, parent }
    }

    pub fn dummy() -> Self {
        Self {
            proposed: BlockInfo::empty(),
            parent: BlockInfo::empty(),
        }
    }

    /// 返回 proposal 所扩展的父区块信息。
    pub fn parent(&self) -> &BlockInfo {
        &self.parent
    }

    /// 返回正在被投票的区块信息。
    pub fn proposed(&self) -> &BlockInfo {
        &self.proposed
    }

    /// 执行不依赖当前本地状态的格式检查。
    pub fn verify(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.parent.epoch() == self.proposed.epoch(),
            "Parent and proposed epochs do not match",
        );
        anyhow::ensure!(
            self.parent.round() < self.proposed.round(),
            "Proposed round is less than parent round",
        );
        anyhow::ensure!(
            self.parent.timestamp_usecs() <= self.proposed.timestamp_usecs(),
            "Proposed happened before parent",
        );
        anyhow::ensure!(
            // 启用 decoupled execution 时 version 可能是占位值 0；
            // 每个 epoch 的 genesis 区块仍使用真实 version，因此这里跳过该场景的版本检查。
            self.proposed.version() == 0 || self.parent.version() <= self.proposed.version(),
            "Proposed version is less than parent version",
        );
        Ok(())
    }

    /// 判断该投票是否针对 NIL 区块。
    pub fn is_for_nil(&self) -> bool {
        self.proposed().timestamp_usecs() == self.parent().timestamp_usecs()
    }
}
