// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{common::Author, sync_info::SyncInfo, vote::Vote};
use anyhow::ensure;
use aptos_crypto::HashValue;
use aptos_types::validator_verifier::ValidatorVerifier;
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// `VoteMsg` 是验证者响应 proposal 时在网络上传播的投票消息。
/// 它携带实际投票材料和本地 `SyncInfo`；投票聚合成 QC 后才可作为排序/提交链条的一环。
#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct VoteMsg {
    /// 实际投票材料，包含 `VoteData`、`LedgerInfo` 和签名。
    vote: Vote,
    /// 发送方已知的最高 QC、timeout certificate 和 LedgerInfo。
    sync_info: SyncInfo,
}

impl Display for VoteMsg {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "VoteMsg: [{}], SyncInfo: [{}]",
            self.vote, self.sync_info
        )
    }
}

impl VoteMsg {
    pub fn new(vote: Vote, sync_info: SyncInfo) -> Self {
        Self { vote, sync_info }
    }

    /// 返回实际投票材料。
    pub fn vote(&self) -> &Vote {
        &self.vote
    }

    /// 返回该投票消息携带的 `SyncInfo`。
    pub fn sync_info(&self) -> &SyncInfo {
        &self.sync_info
    }

    pub fn epoch(&self) -> u64 {
        self.vote.epoch()
    }

    pub fn proposed_block_id(&self) -> HashValue {
        self.vote.vote_data().proposed().id()
    }

    pub fn verify(&self, sender: Author, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            self.vote().author() == sender,
            "Vote author {:?} is different from the sender {:?}",
            self.vote().author(),
            sender,
        );
        ensure!(
            self.vote().epoch() == self.sync_info.epoch(),
            "VoteMsg has different epoch"
        );
        ensure!(
            self.vote().vote_data().proposed().round() > self.sync_info.highest_round(),
            "Vote Round should be higher than SyncInfo"
        );
        if let Some((timeout, _)) = self.vote().two_chain_timeout() {
            ensure!(
                timeout.hqc_round() <= self.sync_info.highest_certified_round(),
                "2-chain Timeout hqc should be less or equal than the sync info hqc"
            );
        }
        // 这里暂不完整验证 SyncInfo，只有真正需要用于同步/推进时才验证。
        // 聚合投票时若逐个验证 O(n) 个 SyncInfo，会造成 O(n^2) 级签名验证开销。
        self.vote().verify(validator)
    }
}
