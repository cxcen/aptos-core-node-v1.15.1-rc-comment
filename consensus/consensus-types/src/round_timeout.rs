// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{Author, Round},
    sync_info::SyncInfo,
    timeout_2chain::TwoChainTimeout,
};
use anyhow::{ensure, Context};
use aptos_bitvec::BitVec;
use aptos_crypto::bls12381;
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::validator_verifier::ValidatorVerifier;
use serde::{Deserialize, Serialize};

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq, Hash, Debug)]
pub enum RoundTimeoutReason {
    Unknown,
    ProposalNotReceived,
    PayloadUnavailable { missing_authors: BitVec },
    NoQC,
}

impl std::fmt::Display for RoundTimeoutReason {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            RoundTimeoutReason::Unknown => write!(f, "Unknown"),
            RoundTimeoutReason::ProposalNotReceived => write!(f, "ProposalNotReceived"),
            RoundTimeoutReason::PayloadUnavailable { .. } => {
                write!(f, "PayloadUnavailable",)
            },
            RoundTimeoutReason::NoQC => write!(f, "NoQC"),
        }
    }
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct RoundTimeout {
    // 被签名的 2-chain timeout 内容。
    timeout: TwoChainTimeout,
    author: Author,
    reason: RoundTimeoutReason,
    /// timeout 签名。
    signature: bls12381::Signature,
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl std::fmt::Debug for RoundTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl std::fmt::Display for RoundTimeout {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "RoundTimeoutV2: [timeout: {}, author: {}, reason: {}]",
            self.timeout,
            self.author.short_str(),
            self.reason
        )
    }
}

impl RoundTimeout {
    pub fn new(
        timeout: TwoChainTimeout,
        author: Author,
        reason: RoundTimeoutReason,
        signature: bls12381::Signature,
    ) -> Self {
        Self {
            timeout,
            author,
            reason,
            signature,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.timeout.epoch()
    }

    pub fn round(&self) -> Round {
        self.timeout.round()
    }

    pub fn two_chain_timeout(&self) -> &TwoChainTimeout {
        &self.timeout
    }

    pub fn author(&self) -> Author {
        self.author
    }

    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        self.timeout.verify(validator)?;
        validator
            .verify(
                self.author(),
                &self.timeout.signing_format(),
                &self.signature,
            )
            .context("Failed to verify 2-chain timeout signature")?;
        Ok(())
    }

    pub fn reason(&self) -> &RoundTimeoutReason {
        &self.reason
    }

    pub fn signature(&self) -> &bls12381::Signature {
        &self.signature
    }
}

#[derive(Deserialize, Serialize, Clone, Debug, PartialEq, Eq)]
pub struct RoundTimeoutMsg {
    /// timeout 投票内容，包含 timeout、作者、原因和签名。
    round_timeout: RoundTimeout,
    /// 发送方已知的最高 QC、timeout certificate 和 LedgerInfo。
    sync_info: SyncInfo,
}

impl std::fmt::Display for RoundTimeoutMsg {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "RoundTimeoutV2Msg: [{}], SyncInfo: [{}]",
            self.round_timeout, self.sync_info
        )
    }
}

impl RoundTimeoutMsg {
    pub fn new(round_timeout: RoundTimeout, sync_info: SyncInfo) -> Self {
        Self {
            round_timeout,
            sync_info,
        }
    }

    /// 返回该 timeout 消息携带的 `SyncInfo`。
    pub fn sync_info(&self) -> &SyncInfo {
        &self.sync_info
    }

    pub fn epoch(&self) -> u64 {
        self.round_timeout.epoch()
    }

    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            self.round_timeout.epoch() == self.sync_info.epoch(),
            "RoundTimeoutV2Msg has different epoch"
        );
        ensure!(
            self.round_timeout.round() > self.sync_info.highest_round(),
            "Timeout Round should be higher than SyncInfo"
        );
        ensure!(
            self.round_timeout.two_chain_timeout().hqc_round()
                <= self.sync_info.highest_certified_round(),
            "2-chain Timeout hqc should be less or equal than the sync info hqc"
        );
        // 这里暂不完整验证 SyncInfo，只有真正需要用于同步/推进时才验证。
        // 聚合 timeout 时若逐个验证 O(n) 个 SyncInfo，会造成 O(n^2) 级签名验证开销。
        self.round_timeout.verify(validator)
    }

    pub fn round(&self) -> u64 {
        self.round_timeout.round()
    }

    pub fn author(&self) -> Author {
        self.round_timeout.author()
    }

    pub fn timeout(&self) -> RoundTimeout {
        self.round_timeout.clone()
    }
}
