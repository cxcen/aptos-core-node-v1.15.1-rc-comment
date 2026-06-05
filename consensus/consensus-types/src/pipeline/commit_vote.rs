// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::{Author, Round};
use anyhow::{ensure, Context};
use aptos_crypto::{bls12381, CryptoMaterialError};
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::{
    block_info::BlockInfo,
    ledger_info::{LedgerInfo, SignatureWithStatus},
    validator_signer::ValidatorSigner,
    validator_verifier::ValidatorVerifier,
};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct CommitVote {
    author: Author,
    ledger_info: LedgerInfo,
    /// 对 `LedgerInfo` 的提交投票签名，以及缓存的签名验证状态。
    signature: SignatureWithStatus,
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl Debug for CommitVote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for CommitVote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "CommitProposal: [author: {}, {}]",
            self.author.short_str(),
            self.ledger_info
        )
    }
}

impl CommitVote {
    /// 创建新的提交投票，并由本地 signer 签名。
    pub fn new(
        author: Author,
        ledger_info_placeholder: LedgerInfo,
        validator_signer: &ValidatorSigner,
    ) -> Result<Self, CryptoMaterialError> {
        let signature = validator_signer.sign(&ledger_info_placeholder)?;
        Ok(Self::new_with_signature(
            author,
            ledger_info_placeholder,
            signature,
        ))
    }

    /// 使用指定 `ledger_info` 上的签名创建提交投票。
    pub fn new_with_signature(
        author: Author,
        ledger_info: LedgerInfo,
        signature: bls12381::Signature,
    ) -> Self {
        Self {
            author,
            ledger_info,
            signature: SignatureWithStatus::from(signature),
        }
    }

    /// 返回提交投票作者。
    pub fn author(&self) -> Author {
        self.author
    }

    /// 返回该提交投票签名的 `LedgerInfo`。
    pub fn ledger_info(&self) -> &LedgerInfo {
        &self.ledger_info
    }

    /// 返回提交投票签名。
    pub fn signature(&self) -> &bls12381::Signature {
        self.signature.signature()
    }

    /// 返回签名及其验证状态缓存。
    // `SignatureWithStatus` 内部带验证状态缓存；只能在签名验证成功后标记为 verified。
    pub fn signature_with_status(&self) -> &SignatureWithStatus {
        &self.signature
    }

    pub fn round(&self) -> Round {
        self.ledger_info.round()
    }

    pub fn epoch(&self) -> u64 {
        self.ledger_info.epoch()
    }

    /// 校验提交投票作者与网络发送者一致，并验证 `LedgerInfo` 签名。
    /// commit vote 表示本地执行结果可被提交阶段采纳，不等同于普通排序 QC。
    pub fn verify(&self, sender: Author, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            self.author() == sender,
            "Commit vote author {:?} doesn't match with the sender {:?}",
            self.author(),
            sender
        );
        validator
            .optimistic_verify(self.author(), &self.ledger_info, &self.signature)
            .context("Failed to verify Commit Vote")
    }

    pub fn commit_info(&self) -> &BlockInfo {
        self.ledger_info().commit_info()
    }
}
