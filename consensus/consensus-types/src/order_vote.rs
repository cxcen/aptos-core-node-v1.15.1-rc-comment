// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::Author;
use anyhow::{ensure, Context};
use aptos_crypto::{bls12381, HashValue};
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::{
    ledger_info::{LedgerInfo, SignatureWithStatus},
    validator_verifier::ValidatorVerifier,
};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};

#[derive(Deserialize, Serialize, Clone)]
pub struct OrderVote {
    /// 投出排序票的验证者身份。
    author: Author,
    /// 若该排序票最终聚合成 QC，则此 `LedgerInfo` 描述要被排序的区块。
    /// 这里的 `commit_info` 表示 ordering decision，不携带本地执行输出。
    ledger_info: LedgerInfo,
    /// 对 `LedgerInfo` 的签名，以及缓存的签名验证状态。
    signature: SignatureWithStatus,
}

impl Display for OrderVote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "OrderVote: [author: {}, ledger_info: {}]",
            self.author.short_str(),
            self.ledger_info
        )
    }
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl Debug for OrderVote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl OrderVote {
    /// 使用指定 `ledger_info` 上的签名构造排序票。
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

    pub fn author(&self) -> Author {
        self.author
    }

    pub fn ledger_info(&self) -> &LedgerInfo {
        &self.ledger_info
    }

    pub fn signature(&self) -> &bls12381::Signature {
        self.signature.signature()
    }

    // `SignatureWithStatus` 内部带验证状态缓存；调用方只能在验证成功后标记该状态。
    pub fn signature_with_status(&self) -> &SignatureWithStatus {
        &self.signature
    }

    pub fn is_verified(&self) -> bool {
        self.signature.is_verified()
    }

    pub fn epoch(&self) -> u64 {
        self.ledger_info.epoch()
    }

    /// 校验 `LedgerInfo` 上的排序票签名。
    /// 排序票要求 `consensus_data_hash` 为零，以区别于携带 `VoteData` 哈希的提交投票。
    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            self.ledger_info.consensus_data_hash() == HashValue::zero(),
            "Failed to verify OrderVote. Consensus data hash is not Zero"
        );
        validator
            .optimistic_verify(self.author(), &self.ledger_info, &self.signature)
            .context("Failed to verify OrderVote")?;

        Ok(())
    }
}
