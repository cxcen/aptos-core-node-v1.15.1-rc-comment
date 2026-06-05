// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::common::Round;
use anyhow::{ensure, Context};
use aptos_types::{ledger_info::LedgerInfoWithSignatures, validator_verifier::ValidatorVerifier};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct CommitDecision {
    ledger_info: LedgerInfoWithSignatures,
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl Debug for CommitDecision {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for CommitDecision {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "CommitDecision: [{}]", self.ledger_info)
    }
}

impl CommitDecision {
    /// 创建新的提交决策，携带已聚合签名的 `LedgerInfo`。
    pub fn new(ledger_info: LedgerInfoWithSignatures) -> Self {
        Self { ledger_info }
    }

    pub fn round(&self) -> Round {
        self.ledger_info.ledger_info().round()
    }

    pub fn epoch(&self) -> u64 {
        self.ledger_info.ledger_info().epoch()
    }

    /// 返回提交决策关联的 `LedgerInfoWithSignatures`。
    pub fn ledger_info(&self) -> &LedgerInfoWithSignatures {
        &self.ledger_info
    }

    /// 校验消息携带的签名集合是否形成有效 quorum。
    /// `commit_info` 必须包含执行结果，ordered-only 证明不能作为提交决策。
    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            !self.ledger_info.commit_info().is_ordered_only(),
            "Unexpected ordered only commit info"
        );
        // 聚合签名树有效即可证明 quorum 同意该 LedgerInfo，不需要额外检查单一作者。
        self.ledger_info
            .verify_signatures(validator)
            .context("Failed to verify Commit Decision")
    }

    pub fn into_inner(self) -> LedgerInfoWithSignatures {
        self.ledger_info
    }
}
