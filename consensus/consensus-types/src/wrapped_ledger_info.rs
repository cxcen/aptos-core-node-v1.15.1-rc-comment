// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{quorum_cert::QuorumCert, vote_data::VoteData};
use anyhow::{ensure, Context};
use aptos_crypto::hash::CryptoHash;
use aptos_types::{
    block_info::BlockInfo, ledger_info::LedgerInfoWithSignatures,
    validator_verifier::ValidatorVerifier,
};
use serde::{Deserialize, Serialize};
use std::fmt::{Display, Formatter};

/// `WrappedLedgerInfo` 是与 `QuorumCert` 形状相近的兼容包装。
/// 不同点是 `verify()` 只校验 `LedgerInfoWithSignatures` 的签名集合，不校验 `vote_data`。
/// 引入它是为了在共识升级到 order vote 快速执行路径时保持序列化兼容；
/// 启用 order vote 后，`vote_data` 和 `signed_ledger_info.consensus_data_hash`
/// 不再参与排序/提交判断，可以是占位值。
#[derive(Deserialize, Serialize, Clone, Debug, Eq, PartialEq)]
pub struct WrappedLedgerInfo {
    /// 兼容旧格式的占位 `VoteData`；启用 order vote 时不得依赖该字段。
    vote_data: VoteData,
    /// 带聚合签名的 `LedgerInfo`，在 order vote 路径中用于传递已签名的排序/提交边界。
    signed_ledger_info: LedgerInfoWithSignatures,
}

impl Display for WrappedLedgerInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "WrappedLedgerInfo: [{}]", self.signed_ledger_info)
    }
}

impl WrappedLedgerInfo {
    pub fn new(vote_data: VoteData, signed_ledger_info: LedgerInfoWithSignatures) -> Self {
        WrappedLedgerInfo {
            vote_data,
            signed_ledger_info,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn dummy() -> Self {
        Self {
            vote_data: VoteData::dummy(),
            signed_ledger_info: LedgerInfoWithSignatures::new(
                aptos_types::ledger_info::LedgerInfo::dummy(),
                aptos_types::aggregate_signature::AggregateSignature::empty(),
            ),
        }
    }

    fn verify_consensus_data_hash(&self) -> anyhow::Result<()> {
        let vote_hash = self.vote_data.hash();
        ensure!(
            self.ledger_info().ledger_info().consensus_data_hash() == vote_hash,
            "WrappedLedgerInfo's vote data hash mismatch LedgerInfo, {} {}",
            self.ledger_info(),
            self.vote_data
        );
        Ok(())
    }

    pub fn certified_block(&self, order_vote_enabled: bool) -> anyhow::Result<&BlockInfo> {
        ensure!(
            !order_vote_enabled,
            "wrapped_ledger_info.certified_block should not be called when order votes are enabled"
        );
        self.verify_consensus_data_hash()?;
        Ok(self.vote_data.proposed())
    }

    pub fn ledger_info(&self) -> &LedgerInfoWithSignatures {
        &self.signed_ledger_info
    }

    pub fn epoch(&self) -> u64 {
        self.ledger_info().ledger_info().epoch()
    }

    pub fn commit_info(&self) -> &BlockInfo {
        self.ledger_info().ledger_info().commit_info()
    }

    /// 判断包装的 `LedgerInfo` 是否提交 reconfiguration 并开启新 epoch。
    pub fn ends_epoch(&self) -> bool {
        self.signed_ledger_info.ledger_info().ends_epoch()
    }

    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        // Genesis QC 是隐式认可的，不携带真实签名。
        // 若远端伪造 genesis QC，后续插入 BlockStore 时还会被 round 约束拦截。

        // TODO: 旧逻辑比较 `self.certified_block().round()` 是否为 0；
        // 当前改为比较 `self.ledger_info().ledger_info().round()`，需要确认语义完全等价。
        if self.ledger_info().ledger_info().round() == 0 {
            ensure!(
                self.ledger_info().get_num_voters() == 0,
                "Genesis QC should not carry signatures"
            );
            return Ok(());
        }
        self.ledger_info()
            .verify_signatures(validator)
            .context("Fail to verify WrappedLedgerInfo")?;
        Ok(())
    }

    pub fn create_merged_with_executed_state(
        &self,
        executed_ledger_info: LedgerInfoWithSignatures,
    ) -> anyhow::Result<WrappedLedgerInfo> {
        let self_commit_info = self.commit_info();
        let executed_commit_info = executed_ledger_info.ledger_info().commit_info();
        ensure!(
            self_commit_info.match_ordered_only(executed_commit_info),
            "Block info from QC and executed LI need to match, {:?} and {:?}",
            self_commit_info,
            executed_commit_info
        );
        Ok(Self::new(self.vote_data.clone(), executed_ledger_info))
    }

    pub fn into_quorum_cert(self, order_vote_enabled: bool) -> anyhow::Result<QuorumCert> {
        ensure!(
            !order_vote_enabled,
            "wrapped_ledger_info.into_quorum_cert should not be called when order votes are enabled"
        );
        self.verify_consensus_data_hash()?;
        Ok(QuorumCert::new(
            self.vote_data.clone(),
            self.signed_ledger_info.clone(),
        ))
    }
}
