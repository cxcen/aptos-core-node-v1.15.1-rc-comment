// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::Round, quorum_cert::QuorumCert, timeout_2chain::TwoChainTimeoutCertificate,
    wrapped_ledger_info::WrappedLedgerInfo,
};
use anyhow::{ensure, Context};
use aptos_types::{block_info::BlockInfo, validator_verifier::ValidatorVerifier};
use fail::fail_point;
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};

#[derive(Deserialize, Serialize, Clone, Eq, PartialEq)]
/// `SyncInfo` 描述一个节点随消息携带的同步元数据。
/// 它同时暴露最高排序证明、最高 ordered-only 证明、最高已提交证明和可选 timeout 证明；
/// 接收方用这些信息决定是否需要同步，但不会仅凭消息存在就认定新区块已提交。
pub struct SyncInfo {
    /// 发送方已知的最高 QC，证明某个区块已被 quorum 排序。
    highest_quorum_cert: QuorumCert,
    /// 发送方已知的最高 ordered cert，只证明排序边界，不一定包含执行结果。
    highest_ordered_cert: Option<WrappedLedgerInfo>,
    /// 发送方已知的最高 commit cert，即已带执行结果的 ordered cert。
    highest_commit_cert: WrappedLedgerInfo,
    /// 可选的最高 2-chain timeout certificate。
    highest_2chain_timeout_cert: Option<TwoChainTimeoutCertificate>,
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl Debug for SyncInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for SyncInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "SyncInfo[certified_round: {}, ordered_round: {}, timeout round: {}, committed_round: {},\n hqc: {},\n hoc: {},\n hcc: {}]",
            self.highest_certified_round(),
            self.highest_ordered_round(),
            self.highest_timeout_round(),
            self.highest_commit_round(),
            self.highest_quorum_cert,
            self.highest_ordered_cert.as_ref().map_or_else(|| "None".to_string(), |cert| cert.to_string()),
            self.highest_commit_cert,
        )
    }
}

impl SyncInfo {
    pub fn new_decoupled(
        highest_quorum_cert: QuorumCert,
        highest_ordered_cert: WrappedLedgerInfo,
        highest_commit_cert: WrappedLedgerInfo,
        highest_2chain_timeout_cert: Option<TwoChainTimeoutCertificate>,
    ) -> Self {
        // 若 HTC round 不高于 HQC round，HQC 已足够推进，不必携带 HTC。
        let highest_2chain_timeout_cert = highest_2chain_timeout_cert
            .filter(|tc| tc.round() > highest_quorum_cert.certified_block().round());

        fail_point!("consensus::ordered_only_cert", |_| {
            Self {
                highest_quorum_cert: highest_quorum_cert.clone(),
                highest_ordered_cert: Some(highest_ordered_cert.clone()),
                highest_commit_cert: highest_ordered_cert.clone(),
                highest_2chain_timeout_cert: highest_2chain_timeout_cert.clone(),
            }
        });

        Self {
            highest_quorum_cert,
            highest_ordered_cert: Some(highest_ordered_cert),
            highest_commit_cert,
            highest_2chain_timeout_cert,
        }
    }

    pub fn new(
        highest_quorum_cert: QuorumCert,
        highest_ordered_cert: WrappedLedgerInfo,
        highest_2chain_timeout_cert: Option<TwoChainTimeoutCertificate>,
    ) -> Self {
        let highest_commit_cert = highest_ordered_cert.clone();
        Self::new_decoupled(
            highest_quorum_cert,
            highest_ordered_cert,
            highest_commit_cert,
            highest_2chain_timeout_cert,
        )
    }

    /// 返回最高 QC。
    pub fn highest_quorum_cert(&self) -> &QuorumCert {
        &self.highest_quorum_cert
    }

    /// 返回最高 ordered cert；旧路径没有显式 HOC 时退化为 HQC 的包装。
    pub fn highest_ordered_cert(&self) -> WrappedLedgerInfo {
        if let Some(cert) = &self.highest_ordered_cert {
            cert.clone()
        } else {
            self.highest_quorum_cert.into_wrapped_ledger_info()
        }
    }

    /// 返回最高 commit cert。
    pub fn highest_commit_cert(&self) -> &WrappedLedgerInfo {
        &self.highest_commit_cert
    }

    /// 返回最高 2-chain timeout certificate。
    pub fn highest_2chain_timeout_cert(&self) -> Option<&TwoChainTimeoutCertificate> {
        self.highest_2chain_timeout_cert.as_ref()
    }

    pub fn highest_certified_round(&self) -> Round {
        self.highest_quorum_cert.certified_block().round()
    }

    pub fn highest_timeout_round(&self) -> Round {
        self.highest_2chain_timeout_cert()
            .map_or(0, |tc| tc.round())
    }

    pub fn highest_ordered_round(&self) -> Round {
        self.highest_ordered_cert().commit_info().round()
    }

    pub fn highest_commit_round(&self) -> Round {
        self.highest_commit_cert().commit_info().round()
    }

    /// 返回 `SyncInfo` 携带的最高 round，取最高 QC round 与最高 timeout round 的较大值。
    pub fn highest_round(&self) -> Round {
        std::cmp::max(self.highest_certified_round(), self.highest_timeout_round())
    }

    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        let epoch = self.highest_quorum_cert.certified_block().epoch();
        ensure!(
            epoch == self.highest_ordered_cert().commit_info().epoch(),
            "Multi epoch in SyncInfo - HOC and HQC"
        );
        ensure!(
            epoch == self.highest_commit_cert().commit_info().epoch(),
            "Multi epoch in SyncInfo - HOC and HCC"
        );
        if let Some(tc) = &self.highest_2chain_timeout_cert {
            ensure!(epoch == tc.epoch(), "Multi epoch in SyncInfo - TC and HQC");
        }

        ensure!(
            self.highest_quorum_cert.certified_block().round()
                >= self.highest_ordered_cert().commit_info().round(),
            "HQC has lower round than HOC"
        );

        ensure!(
            self.highest_ordered_round() >= self.highest_commit_round(),
            format!(
                "HOC {} has lower round than HLI {}",
                self.highest_ordered_cert(),
                self.highest_commit_cert()
            )
        );

        ensure!(
            *self.highest_ordered_cert().commit_info() != BlockInfo::empty(),
            "HOC has no committed block"
        );

        ensure!(
            *self.highest_commit_cert().commit_info() != BlockInfo::empty(),
            "HLI has empty commit info"
        );

        // 单元测试中没有真实执行结果，因此该检查会失败。
        #[cfg(not(any(test, feature = "fuzzing")))]
        {
            ensure!(
                !self.highest_commit_cert().commit_info().is_ordered_only(),
                "HLI {} has ordered only commit info",
                self.highest_commit_cert().commit_info()
            );
        }

        self.highest_quorum_cert
            .verify(validator)
            .and_then(|_| {
                self.highest_ordered_cert
                    .as_ref()
                    .map_or(Ok(()), |cert| cert.verify(validator))
                    .context("Fail to verify ordered certificate")
            })
            .and_then(|_| {
                // genesis ledger info 是隐式认可的，不验证签名集合。
                if self.highest_commit_cert.commit_info().round() > 0 {
                    self.highest_commit_cert
                        .verify(validator)
                        .context("Fail to verify commit certificate")?
                }
                Ok(())
            })
            .and_then(|_| {
                if let Some(tc) = &self.highest_2chain_timeout_cert {
                    tc.verify(validator)?;
                }
                Ok(())
            })
            .context("Fail to verify SyncInfo")?;
        Ok(())
    }

    pub fn epoch(&self) -> u64 {
        self.highest_quorum_cert.certified_block().epoch()
    }

    pub fn has_newer_certificates(&self, other: &SyncInfo) -> bool {
        self.highest_certified_round() > other.highest_certified_round()
            || self.highest_timeout_round() > other.highest_timeout_round()
            || self.highest_ordered_round() > other.highest_ordered_round()
            || self.highest_commit_round() > other.highest_commit_round()
    }
}
