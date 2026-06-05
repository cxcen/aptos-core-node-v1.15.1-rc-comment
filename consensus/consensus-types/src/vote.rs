// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::Author, quorum_cert::QuorumCert, timeout_2chain::TwoChainTimeout, vote_data::VoteData,
};
use anyhow::{ensure, Context};
use aptos_crypto::{bls12381, hash::CryptoHash, CryptoMaterialError};
use aptos_short_hex_str::AsShortHexStr;
use aptos_types::{
    ledger_info::{LedgerInfo, SignatureWithStatus},
    validator_signer::ValidatorSigner,
    validator_verifier::ValidatorVerifier,
};
use serde::{Deserialize, Serialize};
use std::fmt::{Debug, Display, Formatter};

/// `Vote` 是验证者收到 proposal 后签出的提交/排序投票材料。
/// 它把 `VoteData`、带共识数据哈希的 `LedgerInfo` 和签名绑定在一起；
/// 只有聚合成 QC 并满足链式提交规则后，`LedgerInfo.commit_info` 才成为提交证明。
#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
pub struct Vote {
    /// 投票覆盖的 proposed block 与 parent block 信息。
    vote_data: VoteData,
    /// 投票者身份。
    author: Author,
    /// 本票签名的 `LedgerInfo`；其中 `consensus_data_hash` 必须等于 `vote_data` 哈希。
    ledger_info: LedgerInfo,
    /// 对 `LedgerInfo` 的签名，以及缓存的签名验证状态。
    signature: SignatureWithStatus,
    /// 可选的 2-chain timeout 及其单独签名，用于聚合 timeout certificate。
    two_chain_timeout: Option<(TwoChainTimeout, bls12381::Signature)>,
}

// 结构化日志依赖 `Debug` 输出与 `Display` 保持一致。
impl Debug for Vote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for Vote {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "Vote: [vote data: {}, author: {}, is_timeout: {}, {}]",
            self.vote_data,
            self.author.short_str(),
            self.is_timeout(),
            self.ledger_info
        )
    }
}

impl Vote {
    /// 构造 fast-vote 路径使用的普通投票，不包含可聚合为 timeout certificate 的 round 签名。
    pub fn new(
        vote_data: VoteData,
        author: Author,
        mut ledger_info_placeholder: LedgerInfo,
        validator_signer: &ValidatorSigner,
    ) -> Result<Self, CryptoMaterialError> {
        ledger_info_placeholder.set_consensus_data_hash(vote_data.hash());
        let signature = validator_signer.sign(&ledger_info_placeholder)?;
        Ok(Self::new_with_signature(
            vote_data,
            author,
            ledger_info_placeholder,
            signature,
        ))
    }

    /// 使用指定 `ledger_info` 上的签名构造投票。
    pub fn new_with_signature(
        vote_data: VoteData,
        author: Author,
        ledger_info: LedgerInfo,
        signature: bls12381::Signature,
    ) -> Self {
        Self {
            vote_data,
            author,
            ledger_info,
            signature: SignatureWithStatus::from(signature),
            two_chain_timeout: None,
        }
    }

    /// 在投票中附加 2-chain timeout 及其签名。
    pub fn add_2chain_timeout(&mut self, timeout: TwoChainTimeout, signature: bls12381::Signature) {
        self.two_chain_timeout = Some((timeout, signature));
    }

    pub fn vote_data(&self) -> &VoteData {
        &self.vote_data
    }

    /// 返回投票作者。
    pub fn author(&self) -> Author {
        self.author
    }

    /// 返回该投票签名的 `LedgerInfo`。
    pub fn ledger_info(&self) -> &LedgerInfo {
        &self.ledger_info
    }

    /// 返回投票签名。
    pub fn signature(&self) -> &bls12381::Signature {
        self.signature.signature()
    }

    pub fn signature_with_status(&self) -> &SignatureWithStatus {
        &self.signature
    }

    /// 返回签名是否已经通过验证。
    pub fn is_verified(&self) -> bool {
        self.signature.is_verified()
    }

    /// 基于该投票生成 2-chain timeout 消息。
    pub fn generate_2chain_timeout(&self, qc: QuorumCert) -> TwoChainTimeout {
        TwoChainTimeout::new(
            self.vote_data.proposed().epoch(),
            self.vote_data.proposed().round(),
            qc,
        )
    }

    /// 返回投票所属 epoch。
    pub fn epoch(&self) -> u64 {
        self.vote_data.proposed().epoch()
    }

    /// 返回随投票携带的 2-chain timeout 及其签名。
    pub fn two_chain_timeout(&self) -> Option<&(TwoChainTimeout, bls12381::Signature)> {
        self.two_chain_timeout.as_ref()
    }

    /// 若投票携带 round 上的 timeout 签名，则可作为 timeout vote 聚合进 `TimeoutCertificate`。
    pub fn is_timeout(&self) -> bool {
        self.two_chain_timeout.is_some()
    }

    /// 先校验 `LedgerInfo.consensus_data_hash` 与 `VoteData` 匹配，再校验签名。
    /// 若携带 2-chain timeout，还会校验 timeout 内容与投票 epoch/round 一致。
    pub fn verify(&self, validator: &ValidatorVerifier) -> anyhow::Result<()> {
        // TODO(ibalajiarun): 启用 `RoundTimeoutMsg` 时应确保这里不再携带 timeout。

        ensure!(
            self.ledger_info.consensus_data_hash() == self.vote_data.hash(),
            "Vote's hash mismatch with LedgerInfo"
        );
        validator
            .optimistic_verify(self.author(), &self.ledger_info, &self.signature)
            .context("Failed to verify Vote")?;
        if let Some((timeout, signature)) = &self.two_chain_timeout {
            ensure!(
                (timeout.epoch(), timeout.round())
                    == (self.epoch(), self.vote_data.proposed().round()),
                "2-chain timeout has different (epoch, round) than Vote"
            );
            timeout.verify(validator)?;
            validator
                .verify(self.author(), &timeout.signing_format(), signature)
                .context("Failed to verify 2-chain timeout signature")?;
        }
        // 最后校验 vote data 自身的静态不变量。
        self.vote_data().verify()?;
        Ok(())
    }
}
