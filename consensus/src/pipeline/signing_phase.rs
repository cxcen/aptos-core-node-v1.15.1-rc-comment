// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline::pipeline_phase::StatelessPipeline;
use aptos_consensus_types::pipelined_block::PipelinedBlock;
use aptos_crypto::bls12381;
use aptos_safety_rules::Error;
use aptos_types::ledger_info::{LedgerInfo, LedgerInfoWithSignatures};
use async_trait::async_trait;
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
};

/// `consensus.decoupled = true` 时使用的单例 phase。
///
/// `SigningPhase` 从 buffer manager 接收已执行 blocks，并通过 safety rules 签名。
/// 从 safety rules 拿到签名后，它把签名和可能的错误回传给 buffer manager。
///
/// 签名对象是 commit ledger info，而不是 ordered proof 本身；签名结果形成 commit vote，
/// 仍需 reliable broadcast/聚合为 commit decision 后才能持久化提交。

pub struct SigningRequest {
    /// ordered proof 用于 safety rules 判断该 commit vote 是否建立在正确的 ordering 证明上。
    pub ordered_ledger_info: LedgerInfoWithSignatures,
    pub commit_ledger_info: LedgerInfo,
    pub blocks: Vec<Arc<PipelinedBlock>>,
}

impl Debug for SigningRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for SigningRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "SigningRequest({}, {})",
            self.ordered_ledger_info, self.commit_ledger_info
        )
    }
}

pub trait CommitSignerProvider: Send + Sync {
    fn sign_commit_vote(
        &self,
        ledger_info: LedgerInfoWithSignatures,
        new_ledger_info: LedgerInfo,
    ) -> Result<bls12381::Signature, Error>;
}

pub struct SigningResponse {
    pub signature_result: Result<bls12381::Signature, Error>,
    pub commit_ledger_info: LedgerInfo,
}

pub struct SigningPhase {
    safety_rule_handle: Arc<dyn CommitSignerProvider>,
}

impl SigningPhase {
    pub fn new(safety_rule_handle: Arc<dyn CommitSignerProvider>) -> Self {
        Self { safety_rule_handle }
    }
}

#[async_trait]
impl StatelessPipeline for SigningPhase {
    type Request = SigningRequest;
    type Response = SigningResponse;

    const NAME: &'static str = "signing";

    async fn process(&self, req: SigningRequest) -> SigningResponse {
        let SigningRequest {
            ordered_ledger_info,
            commit_ledger_info,
            blocks,
        } = req;

        let signature_result = if let Some(fut) = blocks
            .last()
            .expect("Blocks can't be empty")
            .pipeline_futs()
        {
            // decoupled block 内部 pipeline 已经有 commit_vote_fut 时复用其签名，
            // 避免同一个 block 在两条路径上重复调用 safety rules。
            fut.commit_vote_fut
                .clone()
                .await
                .map(|vote| vote.signature().clone())
                .map_err(|e| Error::InternalError(e.to_string()))
        } else {
            self.safety_rule_handle
                .sign_commit_vote(ordered_ledger_info, commit_ledger_info.clone())
        };

        SigningResponse {
            signature_result,
            commit_ledger_info,
        }
    }
}
