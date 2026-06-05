// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{network::NetworkSender, pipeline::pipeline_phase::StatelessPipeline};
use aptos_consensus_types::{common::Round, pipelined_block::PipelinedBlock};
use aptos_executor_types::ExecutorResult;
use aptos_types::{epoch_change::EpochChangeProof, ledger_info::LedgerInfoWithSignatures};
use async_trait::async_trait;
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
};

/// `consensus.decoupled = true` 时使用的单例 phase。
///
/// `PersistingPhase` 从 buffer manager 接收已聚合 commit proof 的 blocks，并持久化提交。
/// 成功后返回响应给 buffer manager。
///
/// 进入该阶段说明 commit proof 已聚合；这里等待 block 内部 commit ledger future 完成，并在 epoch
/// 结束时广播 epoch change proof。pre-commit 可能早已完成，但只有 commit ledger 成功后才算提交。

pub struct PersistingRequest {
    pub blocks: Vec<Arc<PipelinedBlock>>,
    pub commit_ledger_info: LedgerInfoWithSignatures,
}

impl Debug for PersistingRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for PersistingRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "PersistingRequest({:?}, {})",
            self.blocks, self.commit_ledger_info,
        )
    }
}

pub type PersistingResponse = ExecutorResult<Round>;

pub struct PersistingPhase {
    commit_msg_tx: Arc<NetworkSender>,
}

impl PersistingPhase {
    pub fn new(commit_msg_tx: Arc<NetworkSender>) -> Self {
        Self { commit_msg_tx }
    }
}

#[async_trait]
impl StatelessPipeline for PersistingPhase {
    type Request = PersistingRequest;
    type Response = PersistingResponse;

    const NAME: &'static str = "persisting";

    async fn process(&self, req: PersistingRequest) -> PersistingResponse {
        let PersistingRequest {
            blocks,
            commit_ledger_info,
        } = req;

        for b in &blocks {
            if let Some(tx) = b.pipeline_tx().lock().as_mut() {
                // commit proof 注入 block 内部 pipeline，解开 commit_ledger 依赖。
                // sender take 后不会被 reset 或重复响应再次触发。
                tx.commit_proof_tx
                    .take()
                    .map(|tx| tx.send(commit_ledger_info.clone()));
            }
            b.wait_for_commit_ledger().await;
        }

        let response = Ok(blocks.last().expect("Blocks can't be empty").round());
        if commit_ledger_info.ledger_info().ends_epoch() {
            // epoch-ending commit proof 需要广播给 peers，帮助落后节点完成 epoch change。
            self.commit_msg_tx
                .send_epoch_change(EpochChangeProof::new(vec![commit_ledger_info], false))
                .await;
        }
        response
    }
}
