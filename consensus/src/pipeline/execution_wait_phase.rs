// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline::{buffer_item::ExecutionFut, pipeline_phase::StatelessPipeline};
use aptos_consensus_types::pipelined_block::PipelinedBlock;
use aptos_crypto::HashValue;
use aptos_executor_types::ExecutorResult;
use async_trait::async_trait;
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
};

/// `consensus.decoupled = true` 时使用的单例 phase。
///
/// `ExecutionWaitPhase` 从 `ExecutionSchedulePhase` 接收已调度的 execution futures，
/// 并等待 `ExecutionPipeline` 返回执行结果。
///
/// reset 时 phase 外层会丢弃/取消尚未完成的请求；如果 future 返回旧 block id，buffer manager
/// 还会再次按 cursor 检查，避免旧结果污染新 pipeline。

pub struct ExecutionWaitRequest {
    /// 用于把异步执行结果匹配回 BufferItem 的最后一个 block id。
    pub block_id: HashValue,
    pub fut: ExecutionFut,
}

impl Debug for ExecutionWaitRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for ExecutionWaitRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "ExecutionRequest({:?})", self.block_id)
    }
}

pub struct ExecutionResponse {
    pub block_id: HashValue,
    pub inner: ExecutorResult<Vec<Arc<PipelinedBlock>>>,
}

pub struct ExecutionWaitPhase;

#[async_trait]
impl StatelessPipeline for ExecutionWaitPhase {
    type Request = ExecutionWaitRequest;
    type Response = ExecutionResponse;

    const NAME: &'static str = "execution";

    async fn process(&self, req: ExecutionWaitRequest) -> ExecutionResponse {
        let ExecutionWaitRequest { block_id, fut } = req;

        ExecutionResponse {
            block_id,
            inner: fut.await,
        }
    }
}
