// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{experimental::pipeline_phase::StatelessPipeline, state_replication::StateComputer};
use aptos_consensus_types::executed_block::ExecutedBlock;
use aptos_crypto::HashValue;
use aptos_executor_types::{ExecutorError, ExecutorResult};
use async_trait::async_trait;
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
};

/// `consensus.decoupled = true` 时使用的单例 phase。
///
/// `ExecutionPhase` 从 buffer manager 接收 ordered blocks 并执行。执行完成后，它把
/// ordered blocks 回传给 buffer manager。
///
/// 这是旧的直接执行 phase：每个 block 依赖父 block id 顺序执行，返回的只是 execution output，
/// 还需要后续 signing/commit proof/persisting 才能成为 committed ledger。

pub struct ExecutionRequest {
    /// 已按 consensus 顺序排列的 block；为空时返回 `EmptyBlocks`，避免生成无意义的 commit info。
    pub ordered_blocks: Vec<ExecutedBlock>,
}

impl Debug for ExecutionRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for ExecutionRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "ExecutionRequest({:?})", self.ordered_blocks)
    }
}

pub struct ExecutionResponse {
    pub block_id: HashValue,
    pub inner: ExecutorResult<Vec<ExecutedBlock>>,
}

pub struct ExecutionPhase {
    execution_proxy: Arc<dyn StateComputer>,
}

impl ExecutionPhase {
    pub fn new(execution_proxy: Arc<dyn StateComputer>) -> Self {
        Self { execution_proxy }
    }
}

#[async_trait]
impl StatelessPipeline for ExecutionPhase {
    type Request = ExecutionRequest;
    type Response = ExecutionResponse;

    const NAME: &'static str = "execution";

    async fn process(&self, req: ExecutionRequest) -> ExecutionResponse {
        let ExecutionRequest { ordered_blocks } = req;

        if ordered_blocks.is_empty() {
            // blocks 为空时返回错误。
            return ExecutionResponse {
                block_id: HashValue::zero(),
                inner: Err(ExecutorError::EmptyBlocks),
            };
        }

        // 响应使用最后一个 block id 作为 batch key，buffer manager 以此匹配对应 BufferItem。
        let block_id = ordered_blocks.last().unwrap().id();
        let mut result = vec![];

        for b in ordered_blocks {
            match self.execution_proxy.compute(b.block(), b.parent_id()).await {
                Ok(compute_result) => {
                    result.push(ExecutedBlock::new(b.block().clone(), compute_result));
                },
                Err(e) => {
                    return ExecutionResponse {
                        block_id,
                        inner: Err(e),
                    }
                },
            }
        }

        ExecutionResponse {
            block_id,
            inner: Ok(result),
        }
    }
}
