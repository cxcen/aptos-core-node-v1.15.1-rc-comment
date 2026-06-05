// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline::{
    execution_wait_phase::ExecutionWaitRequest, pipeline_phase::StatelessPipeline,
};
use aptos_consensus_types::pipelined_block::PipelinedBlock;
use aptos_crypto::HashValue;
use async_trait::async_trait;
use futures::FutureExt;
use std::{
    fmt::{Debug, Display, Formatter},
    sync::Arc,
};

/// `consensus.decoupled = true` 时使用的单例 phase。
///
/// `ExecutionSchedulePhase` 从 buffer manager 接收 ordered blocks，并把它们发送给
/// `ExecutionPipeline`。
///
/// schedule 阶段只把 ordered blocks 的依赖信号接通，并返回等待执行结果的 future；
/// 真正等待发生在 `ExecutionWaitPhase`，这样 buffer manager 可以把调度和等待拆开统计/取消。

pub struct ExecutionRequest {
    pub ordered_blocks: Vec<Arc<PipelinedBlock>>,
}

impl Debug for ExecutionRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self)
    }
}

impl Display for ExecutionRequest {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "ExecutionScheduleRequest({:?})", self.ordered_blocks)
    }
}

pub struct ExecutionSchedulePhase;

impl ExecutionSchedulePhase {
    pub fn new() -> Self {
        Self
    }
}

#[async_trait]
impl StatelessPipeline for ExecutionSchedulePhase {
    type Request = ExecutionRequest;
    type Response = ExecutionWaitRequest;

    const NAME: &'static str = "execution_schedule";

    async fn process(&self, req: ExecutionRequest) -> ExecutionWaitRequest {
        let ExecutionRequest { mut ordered_blocks } = req;

        let block_id = match ordered_blocks.last() {
            Some(block) => block.id(),
            None => {
                return ExecutionWaitRequest {
                    block_id: HashValue::zero(),
                    fut: Box::pin(async { Err(aptos_executor_types::ExecutorError::EmptyBlocks) }),
                }
            },
        };

        for b in &ordered_blocks {
            if let Some(tx) = b.pipeline_tx().lock().as_mut() {
                // 将 randomness / secret shared key 送入 block 内部 pipeline。
                // sender 只能使用一次，take 后后续 reset/drop 不会重复唤醒同一个阶段。
                tx.rand_tx.take().map(|tx| tx.send(b.randomness().cloned()));
                tx.secret_shared_key_tx
                    .take()
                    .map(|tx| tx.send(b.secret_shared_key().cloned()));
            }
        }

        let fut = async move {
            for b in ordered_blocks.iter_mut() {
                // 等待 execute -> ledger update/pre-commit 前置结果写回 PipelinedBlock。
                let (compute_result, execution_time) = b.wait_for_compute_result().await?;
                b.set_compute_result(compute_result, execution_time);
            }
            Ok(ordered_blocks)
        }
        .boxed();

        ExecutionWaitRequest { block_id, fut }
    }
}
