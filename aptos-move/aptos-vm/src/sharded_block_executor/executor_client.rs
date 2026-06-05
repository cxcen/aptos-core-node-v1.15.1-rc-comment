// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain, partitioner::PartitionedTransactions,
    },
    state_store::StateView,
    transaction::TransactionOutput,
};
use move_core_types::vm_status::VMStatus;
use std::sync::Arc;

pub struct ShardedExecutionOutput {
    pub sharded_output: Vec<Vec<Vec<TransactionOutput>>>,
    pub global_output: Vec<TransactionOutput>,
}

impl ShardedExecutionOutput {
    pub fn new(
        sharded_output: Vec<Vec<Vec<TransactionOutput>>>,
        global_output: Vec<TransactionOutput>,
    ) -> Self {
        Self {
            sharded_output,
            global_output,
        }
    }

    pub fn into_inner(self) -> (Vec<Vec<Vec<TransactionOutput>>>, Vec<TransactionOutput>) {
        (self.sharded_output, self.global_output)
    }
}

// block executor coordinator 向 executor shard 下发执行请求并控制关闭的接口。
pub trait ExecutorClient<S: StateView + Sync + Send + 'static>: Send + Sync {
    fn num_shards(&self) -> usize;

    // 阻塞执行一个已分区区块，返回每个 shard 按 round 排列的执行输出以及 global shard 输出。
    // 返回值仍只是交易输出，真正提交由上层 executor/storage pipeline 完成。
    fn execute_block(
        &self,
        state_view: Arc<S>,
        transactions: PartitionedTransactions,
        concurrency_level_per_shard: usize,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> Result<ShardedExecutionOutput, VMStatus>;

    fn shutdown(&mut self);
}
