// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::sharded_block_executor::{
    counters::{
        NUM_EXECUTOR_SHARDS, SHARDED_BLOCK_EXECUTION_SECONDS,
        SHARDED_EXECUTION_RESULT_AGGREGATION_SECONDS,
    },
    executor_client::ExecutorClient,
};
use aptos_logger::info;
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain,
        partitioner::{PartitionedTransactions, SubBlocksForShard},
    },
    state_store::StateView,
    transaction::{analyzed_transaction::AnalyzedTransaction, TransactionOutput},
};
use move_core_types::vm_status::VMStatus;
use std::{marker::PhantomData, sync::Arc};

pub mod aggr_overridden_state_view;
pub mod coordinator_client;
mod counters;
pub mod cross_shard_client;
mod cross_shard_state_view;
pub mod executor_client;
pub mod global_executor;
pub mod local_executor_shard;
pub mod messages;
pub mod remote_state_value;
pub mod sharded_aggregator_service;
pub mod sharded_executor_service;

/// sharded block executor 的 coordinator。
///
/// 它把已分区交易发送给多个 executor shard，等待每个 shard 返回按 round 分组的
/// `TransactionOutput`，再按全局执行顺序拼接结果。coordinator 只聚合 VM 输出，不直接提交存储。
pub struct ShardedBlockExecutor<S: StateView + Sync + Send + 'static, C: ExecutorClient<S>> {
    executor_client: C,
    phantom: PhantomData<S>,
}

pub enum ExecutorShardCommand<S> {
    ExecuteSubBlocks(
        Arc<S>,
        SubBlocksForShard<AnalyzedTransaction>,
        usize,
        BlockExecutorConfigFromOnchain,
    ),
    Stop,
}

impl<S: StateView + Sync + Send + 'static, C: ExecutorClient<S>> ShardedBlockExecutor<S, C> {
    pub fn new(executor_client: C) -> Self {
        info!(
            "Creating a new ShardedBlockExecutor with {} shards",
            executor_client.num_shards()
        );
        Self {
            executor_client,
            phantom: PhantomData,
        }
    }

    pub fn num_shards(&self) -> usize {
        self.executor_client.num_shards()
    }

    /// 并行执行一个已分区区块。
    ///
    /// 调用方已完成 partitioning；这里按 shard 分发 sub-block，收集 remote/local shard 输出，
    /// 再追加 global shard 输出。返回值保持交易顺序，仍然只是待提交的执行输出。
    pub fn execute_block(
        &self,
        state_view: Arc<S>,
        transactions: PartitionedTransactions,
        concurrency_level_per_shard: usize,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> Result<Vec<TransactionOutput>, VMStatus> {
        let _timer = SHARDED_BLOCK_EXECUTION_SECONDS.start_timer();
        let num_executor_shards = self.executor_client.num_shards();
        NUM_EXECUTOR_SHARDS.set(num_executor_shards as i64);
        assert_eq!(
            num_executor_shards,
            transactions.num_shards(),
            "Block must be partitioned into {} sub-blocks",
            num_executor_shards
        );
        let (sharded_output, global_output) = self
            .executor_client
            .execute_block(
                state_view,
                transactions,
                concurrency_level_per_shard,
                onchain_config,
            )?
            .into_inner();
        // 等待所有 executor shard 回传结果，然后按 shard id 和 round 恢复确定性顺序。
        info!("ShardedBlockExecutor Received all results");
        let _aggregation_timer = SHARDED_EXECUTION_RESULT_AGGREGATION_SECONDS.start_timer();
        let num_rounds = sharded_output[0].len();
        let mut aggregated_results = vec![];
        let mut ordered_results = vec![vec![]; num_executor_shards * num_rounds];
        // 先按 round 顺序追加各 shard 输出。
        for (shard_id, results_from_shard) in sharded_output.into_iter().enumerate() {
            for (round, result) in results_from_shard.into_iter().enumerate() {
                ordered_results[round * num_executor_shards + shard_id] = result;
            }
        }

        for result in ordered_results.into_iter() {
            aggregated_results.extend(result);
        }

        // 最后追加 global shard 输出。
        aggregated_results.extend(global_output);

        Ok(aggregated_results)
    }

    pub fn shutdown(&mut self) {
        self.executor_client.shutdown();
    }
}
