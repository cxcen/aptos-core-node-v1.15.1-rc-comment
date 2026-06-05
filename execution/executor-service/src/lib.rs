// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain,
        partitioner::{ShardId, SubBlocksForShard},
    },
    state_store::{state_key::StateKey, state_value::StateValue},
    transaction::{analyzed_transaction::AnalyzedTransaction, TransactionOutput},
    vm_status::VMStatus,
};
use serde::{Deserialize, Serialize};

#[allow(dead_code)] // 后续清理未使用的错误模块时移除。
mod error;
pub mod local_executor_helper;
mod metrics;
pub mod process_executor_service;
mod remote_cordinator_client;
mod remote_cross_shard_client;
pub mod remote_executor_client;
pub mod remote_executor_service;
mod remote_state_view;
mod remote_state_view_service;
#[cfg(test)]
mod test_utils;
#[cfg(test)]
mod tests;
#[cfg(test)]
mod thread_executor_service;

#[derive(Clone, Debug, Deserialize, Serialize)]
/// 远程 shard 执行子块后的返回值。
///
/// 外层结构用于 BCS 消息传输，`inner` 保留 VM 执行成功或失败的原始边界：
/// 成功时按 shard/sub-block 返回 `TransactionOutput`，失败时直接传播 `VMStatus`。
pub struct RemoteExecutionResult {
    pub inner: Result<Vec<Vec<TransactionOutput>>, VMStatus>,
}

impl RemoteExecutionResult {
    pub fn new(inner: Result<Vec<Vec<TransactionOutput>>, VMStatus>) -> Self {
        Self { inner }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// coordinator 发给远程执行 shard 的请求枚举。
///
/// 目前只有执行 block 的命令，保留枚举形态是为了让网络协议可以继续扩展。
pub enum RemoteExecutionRequest {
    ExecuteBlock(ExecuteBlockCommand),
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// 单个远程 shard 执行所需的完整命令。
///
/// 命令拥有该 shard 的 `sub_blocks`、每 shard 并发度以及链上 block executor
/// 配置；发送后 coordinator 不再借用这些交易数据，远端负责反序列化并执行。
pub struct ExecuteBlockCommand {
    pub(crate) sub_blocks: SubBlocksForShard<AnalyzedTransaction>,
    pub(crate) concurrency_level: usize,
    pub(crate) onchain_config: BlockExecutorConfigFromOnchain,
}

impl ExecuteBlockCommand {
    pub fn into(
        self,
    ) -> (
        SubBlocksForShard<AnalyzedTransaction>,
        usize,
        BlockExecutorConfigFromOnchain,
    ) {
        (self.sub_blocks, self.concurrency_level, self.onchain_config)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// 远程 state view 的批量 KV 请求。
///
/// `shard_id` 标识请求方，响应会按该 id 发回对应 shard；`keys`
/// 由执行 shard 从读写 hint 或同步缺页路径收集并拥有。
pub struct RemoteKVRequest {
    pub(crate) shard_id: ShardId,
    pub(crate) keys: Vec<StateKey>,
}

impl RemoteKVRequest {
    pub fn new(shard_id: ShardId, keys: Vec<StateKey>) -> Self {
        Self { shard_id, keys }
    }

    pub fn into(self) -> (ShardId, Vec<StateKey>) {
        (self.shard_id, self.keys)
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
/// 远程 state view 的批量 KV 响应。
///
/// 每个元素保留请求 key 和可选状态值；`None` 表示该 key 在底层 state view 中不存在。
pub struct RemoteKVResponse {
    pub(crate) inner: Vec<(StateKey, Option<StateValue>)>,
}

impl RemoteKVResponse {
    pub fn new(inner: Vec<(StateKey, Option<StateValue>)>) -> Self {
        Self { inner }
    }
}
