// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]
#![deny(deprecated)]

//! # VM 运行时
//!
//! ## 交易流程
//!
//! 单笔交易在 VM 中会先校验签名、大小、gas 和 prologue，再验证脚本/模块，最后执行主体、
//! epilogue 并生成写集。VM 只产出 `TransactionOutput`，不会直接提交存储；状态应用由
//! executor 和 storage 层负责。
//!
//! ```text
//!                   SignedTransaction
//!                            +
//!                            |
//! +--------------------------|-------------------+
//! |  校验     +--------------+--------------+    |
//! |           |                             |    |
//! |           |         校验签名            |    |
//! |           |                             |    |
//! |           +--------------+--------------+    |
//! |                          |                   |
//! |                          |                   |
//! |                          v                   |
//! |           +--------------+--------------+    |
//! |           |                             |    |
//! |           |       校验大小和 gas        |    |
//! |           |                             |    +---------------------------------+
//! |           +--------------+--------------+    |            校验错误             |
//! |                          |                   |                                 |
//! |                          |                   |                                 |
//! |                          v                   |                                 |
//! |           +--------------+--------------+    |                                 |
//! |           |                             |    |                                 |
//! |           |         运行 prologue       |    |                                 |
//! |           |                             |    |                                 |
//! |           +--------------+--------------+    |                                 |
//! |                          |                   |                                 |
//! +--------------------------|-------------------+                                 |
//!                            |                                                     |
//! +--------------------------|-------------------+                                 |
//! |                          v                   |                                 |
//! |  验证     +--------------+--------------+    |                                 |
//! |           |                             |    |                                 |
//! |           |   反序列化脚本并验证参数    |    |                                 |
//! |           |                             |    |                                 |
//! |           +--------------+--------------+    |                                 |
//! |                          |                   |                                 |
//! |                          |                   |                                 v
//! |                          v                   |                    +----------------+------+
//! |           +--------------+--------------+    |                    |                       |
//! |           |                             |    +------------------->+ discard，无写集       |
//! |           |         反序列化模块        |    |   验证错误         |                       |
//! |           |                             |    |                    +----------------+------+
//! |           +--------------+--------------+    |                                 ^
//! |                          |                   |                                 |
//! |                          |                   |                                 |
//! |                          v                   |                                 |
//! |           +--------------+--------------+    |                                 |
//! |           |                             |    |                                 |
//! |           |       验证脚本和模块        |    |                                 |
//! |           |                             |    |                                 |
//! |           +--------------+--------------+    |                                 |
//! |                          |                   |                                 |
//! +--------------------------|-------------------+                                 |
//!                            |                                                     |
//! +--------------------------|-------------------+                                 |
//! |                          v                   |                                 |
//! |  执行     +--------------+--------------+    |                                 |
//! |           |                             |    |                                 |
//! |           |          执行主体           |    |                                 |
//! |           |                             |    |                                 |
//! |           +--------------+--------------+    |                                 |
//! |                          |                   |                                 |
//! |          成功或失败      |                   |                                 |
//! |                          v                   |                                 |
//! |           +--------------+--------------+    |                                 |
//! |           |                             |    +---------------------------------+
//! |           |        运行 epilogue        |    | 不变量违例（内部 panic）
//! |           |                             |    |
//! |           +--------------+--------------+    |
//! |                          |                   |
//! |                          |                   |
//! |                          v                   |
//! |           +--------------+--------------+    |                    +-----------------------+
//! |           |                             |    | 执行失败           |                       |
//! |           |          生成写集           +------------------------>+ keep，只扣 gas        |
//! |           |                             |    |                    |                       |
//! |           +--------------+--------------+    |                    +-----------------------+
//! |                          |                   |
//! +--------------------------|-------------------+
//!                            |
//!                            v
//!             +--------------+--------------+
//!             |                             |
//!             |      keep，交易已执行       |
//!             |          并扣除 gas         |
//!             |                             |
//!             +-----------------------------+
//! ```

#[macro_use]
pub mod counters;
pub mod data_cache;

pub mod aptos_vm;
pub mod block_executor;
mod errors;
pub mod gas;
#[cfg(not(feature = "testing"))]
mod keyless_validation;
#[cfg(feature = "testing")]
pub mod keyless_validation;
pub mod move_vm_ext;
pub mod natives;
pub mod sharded_block_executor;
pub mod system_module_names;
pub mod testing;
pub mod transaction_metadata;
mod transaction_validation;
mod transaction_validation_versioned;
pub mod validator_txns;
pub mod verifier;

pub use crate::aptos_vm::{AptosSimulationVM, AptosVM};
use crate::sharded_block_executor::{executor_client::ExecutorClient, ShardedBlockExecutor};
use aptos_block_executor::txn_provider::default::DefaultTxnProvider;
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfigFromOnchain, partitioner::PartitionedTransactions,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    state_store::StateView,
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo, BlockOutput,
        SignedTransaction, TransactionOutput, VMValidatorResult,
    },
    vm_status::VMStatus,
};
use move_vm_runtime::ModuleStorage;
use std::{marker::Sync, sync::Arc};
pub use verifier::view_function::determine_is_view;

/// VM 的交易校验接口。
///
/// 该 trait 只运行 validation/prologue 相关逻辑，用于 mempool、API 模拟或提交前校验。它不会
/// 生成可提交写集，也不会修改状态；调用方必须提供与交易版本匹配的 `StateView` 和
/// `ModuleStorage`。
pub trait VMValidator {
    /// 执行 Aptos Account prologue 并判断交易是否可进入后续执行。
    ///
    /// 返回值描述 VM 校验结果；即使校验通过，也只代表交易在当前状态视图下满足前置条件，
    /// 不保证之后一定被共识排序或提交。
    fn validate_transaction(
        &self,
        transaction: SignedTransaction,
        state_view: &impl StateView,
        module_storage: &impl ModuleStorage,
    ) -> VMValidatorResult;
}

/// VM block executor 的公共接口。
///
/// 该 trait 负责把一批已签名校验的交易执行成输出向量。输出向量与输入交易保持位置关系；被
/// skip 或 discard 的交易仍然占位，但输出为空或表示 retry/discard。VM 不直接应用这些输出到
/// 状态树，也不提交数据库；调用方必须在 executor workflow 中继续计算 state checkpoint 和
/// ledger update。
pub trait VMBlockExecutor: Send + Sync {
    /// 创建新的 executor 实例。
    ///
    /// 如果实现内部保存 module cache、native cache 或其它状态，必须保证它们在多次执行之间仍
    /// 对当前 `StateView` 有效。同一个 executor 可能先在较新的状态上执行，再被测试或重放路径
    /// 用于较旧状态，因此缓存不能隐式假定版本单调增长。
    fn new() -> Self;

    /// 执行一个交易块，并为每笔输入交易返回对应输出。
    ///
    /// `transaction_slice_metadata` 描述该切片在 block/chunk 中的位置，VM 可据此生成
    /// block epilogue 或状态 checkpoint 相关输出。调用失败会返回 `VMStatus`，由上层决定是否
    /// fallback、retry 或中止执行。
    fn execute_block(
        &self,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        state_view: &(impl StateView + Sync),
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<BlockOutput<SignatureVerifiedTransaction, TransactionOutput>, VMStatus>;

    /// 在不应用 block limit 的情况下执行交易块。
    ///
    /// 该路径用于 state sync 重放等场景：历史交易已经被链上接受，本地执行只需要复核输出，
    /// 不能因为当前 block gas limit 配置变化而拒绝旧交易。
    fn execute_block_no_limit(
        &self,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        state_view: &(impl StateView + Sync),
    ) -> Result<Vec<TransactionOutput>, VMStatus> {
        self.execute_block(
            txn_provider,
            state_view,
            BlockExecutorConfigFromOnchain::new_no_block_limit(),
            // 该 helper 没有 block/chunk 上下文，统一使用 unknown state 元数据。
            TransactionSliceMetadata::unknown(),
        )
        .map(BlockOutput::into_transaction_outputs_forced)
    }

    /// 使用 sharded block executor 执行分片交易并返回结果。
    ///
    /// 默认实现表示当前 VM 不支持该路径；支持者必须保证分片间资源依赖、module cache 和
    /// block epilogue 输出与未分片执行语义一致。
    fn execute_block_sharded<S: StateView + Sync + Send + 'static, E: ExecutorClient<S>>(
        _sharded_block_executor: &ShardedBlockExecutor<S, E>,
        _transactions: PartitionedTransactions,
        _state_view: Arc<S>,
        _onchain_config: BlockExecutorConfigFromOnchain,
    ) -> Result<Vec<TransactionOutput>, VMStatus> {
        unimplemented!("sharded not supported")
    }
}
