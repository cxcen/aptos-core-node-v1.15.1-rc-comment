// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos VM 到通用 Block-STM 执行器的适配层。
//!
//! 本模块把 VM 的 `VMOutput` 包装成 Block-STM 可校验、可物化的输出类型。Block-STM 负责推测
//! 调度和冲突检测；这里负责在物化前后暴露资源写集、delayed field、事件、module 写入和
//! speculative log flush。输出被物化后会从 `vm_output` 转移到 `committed_output`，避免同一份
//! 写集被重复消费。

pub(crate) mod vm_wrapper;

use crate::counters::{BLOCK_EXECUTOR_CONCURRENCY, BLOCK_EXECUTOR_EXECUTE_BLOCK_SECONDS};
use aptos_aggregator::{
    delayed_change::DelayedChange, delta_change_set::DeltaOp, resolver::TAggregatorV1View,
};
use aptos_block_executor::{
    code_cache_global_manager::AptosModuleCacheManager,
    errors::BlockExecutionError,
    executor::BlockExecutor,
    task::{
        AfterMaterializationOutput, BeforeMaterializationOutput, ExecutorTask,
        TransactionOutput as BlockExecutorTransactionOutput,
    },
    txn_commit_hook::TransactionCommitHook,
    txn_provider::TxnProvider,
    types::InputOutputKey,
};
use aptos_types::{
    block_executor::{
        config::BlockExecutorConfig, transaction_slice_metadata::TransactionSliceMetadata,
    },
    contract_event::ContractEvent,
    error::{code_invariant_error, PanicError},
    fee_statement::FeeStatement,
    state_store::{state_key::StateKey, state_value::StateValueMetadata, StateView, StateViewId},
    transaction::{
        signature_verified_transaction::SignatureVerifiedTransaction, AuxiliaryInfo, BlockOutput,
        TransactionOutput, TransactionStatus,
    },
    write_set::WriteOp,
};
use aptos_vm_logging::{flush_speculative_logs, init_speculative_logs};
use aptos_vm_types::{
    abstract_write_op::AbstractResourceWriteOp, module_write_set::ModuleWrite, output::VMOutput,
    resolver::ResourceGroupSize,
};
use move_core_types::{
    language_storage::StructTag,
    value::MoveTypeLayout,
    vm_status::{StatusCode, VMStatus},
};
use move_vm_runtime::execution_tracing::Trace;
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use once_cell::sync::OnceCell;
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    marker::PhantomData,
};
use triomphe::Arc as TriompheArc;
use vm_wrapper::AptosExecutorTask;

/// block executor 使用的交易输出包装。
///
/// 推测执行刚结束时只保存 `VMOutput`。Block-STM 完成 delayed field、aggregator 和资源组物化
/// 后，会把它消费并写入 `committed_output`。因此调用方必须按阶段访问：物化前通过
/// `BeforeMaterializationGuard` 读 VM 输出，物化后通过 `AfterMaterializationGuard` 读最终
/// `TransactionOutput`。
#[derive(Debug)]
pub struct AptosTransactionOutput {
    vm_output: Option<VMOutput>,
    committed_output: OnceCell<TransactionOutput>,
}

impl AptosTransactionOutput {
    pub fn new(output: VMOutput) -> Self {
        Self {
            vm_output: Some(output),
            committed_output: OnceCell::new(),
        }
    }

    fn take_output(mut self) -> TransactionOutput {
        match self.committed_output.take() {
            Some(output) => output,
            // TODO：理想情况下所有路径都应从 `committed_output` 取值，或为 skip output 提供
            // 专门 API，避免为了未提交交易构造空数据结构。当前保留该分支是因为
            // `skip_output()` 交易不会进入 commit 物化流程。
            None => self
                .vm_output
                .take()
                .expect("Output must be set")
                .into_transaction_output()
                .expect("Transaction output is not already materialized"),
        }
    }
}

pub struct AfterMaterializationGuard<'a> {
    output: &'a TransactionOutput,
}

impl<'a> AfterMaterializationOutput<SignatureVerifiedTransaction>
    for AfterMaterializationGuard<'a>
{
    fn fee_statement(&self) -> FeeStatement {
        if let Ok(Some(fee_statement)) = self.output.try_extract_fee_statement() {
            return fee_statement;
        }
        FeeStatement::zero()
    }

    fn has_new_epoch_event(&self) -> bool {
        self.output.has_new_epoch_event()
    }
}

/// 物化前读取 `VMOutput` 的 guard。
///
/// guard 只借用尚未消费的 `vm_output`，用于 Block-STM 收集写摘要、资源组、delayed field 和
/// 事件。调用方不能在 `incorporate_materialized_txn_output()` 消费 `vm_output` 后再持有或使用
/// 这些引用。
pub struct BeforeMaterializationGuard<'a> {
    guard: &'a VMOutput,
}

impl BeforeMaterializationOutput<SignatureVerifiedTransaction> for BeforeMaterializationGuard<'_> {
    fn fee_statement(&self) -> FeeStatement {
        *self.guard.fee_statement()
    }

    fn has_new_epoch_event(&self) -> bool {
        self.guard
            .events()
            .iter()
            .map(|(event, _)| event)
            .any(ContractEvent::is_new_epoch_event)
    }

    fn output_approx_size(&self) -> u64 {
        self.guard.materialized_size()
    }

    fn get_write_summary(&self) -> HashSet<InputOutputKey<StateKey, StructTag>> {
        let mut writes = HashSet::new();

        for (state_key, write) in self.guard.resource_write_set() {
            match write {
                AbstractResourceWriteOp::Write(_)
                | AbstractResourceWriteOp::WriteWithDelayedFields(_) => {
                    writes.insert(InputOutputKey::Resource(state_key.clone()));
                },
                AbstractResourceWriteOp::WriteResourceGroup(write) => {
                    for tag in write.inner_ops().keys() {
                        writes.insert(InputOutputKey::Group(state_key.clone(), tag.clone()));
                    }
                },
                AbstractResourceWriteOp::InPlaceDelayedFieldChange(_)
                | AbstractResourceWriteOp::ResourceGroupInPlaceDelayedFieldChange(_) => {
                    // 原地 delayed field 变更不在资源 key 层面产生普通写冲突；真正的 delayed
                    // field 依赖由下面的 `delayed_field_change_set` 单独注册。
                },
            }
        }

        for identifier in self.guard.delayed_field_change_set().keys() {
            writes.insert(InputOutputKey::DelayedField(*identifier));
        }

        writes
    }

    // TODO：这些接口仍会克隆较大的数据结构。后续应让 Block-STM 直接消费借用视图，减少物化前
    // 的内存分配。
    fn resource_group_write_set(
        &self,
    ) -> HashMap<
        StateKey,
        (
            WriteOp,
            ResourceGroupSize,
            BTreeMap<StructTag, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
        ),
    > {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::WriteResourceGroup(group_write) = write {
                    Some((
                        key.clone(),
                        (
                            group_write.metadata_op().clone(),
                            group_write
                                .maybe_group_op_size()
                                .unwrap_or(ResourceGroupSize::zero_combined()),
                            group_write
                                .inner_ops()
                                .iter()
                                .map(|(tag, (op, maybe_layout))| {
                                    (tag.clone(), (op.clone(), maybe_layout.clone()))
                                })
                                .collect(),
                        ),
                    ))
                } else {
                    None
                }
            })
            .collect()
    }

    fn for_each_resource_key_no_aggregator_v1(
        &self,
        callback: &mut dyn FnMut(&StateKey) -> Result<(), PanicError>,
    ) -> Result<(), PanicError> {
        for key in self
            .guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| match write {
                AbstractResourceWriteOp::Write(_)
                | AbstractResourceWriteOp::WriteWithDelayedFields(_) => Some(key),
                _ => None,
            })
        {
            callback(key)?;
        }
        Ok(())
    }

    fn for_each_resource_group_key_and_tags(
        &self,
        callback: &mut dyn FnMut(&StateKey, HashSet<&StructTag>) -> Result<(), PanicError>,
    ) -> Result<(), PanicError> {
        for (key, tags) in self
            .guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::WriteResourceGroup(group_write) = write {
                    Some((key, group_write.inner_ops().keys().collect()))
                } else {
                    None
                }
            })
        {
            callback(key, tags)?;
        }

        Ok(())
    }

    /// 更高效地提取资源组 metadata 写入，避免克隆完整 `inner_ops`。
    fn resource_group_metadata_ops(&self) -> Vec<(StateKey, WriteOp)> {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::WriteResourceGroup(group_write) = write {
                    Some((key.clone(), group_write.metadata_op().clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    fn resource_write_set(
        &self,
    ) -> HashMap<StateKey, (TriompheArc<WriteOp>, Option<TriompheArc<MoveTypeLayout>>)> {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| match write {
                AbstractResourceWriteOp::Write(write_op) => {
                    Some((key.clone(), (TriompheArc::new(write_op.clone()), None)))
                },
                AbstractResourceWriteOp::WriteWithDelayedFields(write) => Some((
                    key.clone(),
                    (
                        TriompheArc::new(write.write_op.clone()),
                        Some(write.layout.clone()),
                    ),
                )),
                _ => None,
            })
            .collect()
    }

    /// 返回 module 写集；物化消费 `vm_output` 后不得再调用。
    fn module_write_set(&self) -> &BTreeMap<StateKey, ModuleWrite<WriteOp>> {
        self.guard.module_write_set()
    }

    /// 返回 aggregator v1 写集；物化消费 `vm_output` 后不得再调用。
    fn aggregator_v1_write_set(&self) -> BTreeMap<StateKey, WriteOp> {
        self.guard.aggregator_v1_write_set().clone()
    }

    /// 返回 aggregator v1 delta；物化消费 `vm_output` 后不得再调用。
    fn aggregator_v1_delta_set(&self) -> BTreeMap<StateKey, DeltaOp> {
        self.guard.aggregator_v1_delta_set().clone()
    }

    /// 返回 delayed field 变更集；物化消费 `vm_output` 后不得再调用。
    fn delayed_field_change_set(&self) -> BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>> {
        self.guard.delayed_field_change_set().clone()
    }

    fn reads_needing_delayed_field_exchange(
        &self,
    ) -> Vec<(StateKey, StateValueMetadata, TriompheArc<MoveTypeLayout>)> {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::InPlaceDelayedFieldChange(change) = write {
                    Some((key.clone(), change.metadata.clone(), change.layout.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    fn group_reads_needing_delayed_field_exchange(&self) -> Vec<(StateKey, StateValueMetadata)> {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::ResourceGroupInPlaceDelayedFieldChange(change) =
                    write
                {
                    Some((key.clone(), change.metadata.clone()))
                } else {
                    None
                }
            })
            .collect()
    }

    /// 返回事件及 layout；物化消费 `vm_output` 后不得再调用。
    fn get_events(&self) -> Vec<(ContractEvent, Option<MoveTypeLayout>)> {
        self.guard.events().to_vec()
    }

    // 这些 legacy 接口主要服务 BlockSTMv1；BlockSTMv2 已有更高效的路径。暂时保留它们可以
    // 对比不同实现的行为。若要迁移 sequential execution 和 BlockSTMv1，需要谨慎保持输出
    // 顺序、资源组冲突和 delayed field 语义一致。
    //
    // 该函数内部会克隆并分配新 vector，仅供 BlockSTMv1 使用。
    fn legacy_v1_resource_group_tags(&self) -> Vec<(StateKey, HashSet<StructTag>)> {
        self.guard
            .resource_write_set()
            .iter()
            .flat_map(|(key, write)| {
                if let AbstractResourceWriteOp::WriteResourceGroup(group_write) = write {
                    Some((
                        key.clone(),
                        group_write.inner_ops().keys().cloned().collect(),
                    ))
                } else {
                    None
                }
            })
            .collect()
    }
}

impl BlockExecutorTransactionOutput for AptosTransactionOutput {
    type AfterMaterializationGuard<'a> = AfterMaterializationGuard<'a>;
    type BeforeMaterializationGuard<'a> = BeforeMaterializationGuard<'a>;
    type Txn = SignatureVerifiedTransaction;

    fn committed_output(&self) -> &OnceCell<TransactionOutput> {
        &self.committed_output
    }

    /// 为 `SkipRest` 之后的交易或输出构造失败场景生成占位输出。
    ///
    /// 这些交易不会被当作成功执行提交；`Retry` 状态让上层知道当前块剩余部分需要在新的执行
    /// 边界重新处理。
    fn skip_output() -> Self {
        Self::new(VMOutput::empty_with_status(TransactionStatus::Retry))
    }

    fn discard_output(discard_code: StatusCode) -> Self {
        Self::new(VMOutput::empty_with_status(TransactionStatus::Discard(
            discard_code,
        )))
    }

    fn before_materialization<'a>(&'a self) -> Result<BeforeMaterializationGuard<'a>, PanicError> {
        Ok(BeforeMaterializationGuard {
            guard: self
                .vm_output
                .as_ref()
                .ok_or_else(|| code_invariant_error("Output must be set but not materialized"))?,
        })
    }

    fn after_materialization<'a>(&'a self) -> Result<AfterMaterializationGuard<'a>, PanicError> {
        Ok(AfterMaterializationGuard {
            output: self
                .committed_output
                .get()
                .ok_or_else(|| code_invariant_error("Output must be materialized"))?,
        })
    }

    fn is_materialized_and_success(&self) -> bool {
        if let Some(output) = self.committed_output.get() {
            return output
                .status()
                .as_kept_status()
                .is_ok_and(|status| status.is_success());
        }
        false
    }

    fn check_materialization(&self) -> Result<bool, PanicError> {
        if let Some(output) = self.committed_output.get() {
            if output.status().is_retry() {
                return Err(code_invariant_error(
                    "Committed output must not have is_retry set.",
                ));
            }
            Ok(true)
        } else {
            if !self
                .vm_output
                .as_ref()
                .is_some_and(|output| output.status().is_retry())
            {
                return Err(code_invariant_error(
                    "Non-committed output must exist with is_retry set.",
                ));
            }
            Ok(false)
        }
    }

    fn incorporate_materialized_txn_output(
        &mut self,
        aggregator_v1_writes: Vec<(StateKey, WriteOp)>,
        materialized_resource_write_set: Vec<(StateKey, WriteOp)>,
        materialized_events: Vec<ContractEvent>,
    ) -> Result<Trace, PanicError> {
        // 创建最终 `TransactionOutput` 前先取出 trace，供 replay/调试使用。随后 `vm_output`
        // 被消费，后续只能通过 `committed_output` 访问物化结果。
        let mut vm_output = self
            .vm_output
            .take()
            .expect("Output must be set to incorporate materialized data");
        let trace = vm_output.take_trace();

        self.committed_output
            .set(
                vm_output.into_transaction_output_with_materialized_write_set(
                    aggregator_v1_writes,
                    materialized_resource_write_set,
                    materialized_events,
                )?,
            )
            .map_err(|_| {
                code_invariant_error(
                    "Could not combine VMOutput with the materialized resource and event data",
                )
            })?;
        Ok(trace)
    }

    fn set_txn_output_for_non_dynamic_change_set(&mut self) {
        assert!(
            self.committed_output
                .set(
                    self.vm_output
                        .take()
                        .expect("Output must be set to incorporate materialized data")
                        .into_transaction_output()
                        .expect("We should be able to always convert to transaction output"),
                )
                .is_ok(),
            "Could not combine VMOutput with the materialized resource and event data"
        );
    }

    // 仅顺序执行路径使用；它只在原 `VMOutput` 上物化 aggregator v1，不设置
    // `committed_output`。
    fn legacy_sequential_materialize_agg_v1(
        &mut self,
        view: &impl TAggregatorV1View<Identifier = StateKey>,
    ) {
        self.vm_output
            .as_mut()
            .expect("Output must be set to incorporate materialized data")
            .try_materialize(view)
            .expect("Delta materialization failed");
    }
}

pub struct AptosBlockExecutorWrapper<
    E: ExecutorTask<
        Txn = SignatureVerifiedTransaction,
        Error = VMStatus,
        Output = AptosTransactionOutput,
    >,
> {
    _phantom: PhantomData<E>,
}

impl<
        E: ExecutorTask<
            Txn = SignatureVerifiedTransaction,
            AuxiliaryInfo = AuxiliaryInfo,
            Error = VMStatus,
            Output = AptosTransactionOutput,
        >,
    > AptosBlockExecutorWrapper<E>
{
    pub fn execute_block<
        S: StateView + Sync,
        L: TransactionCommitHook,
        TP: TxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo> + Sync,
    >(
        signature_verified_block: &TP,
        state_view: &S,
        module_cache_manager: &AptosModuleCacheManager,
        config: BlockExecutorConfig,
        transaction_slice_metadata: TransactionSliceMetadata,
        transaction_commit_listener: Option<L>,
    ) -> Result<BlockOutput<SignatureVerifiedTransaction, TransactionOutput>, VMStatus> {
        let _timer = BLOCK_EXECUTOR_EXECUTE_BLOCK_SECONDS.start_timer();

        let num_txns = signature_verified_block.num_txns();
        if state_view.id() != StateViewId::Miscellaneous {
            // `Miscellaneous` 上下文用于测试，可能并发调用 `execute_block`；该场景关闭
            // speculative logs，避免多个测试执行块同时 flush 同一全局日志缓冲。
            init_speculative_logs(num_txns);
        }

        BLOCK_EXECUTOR_CONCURRENCY.set(config.local.concurrency_level as i64);

        let mut module_cache_manager_guard = module_cache_manager.try_lock(
            &state_view,
            &config.local.module_cache_config,
            transaction_slice_metadata,
        )?;

        let executor =
            BlockExecutor::<SignatureVerifiedTransaction, E, S, L, TP, AuxiliaryInfo>::new(
                config,
                transaction_commit_listener,
            );

        let ret = executor.execute_block(
            signature_verified_block,
            state_view,
            &transaction_slice_metadata,
            &mut module_cache_manager_guard,
        );
        match ret {
            Ok(block_output) => {
                let (transaction_outputs, block_epilogue_txn) = block_output.into_inner();
                let output_vec: Vec<_> = transaction_outputs
                    .into_iter()
                    .map(|output| output.take_output())
                    .collect();

                // 只 flush 已提交前缀的 speculative logs。`Retry` 及其后的交易会在新的执行边界
                // 重跑，不能把这次推测日志当作最终提交日志。
                let pos = output_vec.partition_point(|o| !o.status().is_retry());

                if state_view.id() != StateViewId::Miscellaneous {
                    // 测试用 `Miscellaneous` 上下文关闭 speculative logs；见初始化处说明。
                    flush_speculative_logs(pos);
                }

                Ok(BlockOutput::new(output_vec, block_epilogue_txn))
            },
            Err(BlockExecutionError::FatalBlockExecutorError(PanicError::CodeInvariantError(
                err_msg,
            ))) => Err(VMStatus::Error {
                status_code: StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
                sub_status: None,
                message: Some(err_msg),
            }),
            Err(BlockExecutionError::FatalVMError(err)) => Err(err),
        }
    }
}

/// 使用 `AptosExecutorTask` 的标准 VM block executor 包装类型。
pub type AptosVMBlockExecutorWrapper = AptosBlockExecutorWrapper<AptosExecutorTask>;
