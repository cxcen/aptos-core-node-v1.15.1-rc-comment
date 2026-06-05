// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    abstract_write_op::AbstractResourceWriteOp,
    change_set::{ChangeSetInterface, VMChangeSet},
    module_write_set::{ModuleWrite, ModuleWriteSet},
};
use aptos_aggregator::{
    delayed_change::DelayedChange, delta_change_set::DeltaOp, resolver::AggregatorV1Resolver,
};
use aptos_types::{
    contract_event::ContractEvent,
    error::{code_invariant_error, PanicError},
    fee_statement::FeeStatement,
    state_store::state_key::StateKey,
    transaction::{TransactionAuxiliaryData, TransactionOutput, TransactionStatus},
    write_set::WriteOp,
};
use derivative::Derivative;
use move_core_types::{
    value::MoveTypeLayout,
    vm_status::{StatusCode, VMStatus},
};
use move_vm_runtime::execution_tracing::Trace;
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use std::{collections::BTreeMap, mem};

/// VM 执行单笔交易后产生的内部输出。
///
/// **WARNING**: 该类型只应该在 VM/executor 内部流转。它仍可能持有尚未物化的
/// aggregator deltas、delayed field 变化、resource group 写入以及单独的 module write set。
/// storage 后端只能消费 `TransactionOutput`，因为那一层要求所有写入都已经转换成有序的
/// concrete `WriteOp` 和 events。
#[derive(Derivative)]
#[derivative(Debug, Clone, Eq, PartialEq)]
pub struct VMOutput {
    change_set: VMChangeSet,
    module_write_set: ModuleWriteSet,
    fee_statement: FeeStatement,
    status: TransactionStatus,
    /// Move VM 对用户交易 payload 的执行 trace。
    ///
    /// `VMOutput` 创建时总是持有空 trace；真正的 trace 由执行器在 Move VM 执行完成后显式写入。
    /// 转换成 storage 输出前必须先取走 trace，否则 trace 的所有权会意外跨过 VM/storage 边界。
    #[derivative(PartialEq = "ignore", Debug = "ignore")]
    trace: Trace,
}

impl VMOutput {
    pub fn new(
        change_set: VMChangeSet,
        module_write_set: ModuleWriteSet,
        fee_statement: FeeStatement,
        status: TransactionStatus,
    ) -> Self {
        Self {
            change_set,
            module_write_set,
            fee_statement,
            status,
            trace: Trace::empty(),
        }
    }

    pub fn empty_with_status(status: TransactionStatus) -> Self {
        Self {
            change_set: VMChangeSet::empty(),
            module_write_set: ModuleWriteSet::empty(),
            fee_statement: FeeStatement::zero(),
            status,
            trace: Trace::empty(),
        }
    }

    pub fn aggregator_v1_delta_set(&self) -> &BTreeMap<StateKey, DeltaOp> {
        self.change_set.aggregator_v1_delta_set()
    }

    pub fn aggregator_v1_write_set(&self) -> &BTreeMap<StateKey, WriteOp> {
        self.change_set.aggregator_v1_write_set()
    }

    pub fn resource_write_set(&self) -> &BTreeMap<StateKey, AbstractResourceWriteOp> {
        self.change_set.resource_write_set()
    }

    pub fn module_write_set(&self) -> &BTreeMap<StateKey, ModuleWrite<WriteOp>> {
        self.module_write_set.writes()
    }

    pub fn delayed_field_change_set(
        &self,
    ) -> &BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>> {
        self.change_set.delayed_field_change_set()
    }

    pub fn events(&self) -> &[(ContractEvent, Option<MoveTypeLayout>)] {
        self.change_set.events()
    }

    pub fn gas_used(&self) -> u64 {
        self.fee_statement.gas_used()
    }

    pub fn fee_statement(&self) -> &FeeStatement {
        &self.fee_statement
    }

    pub fn status(&self) -> &TransactionStatus {
        &self.status
    }

    /// 为该输出设置 trace。
    ///
    /// 该方法只应调用一次，用 Move VM 记录的 trace 替换默认空 trace。若当前输出已经持有非空
    /// trace，则说明 trace 所有权被重复写入，会触发 panic。
    pub fn set_trace(&mut self, trace: Trace) {
        let old = mem::replace(&mut self.trace, trace);
        assert!(old.is_empty());
    }

    /// 从输出中取走 trace，供后续 replay 使用。
    pub fn take_trace(&mut self) -> Trace {
        mem::take(&mut self.trace)
    }

    /// 估算已经物化后的输出大小。
    ///
    /// 统计口径是 storage 层最终会看到的 state key、write bytes 和 event bytes。尚未物化的
    /// delayed field/resource group 写入通过各自记录的 materialized size 计入，删除操作没有
    /// value bytes。
    pub fn materialized_size(&self) -> u64 {
        let mut size = 0;
        for (state_key, write_size) in self
            .change_set
            .write_set_size_iter()
            .chain(self.module_write_set.write_set_size_iter())
        {
            size += state_key.size() as u64 + write_size.write_len().unwrap_or(0);
        }

        for event in self.change_set.events_iter() {
            size += event.size() as u64;
        }
        size
    }

    /// 迭代当前已经是 concrete `WriteOp` 的写集合。
    ///
    /// `None` 表示该 `StateKey` 对应的 VM 内部写入仍是 delayed field/resource group 等抽象形式，
    /// 不能直接交给 storage；module writes 已经独立存放在 `ModuleWriteSet` 中，并在这里追加到资源写入之后。
    pub fn concrete_write_set_iter(&self) -> impl Iterator<Item = (&StateKey, Option<&WriteOp>)> {
        self.change_set.concrete_write_set_iter().chain(
            self.module_write_set
                .writes()
                .iter()
                .map(|(k, v)| (k, Some(v.write_op()))),
        )
    }

    /// 物化 delta sets。
    ///
    /// 成功返回后，Aggregator V1 delta set 必须为空；若交易状态是 discarded，则不会应用任何 delta。
    /// delayed field 的物化由 block executor 提供 patch 后走另一条路径，因此这里不会把 delayed
    /// field 变化写回资源。
    /// TODO `[agg_v2](cleanup)` 统一物化路径，可评估：
    /// - 是否把 `try_materialize_aggregator_v1_delta_set` 移到 `executor.rs`；
    /// - 或者把所有物化逻辑（包括 delayed fields）都收敛到 `change_set`。
    pub fn try_materialize(
        &mut self,
        resolver: &impl AggregatorV1Resolver,
    ) -> anyhow::Result<(), VMStatus> {
        // 先处理丢弃边界：discarded 交易的输出不会提交到 storage；若 delta 和 delayed field 集合
        // 都为空，也没有需要在 executor/storage 边界前补齐的内容。
        if self.status().is_discarded()
            || (self.aggregator_v1_delta_set().is_empty()
                && self.delayed_field_change_set().is_empty())
        {
            return Ok(());
        }

        self.change_set
            .try_materialize_aggregator_v1_delta_set(resolver)?;

        Ok(())
    }

    /// 与 `try_materialize` 相同，但随后构造 storage 层可消费的 `TransactionOutput`。
    pub fn try_materialize_into_transaction_output(
        mut self,
        resolver: &impl AggregatorV1Resolver,
    ) -> anyhow::Result<TransactionOutput, VMStatus> {
        self.try_materialize(resolver)?;
        self.into_transaction_output().map_err(|e| {
            VMStatus::error(
                StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
                Some(e.to_string()),
            )
        })
    }

    /// 在不额外物化 delta/delayed field 的情况下构造 `TransactionOutput`。
    ///
    /// 调用方必须已经保证 `VMChangeSet` 中只剩 concrete resource writes、module writes、
    /// aggregator writes 和 events；否则转换会返回 code invariant error，而不是把 VM 内部抽象泄露给 storage。
    pub fn into_transaction_output(self) -> Result<TransactionOutput, PanicError> {
        let Self {
            change_set,
            module_write_set,
            fee_statement,
            status,
            trace,
        } = self;

        // INVARIANT:
        //   转换成 `TransactionOutput` 时，trace 要么与提交无关，要么已经由调用方取走。
        //   storage 输出不拥有执行 trace。
        if !trace.is_empty() {
            return Err(PanicError::CodeInvariantError(
                "Non-empty trace found when converting to transaction output".to_string(),
            ));
        }

        let (write_set, events) = change_set
            .try_combine_into_storage_change_set(module_write_set)?
            .into_inner();
        Ok(TransactionOutput::new(
            write_set,
            events,
            fee_statement.gas_used(),
            status,
            TransactionAuxiliaryData::default(),
        ))
    }

    /// 使用 executor 已物化的 Aggregator V1 writes、patched resource writes 和 patched events 更新
    /// `VMChangeSet`，随后生成 `TransactionOutput`。
    ///
    /// 这条路径用于 block executor 已经在并行执行上下文里处理 delayed fields/resource groups 的情况。
    /// 所有 patch 都必须与原 VM 输出中的 key、数量和 materialized size 对齐；不一致表示 VM/executor
    /// 分层约定被破坏，会返回 invariant error。
    pub fn into_transaction_output_with_materialized_write_set(
        mut self,
        materialized_aggregator_v1_deltas: Vec<(StateKey, WriteOp)>,
        patched_resource_write_set: Vec<(StateKey, WriteOp)>,
        patched_events: Vec<ContractEvent>,
    ) -> Result<TransactionOutput, PanicError> {
        // 将 Aggregator V1 deltas 物化为 writes；key 集合必须与原 delta set 完全一致。
        if materialized_aggregator_v1_deltas.len() != self.aggregator_v1_delta_set().len() {
            return Err(code_invariant_error(
                "Different number of materialized deltas and deltas in the output.",
            ));
        }
        if !materialized_aggregator_v1_deltas
            .iter()
            .all(|(k, _)| self.aggregator_v1_delta_set().contains_key(k))
        {
            return Err(code_invariant_error(
                "Materialized aggregator writes contain a key which does not exist in delta set.",
            ));
        }
        self.change_set
            .extend_aggregator_v1_write_set(materialized_aggregator_v1_deltas.into_iter());
        // TODO[agg_v2](cleanup) move all drains to happen when getting what to materialize.
        let _ = self.change_set.drain_aggregator_v1_delta_set();

        // 将 delayed fields 物化回资源 writes。patch 后的字节大小不能改变预先记录的
        // materialized size，否则 storage pricing 和并行验证会失去一致口径。
        self.change_set
            .extend_resource_write_set(patched_resource_write_set.into_iter())?;
        let _ = self.change_set.drain_delayed_field_change_set();

        // 将 event 中的 delayed fields 物化为最终 `ContractEvent`；顺序和数量保持 Move session 输出顺序。
        if patched_events.len() != self.events().len() {
            return Err(code_invariant_error(
                "Different number of events and patched events in the output.",
            ));
        }
        self.change_set.set_events(patched_events.into_iter());

        self.into_transaction_output()
    }
}
