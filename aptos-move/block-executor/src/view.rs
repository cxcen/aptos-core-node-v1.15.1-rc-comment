// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! VM 执行期间看到的块内状态视图。
//!
//! 本模块把底层 `MVHashMap`、顺序执行用 `UnsyncMap`、基础存储 `TStateView`、模块缓存和 delayed field
//! 解析封装成 VM 可读取的 `LatestView`。并行路径会捕获资源、资源组、模块和 delayed field 的读取摘要，
//! 用于 Block-STM 后续校验；顺序路径只维护本地 unsync 读集。
//!
//! 安全不变量：
//! - 并行读取必须在观察到低 index 依赖时通过 scheduler 等待或停止，不能把未解析依赖伪装成稳定值。
//! - 从存储读出的原始值在已知 layout 时会替换其中的 delayed field value 为临时 identifier，
//!   并把真实值写入多版本 delayed-field 结构；后续输出时再反向替换。
//! - 资源组 metadata 仍存放在 data map；资源组成员读取不能把 metadata 查询误导到 group map。
//! - `HaltSpeculativeExecution` 只终止当前推测执行，不代表基础存储错误已经被吞掉；真正存储错误会通过
//!   VM 错误和日志上报。

// 测试中使用 delayed field mock 序列化；该 cfg 同时避免非测试编译产生未使用告警。
#[cfg(test)]
use crate::types::{
    delayed_field_mock_serialization::{
        deserialize_to_delayed_field_id, deserialize_to_delayed_field_u128, mock_layout,
        serialize_from_delayed_field_id, serialize_from_delayed_field_u128,
    },
    InputOutputKey,
};
use crate::{
    captured_reads::{
        CapturedReads, DataRead, DelayedFieldRead, DelayedFieldReadKind, GroupRead, ReadKind,
        UnsyncReadSet,
    },
    code_cache_global::GlobalModuleCache,
    counters,
    scheduler::{DependencyResult, DependencyStatus, TWaitForDependency},
    scheduler_wrapper::SchedulerWrapper,
    value_exchange::TemporaryValueToIdentifierMapping,
};
use aptos_aggregator::{
    bounded_math::{ok_overflow, BoundedMath, SignedU128},
    delta_change_set::serialize,
    delta_math::DeltaHistory,
    resolver::{TAggregatorV1View, TDelayedFieldView},
    types::{DelayedFieldValue, DelayedFieldsSpeculativeError, ReadPosition},
};
use aptos_logger::error;
use aptos_mvhashmap::{
    types::{
        Incarnation, MVDataError, MVDataOutput, MVDelayedFieldsError, MVGroupError, StorageVersion,
        TxnIndex, UnknownOrLayout, UnsyncGroupError, ValueWithLayout,
    },
    unsync_map::UnsyncMap,
    versioned_delayed_fields::TVersionedDelayedFieldView,
    MVHashMap,
};
use aptos_types::{
    error::{code_invariant_error, expect_ok, PanicError, PanicOr},
    executable::ModulePath,
    state_store::{
        errors::StateViewError,
        state_storage_usage::StateStorageUsage,
        state_value::{StateValue, StateValueMetadata},
        StateViewId, TStateView,
    },
    transaction::BlockExecutableTransaction as Transaction,
    vm::modules::AptosModuleExtension,
    write_set::TransactionWrite,
};
use aptos_vm_logging::{log_schema::AdapterLogSchema, prelude::*};
use aptos_vm_types::resolver::{
    BlockSynchronizationKillSwitch, ResourceGroupSize, StateStorageView, TResourceGroupView,
    TResourceView,
};
use bytes::Bytes;
use claims::assert_ok;
// 测试中使用 failpoint 模拟 delayed field mock 序列化路径。
#[cfg(test)]
use fail::fail_point;
use move_binary_format::{
    errors::{PartialVMError, PartialVMResult},
    CompiledModule,
};
use move_core_types::{language_storage::ModuleId, value::MoveTypeLayout, vm_status::StatusCode};
use move_vm_runtime::{AsFunctionValueExtension, Module, RuntimeEnvironment};
use move_vm_types::{
    delayed_values::delayed_field_id::{DelayedFieldID, ExtractUniqueIndex},
    value_serde::{FunctionValueExtension, ValueSerDeContext},
};
use std::{
    cell::RefCell,
    collections::{BTreeMap, HashMap, HashSet},
    fmt::Debug,
    sync::atomic::{AtomicU32, Ordering},
};
use triomphe::Arc as TriompheArc;

/// data map 与 group map 的读取结果封装。
///
/// `ReadResult` 对应普通资源、metadata、资源大小和 legacy AggregatorV1 的 data map；
/// `GroupReadResult` 对应资源组成员的 group map。调用方会根据 `ReadKind` 继续把这些结果解析为 VM
/// 期望的值。TODO：后续可重新整理两个结果类型与 captured reads 的边界。

#[derive(Debug)]
pub(crate) enum ReadResult {
    Value(Option<StateValue>, Option<TriompheArc<MoveTypeLayout>>),
    Metadata(Option<StateValueMetadata>),
    ResourceSize(Option<u64>),
    Exists(bool),
    Uninitialized,
    // 调用方必须停止当前交易的推测执行。原因可能是观察到的推测状态不一致，或等待依赖时发现整个并行
    // 执行已经 halt。字符串只提供调试上下文，不参与错误分类。
    HaltSpeculativeExecution(String),
}

#[derive(Debug, Eq, PartialEq)]
pub enum GroupReadResult {
    Value(Option<Bytes>, Option<TriompheArc<MoveTypeLayout>>),
    ResourceSize(Option<u64>),
    Exists(bool),
    Uninitialized,
}

impl ReadResult {
    pub(crate) fn from_value<T: Transaction>(
        value: ValueWithLayout<T::Value>,
        kind: &ReadKind,
    ) -> Result<Self, PanicError> {
        // `ReadResult` 本身不暴露版本号，因此这里使用任意 storage version 占位，复用
        // `captured_reads.rs` 中 `capture_read` / `capture_group_read` 的转换路径。
        match DataRead::from_value_with_layout(Err(StorageVersion), value).convert_to(kind) {
            Some(data_read) => Ok(Self::from_data_read(data_read)),
            None => Err(code_invariant_error(format!(
                "Could not convert value to kind {:?} ReadResult",
                kind
            ))),
        }
    }

    // 不应传入 `MetadataAndResourceSize`，因为调用方必须提前决定目标 `ReadKind`。
    pub(crate) fn from_data_read<V: TransactionWrite>(data: DataRead<V>) -> Self {
        match data {
            DataRead::Versioned(_, v, layout) => ReadResult::Value(v.as_state_value(), layout),
            DataRead::Resolved(v) => {
                // TODO[agg_v1](cleanup)：将 AggV1 移到 delayed fields 后，再按需要处理 layout。
                ReadResult::Value(Some(StateValue::new_legacy(serialize(&v).into())), None)
            },
            DataRead::MetadataAndResourceSize(_, _) => {
                // 目标读取结果必须是 metadata 或 resource size，不能同时保留两者。
                unreachable!("Target read result for MetadataAndResourceSize is ambiguous");
            },
            DataRead::Metadata(maybe_metadata) => ReadResult::Metadata(maybe_metadata),
            DataRead::ResourceSize(maybe_size) => ReadResult::ResourceSize(maybe_size),
            DataRead::Exists(exists) => ReadResult::Exists(exists),
        }
    }

    fn expect_value(self) -> Option<StateValue> {
        if let ReadResult::Value(v, _layout) = self {
            v
        } else {
            unreachable!("Read result must be Value kind")
        }
    }
}

impl GroupReadResult {
    pub(crate) fn from_value<T: Transaction>(
        value: ValueWithLayout<T::Value>,
        kind: &ReadKind,
    ) -> Result<Self, PanicError> {
        // `GroupReadResult::from_data_read()` 会忽略版本号，因此这里使用任意 storage version 占位。
        match DataRead::from_value_with_layout(Err(StorageVersion), value).convert_to(kind) {
            Some(data_read) => Ok(Self::from_data_read(data_read)),
            None => Err(code_invariant_error(format!(
                "Could not convert value to kind {:?} ReadResult",
                kind
            ))),
        }
    }

    pub(crate) fn from_data_read<V: TransactionWrite>(data: DataRead<V>) -> Self {
        match data {
            DataRead::Versioned(_, v, layout) => {
                GroupReadResult::Value(v.extract_raw_bytes(), layout)
            },
            DataRead::Resolved(_) => {
                // `Resolved` 只会出现在 data map 中的 legacy AggregatorV1 路径，资源组成员不会返回它。
                unreachable!("Resolved is not a possible group read result");
            },
            DataRead::MetadataAndResourceSize(_, _) | DataRead::Metadata(_) => {
                // 资源组 metadata 不走 group map，而是作为 data map 条目在本文件其他路径单独处理。
                unreachable!("Metadata may not be queried for resource group members");
            },
            DataRead::ResourceSize(maybe_size) => GroupReadResult::ResourceSize(maybe_size),
            DataRead::Exists(exists) => GroupReadResult::Exists(exists),
        }
    }

    fn expect_value(self) -> Option<Bytes> {
        match self {
            GroupReadResult::Value(maybe_bytes, _) => maybe_bytes,
            GroupReadResult::Uninitialized => {
                unreachable!("Expected group value, found uninitialized")
            },
            GroupReadResult::ResourceSize(_) => {
                unreachable!("Expected group value, found resource size")
            },
            GroupReadResult::Exists(_) => {
                unreachable!("Expected group value, found exists")
            },
        }
    }
}

trait ResourceState<T: Transaction> {
    fn set_base_value(&self, key: T::Key, value: ValueWithLayout<T::Value>);

    fn read_cached_data_by_kind(
        &self,
        txn_idx: TxnIndex,
        key: &T::Key,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<ReadResult>;
}

trait ResourceGroupState<T: Transaction> {
    fn set_raw_group_base_values(
        &self,
        group_key: T::Key,
        base_values: Vec<(T::Tag, T::Value)>,
    ) -> PartialVMResult<()>;

    fn read_cached_group_tagged_data_by_kind(
        &self,
        txn_idx: TxnIndex,
        group_key: &T::Key,
        resource_tag: &T::Tag,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<GroupReadResult>;
}

pub(crate) struct ParallelState<'a, T: Transaction> {
    pub(crate) versioned_map: &'a MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
    scheduler: SchedulerWrapper<'a>,
    start_counter: u32,
    // 并行 delayed field ID 分配计数器。它只保证每个 worker 拿到唯一 index；
    // delayed field 内容发布仍由 MVHashMap/UnsyncMap 的写入路径负责。
    counter: &'a AtomicU32,
    incarnation: Incarnation,
    pub(crate) captured_reads:
        RefCell<CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>>,
}

fn get_delayed_field_value_impl<T: Transaction>(
    captured_reads: &RefCell<
        CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>,
    >,
    versioned_delayed_fields: &dyn TVersionedDelayedFieldView<DelayedFieldID>,
    wait_for: &dyn TWaitForDependency,
    id: &DelayedFieldID,
    txn_idx: TxnIndex,
) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
    // 本函数只负责完整物化后的 delayed field value 读取，因此只接受由本函数记录的
    // `DelayedFieldReadKind::Value`。`HistoryBounded` 只记录边界历史，不携带可直接返回的完整值；
    // 若未来需要复用，可在 `HistoryBounded` 中加入读值类型。
    let delayed_read = captured_reads
        .borrow()
        .get_delayed_field_by_kind(id, DelayedFieldReadKind::Value);
    if let Some(data) = delayed_read {
        if let DelayedFieldRead::Value { value, .. } = data {
            return Ok(value);
        } else {
            let err =
                code_invariant_error("Value DelayedField read returned non-value result").into();
            captured_reads
                .borrow_mut()
                .capture_delayed_field_read_error(&err);
            return Err(err);
        }
    }

    loop {
        match versioned_delayed_fields.read(id, txn_idx) {
            Ok(value) => {
                captured_reads.borrow_mut().capture_delayed_field_read(
                    *id,
                    false,
                    DelayedFieldRead::Value {
                        value: value.clone(),
                    },
                )?;
                return Ok(value);
            },
            Err(PanicOr::Or(MVDelayedFieldsError::Dependency(dep_idx))) => {
                if !wait_for_dependency(wait_for, txn_idx, dep_idx)? {
                    // TODO[agg_v2](cleanup)：整理返回类型，避免把调度停止映射成宽泛 inconsistent read。
                    return Err(PanicOr::Or(DelayedFieldsSpeculativeError::InconsistentRead));
                }
            },
            Err(e) => {
                captured_reads
                    .borrow_mut()
                    .capture_delayed_field_read_error(&e);
                // TODO[agg_v2](cleanup)：整理返回类型，保留依赖等待和读取错误的区别。
                return Err(e.map_non_panic(|_| DelayedFieldsSpeculativeError::InconsistentRead));
            },
        }
    }
}

fn compute_delayed_field_try_add_delta_outcome_from_history(
    base_delta: &SignedU128,
    delta: &SignedU128,
    max_value: u128,
    mut history: DeltaHistory,
    base_aggregator_value: u128,
) -> Result<(bool, DelayedFieldRead), PanicOr<DelayedFieldsSpeculativeError>> {
    let math = BoundedMath::new(max_value);

    let before_value = expect_ok(math.unsigned_add_delta(base_aggregator_value, base_delta))?;

    let result = if math.unsigned_add_delta(before_value, delta).is_err() {
        match delta {
            SignedU128::Positive(delta_value) => {
                let overflow_delta = expect_ok(ok_overflow(
                    math.unsigned_add_delta(*delta_value, base_delta),
                ))?;

                // 发生溢出时只需记录约束历史，不需要记录实际值。
                if let Some(overflow_delta) = overflow_delta {
                    history.record_overflow(overflow_delta);
                }
            },
            SignedU128::Negative(delta_value) => {
                let underflow_delta = expect_ok(ok_overflow(
                    math.unsigned_add_delta(*delta_value, &base_delta.minus()),
                ))?;
                // 发生下溢时只需记录约束历史，不需要记录实际值。
                if let Some(underflow_delta) = underflow_delta {
                    history.record_underflow(underflow_delta);
                }
            },
        };

        false
    } else {
        let new_delta = expect_ok(math.signed_add(base_delta, delta))?;
        history.record_success(new_delta);
        true
    };

    Ok((result, DelayedFieldRead::HistoryBounded {
        restriction: history,
        max_value,
        inner_aggregator_value: base_aggregator_value,
    }))
}

fn compute_delayed_field_try_add_delta_outcome_first_time(
    delta: &SignedU128,
    max_value: u128,
    base_aggregator_value: u128,
) -> Result<(bool, DelayedFieldRead), PanicOr<DelayedFieldsSpeculativeError>> {
    let math = BoundedMath::new(max_value);
    let mut history = DeltaHistory::new();
    let result = if math
        .unsigned_add_delta(base_aggregator_value, delta)
        .is_err()
    {
        match delta {
            SignedU128::Positive(delta_value) => {
                history.record_overflow(*delta_value);
            },
            SignedU128::Negative(delta_value) => {
                history.record_underflow(*delta_value);
            },
        };
        false
    } else {
        history.record_success(*delta);
        true
    };

    Ok((result, DelayedFieldRead::HistoryBounded {
        restriction: history,
        max_value,
        inner_aggregator_value: base_aggregator_value,
    }))
}

// TODO[agg_v2](cleanup)：重新审视这里与 `CapturedReads` 的职责拆分，判断是否应把部分逻辑移动过去。
fn delayed_field_try_add_delta_outcome_impl<T: Transaction>(
    captured_reads: &RefCell<
        CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension>,
    >,
    versioned_delayed_fields: &dyn TVersionedDelayedFieldView<DelayedFieldID>,
    wait_for: &dyn TWaitForDependency,
    id: &DelayedFieldID,
    base_delta: &SignedU128,
    delta: &SignedU128,
    max_value: u128,
    txn_idx: TxnIndex,
) -> Result<bool, PanicOr<DelayedFieldsSpeculativeError>> {
    // 输入 delta 绝对值已经超过边界时，结果必然失败，不需要记录读取或访问版本化 delayed fields。
    if delta.abs() > max_value {
        return Ok(false);
    }

    let delayed_read = captured_reads
        .borrow()
        .get_delayed_field_by_kind(id, DelayedFieldReadKind::HistoryBounded);
    match delayed_read {
        Some(DelayedFieldRead::Value { value }) => {
            let math = BoundedMath::new(max_value);
            let before = expect_ok(
                math.unsigned_add_delta(value.clone().into_aggregator_value()?, base_delta),
            )?;
            Ok(math.unsigned_add_delta(before, delta).is_ok())
        },
        Some(DelayedFieldRead::HistoryBounded {
            restriction: history,
            max_value: before_max_value,
            inner_aggregator_value,
        }) => {
            if before_max_value != max_value {
                return Err(
                    code_invariant_error("Cannot merge deltas with different limits").into(),
                );
            }

            let (result, udpated_delayed_read) =
                compute_delayed_field_try_add_delta_outcome_from_history(
                    base_delta,
                    delta,
                    max_value,
                    history,
                    inner_aggregator_value,
                )?;

            captured_reads.borrow_mut().capture_delayed_field_read(
                *id,
                true,
                udpated_delayed_read,
            )?;
            Ok(result)
        },
        None => {
            if !base_delta.is_zero() {
                return Err(code_invariant_error(
                    "Passed-in delta is not zero, but CapturedReads has no record",
                )
                .into());
            }

            let predicted_value = loop {
                match versioned_delayed_fields.read_latest_predicted_value(
                    id,
                    txn_idx,
                    ReadPosition::BeforeCurrentTxn,
                ) {
                    Ok(v) => break v,
                    Err(MVDelayedFieldsError::Dependency(dep_idx)) => {
                        if !wait_for_dependency(wait_for, txn_idx, dep_idx)? {
                            // TODO[agg_v2](cleanup)：整理返回类型，区分依赖等待被 halt 与真正读取不一致。
                            return Err(PanicOr::Or(
                                DelayedFieldsSpeculativeError::InconsistentRead,
                            ));
                        }
                    },
                    Err(_) => {
                        return Err(PanicOr::Or(DelayedFieldsSpeculativeError::InconsistentRead))
                    },
                };
            }
            .into_aggregator_value()?;

            let (result, new_delayed_read) =
                compute_delayed_field_try_add_delta_outcome_first_time(
                    delta,
                    max_value,
                    predicted_value,
                )?;

            captured_reads
                .borrow_mut()
                .capture_delayed_field_read(*id, false, new_delayed_read)?;
            Ok(result)
        },
    }
}

// `txn_idx` 观察到自己对 `dep_idx` 存在推测读写依赖。
// 函数会阻塞到依赖解析；返回 `true` 表示可继续当前执行，返回 `false` 表示块执行已 halt。
fn wait_for_dependency(
    wait_for: &dyn TWaitForDependency,
    txn_idx: TxnIndex,
    dep_idx: TxnIndex,
) -> Result<bool, PanicError> {
    match wait_for.wait_for_dependency(txn_idx, dep_idx)? {
        DependencyResult::Dependency(dep_condition) => {
            let _timer = counters::DEPENDENCY_WAIT_SECONDS.start_timer();
            // 等待 scheduler 为该读依赖创建的条件变量。`dep_idx` 完成重执行后，scheduler 会把依赖标记
            // 为 resolved，并重新调度 `txn_idx` 的唤醒任务，最终通知这里的 cvar。
            //
            // 这些条件变量不会导致死锁：假设所有线程都在等待读依赖，取其中 `txn_idx` 最小者。它能观察到
            // 对 `dep_idx` 的依赖，说明曾有线程 abort 了 `dep_idx`。如果 abort 直接返回执行任务，
            // 由于没有更低 index 等待，该线程会完成 `dep_idx` 并解除 `txn_idx`；否则当时 scheduler 的
            // execution 游标已经低于某个仍存活线程，且更低 index 不阻塞，`dep_idx` 最终也会被执行并解除等待。
            let (lock, cvar) = &*dep_condition;
            let mut dep_resolved = lock.lock();
            while matches!(*dep_resolved, DependencyStatus::Unresolved) {
                dep_resolved = cvar.wait(dep_resolved).unwrap();
            }
            // 依赖状态离开 `Unresolved` 后，只可能是 resolved 或执行已 halt。
            Ok(matches!(*dep_resolved, DependencyStatus::Resolved))
        },
        DependencyResult::ExecutionHalted => Ok(false),
        DependencyResult::Resolved => Ok(true),
    }
}

impl<'a, T: Transaction> ParallelState<'a, T> {
    pub(crate) fn new(
        shared_map: &'a MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        shared_scheduler: SchedulerWrapper<'a>,
        start_shared_counter: u32,
        shared_counter: &'a AtomicU32,
        incarnation: Incarnation,
    ) -> Self {
        let blockstm_v2 = shared_scheduler.is_v2();
        Self {
            versioned_map: shared_map,
            scheduler: shared_scheduler,
            start_counter: start_shared_counter,
            counter: shared_counter,
            incarnation,
            captured_reads: RefCell::new(CapturedReads::new(blockstm_v2.then_some(incarnation))),
        }
    }

    pub(crate) fn set_delayed_field_value(
        &self,
        id: DelayedFieldID,
        base_value: DelayedFieldValue,
    ) {
        self.versioned_map
            .delayed_fields()
            .set_base_value(id, base_value)
    }

    fn read_group_size(
        &self,
        group_key: &T::Key,
        txn_idx: TxnIndex,
    ) -> PartialVMResult<Option<ResourceGroupSize>> {
        use MVGroupError::*;

        if let Some(group_size) = self.captured_reads.borrow().group_size(group_key) {
            return Ok(Some(group_size));
        }

        loop {
            let group_size = if self.scheduler.is_v2() {
                self.versioned_map
                    .group_data()
                    .get_group_size_and_record_dependency(group_key, txn_idx, self.incarnation)
            } else {
                self.versioned_map
                    .group_data()
                    .get_group_size_no_record(group_key, txn_idx)
            };

            match group_size {
                Ok(group_size) => {
                    assert_ok!(
                        self.captured_reads
                            .borrow_mut()
                            .capture_group_size(group_key.clone(), group_size),
                        "Group size may not be inconsistent: must be recorded once"
                    );

                    return Ok(Some(group_size));
                },
                Err(Uninitialized) => {
                    return Ok(None);
                },
                Err(TagNotFound) => {
                    unreachable!("Reading group size does not require a specific tag look-up");
                },
                Err(Dependency(dep_idx)) => {
                    if !wait_for_dependency(&self.scheduler, txn_idx, dep_idx)? {
                        return Err(PartialVMError::new(
                            StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR,
                        )
                        .with_message("Interrupted as block execution was halted".to_string()));
                    }
                },
            }
        }
    }
}

impl<T: Transaction> ResourceState<T> for ParallelState<'_, T> {
    fn set_base_value(&self, key: T::Key, value: ValueWithLayout<T::Value>) {
        self.versioned_map.data().set_base_value(key, value);
    }

    /// 读取并捕获 VM 对普通资源的访问。
    ///
    /// 未解析 delta 不会在这里记录；这种情况下调用方需要先设置 aggregator base value，再重新调用
    /// `fetch_data`。并行路径若遇到依赖会通过 scheduler 等待，等待期间当前 worker 不拥有任何
    /// `MVHashMap` 内部锁。
    fn read_cached_data_by_kind(
        &self,
        txn_idx: TxnIndex,
        key: &T::Key,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<ReadResult> {
        use MVDataError::*;
        use MVDataOutput::*;

        if let Some(data) = self
            .captured_reads
            .borrow()
            .get_by_kind(key, None, target_kind)
        {
            return Ok(ReadResult::from_data_read(data));
        }

        loop {
            let data = if self.scheduler.is_v2() {
                self.versioned_map.data().fetch_data_and_record_dependency(
                    key,
                    txn_idx,
                    self.incarnation,
                )
            } else {
                self.versioned_map.data().fetch_data_no_record(key, txn_idx)
            };

            match data {
                Ok(Versioned(version, value)) => {
                    // 如果调用方提供了已知 layout，把存储原始值升级为已替换 delayed field 的 `Exchanged`。
                    if let UnknownOrLayout::Known(layout) = layout {
                        if let ValueWithLayout::RawFromStorage(v) = value {
                            assert_eq!(version, Err(StorageVersion), "Fetched resource has unknown layout but the version is not Err(StorageVersion)");
                            match patch_base_value(v.as_ref(), layout) {
                                Ok(patched_value) => {
                                    self.versioned_map.data().set_base_value(
                                        key.clone(),
                                        ValueWithLayout::Exchanged(
                                            TriompheArc::new(patched_value),
                                            layout.cloned().map(TriompheArc::new),
                                        ),
                                    );
                                    // 写回升级后的 base value 后重新读取，以吸收可能并发发生的状态变化。
                                    continue;
                                },
                                Err(e) => {
                                    error!("Couldn't patch value from versioned map: {}", e);
                                    self.captured_reads.borrow_mut().mark_incorrect_use();
                                    return Ok(ReadResult::HaltSpeculativeExecution(
                                        "Couldn't patch value from versioned map".to_string(),
                                    ));
                                },
                            }
                        }
                    }

                    return self.captured_reads.borrow_mut().capture_data_read(
                        key.clone(),
                        DataRead::from_value_with_layout(version, value),
                        &target_kind,
                    );
                },
                Ok(Resolved(value)) => {
                    return self.captured_reads.borrow_mut().capture_data_read(
                        key.clone(),
                        DataRead::Resolved(value),
                        &target_kind,
                    );
                },
                Err(Uninitialized) | Err(Unresolved(_)) => {
                    // 这里不记录读取摘要的前提是：调用方会初始化该位置，并且之后所有读取都会通过
                    // `fetch_read` 接口服务；稍后真正成功的读取会负责记录校验所需信息。
                    return Ok(ReadResult::Uninitialized);
                },
                Err(Dependency(dep_idx)) => {
                    match wait_for_dependency(&self.scheduler, txn_idx, dep_idx) {
                        Err(e) => {
                            error!("Error {:?} in wait for dependency", e);
                            self.captured_reads.borrow_mut().mark_incorrect_use();
                            return Ok(ReadResult::HaltSpeculativeExecution(format!(
                                "Error {:?} in wait for dependency",
                                e
                            )));
                        },
                        Ok(false) => {
                            self.captured_reads.borrow_mut().mark_failure(false);
                            return Ok(ReadResult::HaltSpeculativeExecution(
                                "Interrupted as block execution was halted".to_string(),
                            ));
                        },
                        Ok(true) => {
                            // 依赖已经解析，循环重新读取。
                        },
                    }
                },
                Err(DeltaApplicationFailure) => {
                    // AggregatorV1 在推测状态下应用 delta 可能失败；这只终止当前推测执行。
                    self.captured_reads.borrow_mut().mark_failure(false);
                    return Ok(ReadResult::HaltSpeculativeExecution(
                        "Delta application failure (must be speculative)".to_string(),
                    ));
                },
            };
        }
    }
}

impl<T: Transaction> ResourceGroupState<T> for ParallelState<'_, T> {
    fn set_raw_group_base_values(
        &self,
        group_key: T::Key,
        base_values: Vec<(T::Tag, T::Value)>,
    ) -> PartialVMResult<()> {
        self.versioned_map
            .group_data()
            .set_raw_base_values(group_key.clone(), base_values)
            .map_err(|e| {
                self.captured_reads.borrow_mut().mark_incorrect_use();
                PartialVMError::new(StatusCode::UNEXPECTED_DESERIALIZATION_ERROR)
                    .with_message(e.to_string())
            })
    }

    fn read_cached_group_tagged_data_by_kind(
        &self,
        txn_idx: TxnIndex,
        group_key: &T::Key,
        resource_tag: &T::Tag,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<GroupReadResult> {
        use MVGroupError::*;

        if let Some(data_read) =
            self.captured_reads
                .borrow()
                .get_by_kind(group_key, Some(resource_tag), target_kind)
        {
            return Ok(GroupReadResult::from_data_read(data_read));
        }

        loop {
            let data = if self.scheduler.is_v2() {
                self.versioned_map
                    .group_data()
                    .fetch_tagged_data_and_record_dependency(
                        group_key,
                        resource_tag,
                        txn_idx,
                        self.incarnation,
                    )
            } else {
                self.versioned_map.group_data().fetch_tagged_data_no_record(
                    group_key,
                    resource_tag,
                    txn_idx,
                )
            };

            match data {
                Ok((version, value_with_layout)) => {
                    // 如果调用方提供了已知 layout，把资源组成员的存储原始值升级为 `Exchanged`。
                    if let UnknownOrLayout::Known(layout) = layout {
                        if let ValueWithLayout::RawFromStorage(v) = value_with_layout {
                            assert_eq!(version, Err(StorageVersion),
                            "Fetched resource has unknown layout but the version is not Err(StorageVersion)"
                            );
                            match patch_base_value(v.as_ref(), layout) {
                                Ok(patched_value) => {
                                    self.versioned_map
                                        .group_data()
                                        .update_tagged_base_value_with_layout(
                                            group_key.clone(),
                                            resource_tag.clone(),
                                            patched_value,
                                            layout.cloned().map(TriompheArc::new),
                                        );
                                    // 写回升级后的 tagged base value 后重新读取，以吸收并发变化。
                                    continue;
                                },
                                Err(e) => {
                                    error!("Couldn't patch value from versioned group map: {}", e);
                                    self.captured_reads.borrow_mut().mark_incorrect_use();
                                    return Err(e);
                                },
                            }
                        }
                    }

                    return self.captured_reads.borrow_mut().capture_group_read(
                        group_key.clone(),
                        resource_tag.clone(),
                        DataRead::from_value_with_layout(version, value_with_layout),
                        &target_kind,
                    );
                },
                Err(Uninitialized) => {
                    return Ok(GroupReadResult::Uninitialized);
                },
                Err(TagNotFound) => {
                    // `TagNotFound` 表示资源组本身已初始化，但目标 tag 不存在；否则会走 `Uninitialized`。
                    // 将该 tag 的空资源写成 base value 后重试，使后续读取有可校验的版本化记录。
                    self.versioned_map
                        .group_data()
                        .update_tagged_base_value_with_layout(
                            group_key.clone(),
                            resource_tag.clone(),
                            TransactionWrite::from_state_value(None),
                            None,
                        );
                    continue;
                },
                Err(Dependency(dep_idx)) => {
                    if !wait_for_dependency(&self.scheduler, txn_idx, dep_idx)? {
                        // TODO[agg_v2](cleanup)：考虑像普通资源读取一样返回 `GroupReadResult`，
                        // 而不是把 speculative halt 塞进 `PartialVMResult`。
                        return Err(PartialVMError::new(
                            StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR,
                        )
                        .with_message("Interrupted as block execution was halted".to_string()));
                    }
                },
            }
        }
    }
}

pub(crate) struct SequentialState<'a, T: Transaction> {
    pub(crate) unsync_map: &'a UnsyncMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
    pub(crate) read_set: RefCell<UnsyncReadSet<T, ModuleId>>,
    pub(crate) start_counter: u32,
    pub(crate) counter: &'a RefCell<u32>,
}

impl<'a, T: Transaction> SequentialState<'a, T> {
    pub fn new(
        unsync_map: &'a UnsyncMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        start_counter: u32,
        counter: &'a RefCell<u32>,
    ) -> Self {
        Self {
            unsync_map,
            read_set: RefCell::new(UnsyncReadSet::default()),
            start_counter,
            counter,
        }
    }

    pub(crate) fn set_delayed_field_value(
        &self,
        id: DelayedFieldID,
        base_value: DelayedFieldValue,
    ) {
        self.unsync_map.set_base_delayed_field(id, base_value)
    }

    pub(crate) fn read_delayed_field(&self, id: DelayedFieldID) -> Option<DelayedFieldValue> {
        self.unsync_map.fetch_delayed_field(&id)
    }
}

impl<T: Transaction> ResourceState<T> for SequentialState<'_, T> {
    fn set_base_value(&self, key: T::Key, value: ValueWithLayout<T::Value>) {
        self.unsync_map.set_base_value(key, value);
    }

    fn read_cached_data_by_kind(
        &self,
        _txn_idx: TxnIndex,
        key: &T::Key,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<ReadResult> {
        Ok(match self.unsync_map.fetch_data(key) {
            Some(mut value) => {
                // 如果调用方提供了已知 layout，把存储原始值升级为 `Exchanged`。
                if let UnknownOrLayout::Known(layout) = layout {
                    if let ValueWithLayout::RawFromStorage(v) = value {
                        match patch_base_value(v.as_ref(), layout) {
                            Ok(patched_value) => {
                                let exchanged_value = ValueWithLayout::Exchanged(
                                    TriompheArc::new(patched_value.clone()),
                                    layout.cloned().map(TriompheArc::new),
                                );
                                self.unsync_map
                                    .set_base_value(key.clone(), exchanged_value.clone());

                                // 顺序执行没有并发写入，可直接使用刚升级的值。
                                value = exchanged_value;
                            },
                            Err(e) => {
                                error!("Couldn't patch value from unsync map: {}", e);
                                self.read_set.borrow_mut().incorrect_use = true;
                                return Ok(ReadResult::HaltSpeculativeExecution(
                                    "Couldn't patch value from unsync map".to_string(),
                                ));
                            },
                        }
                    }
                }

                match ReadResult::from_value::<T>(value, &target_kind) {
                    Ok(read_result) => {
                        // `CapturedReads::get_read_summary()` 只汇总 value 读取；顺序读集保持一致，
                        // 不记录 metadata、size 或 exists 读取。
                        if target_kind == ReadKind::Value {
                            self.read_set
                                .borrow_mut()
                                .resource_reads
                                .insert(key.clone());
                        }
                        read_result
                    },
                    Err(_) => {
                        self.read_set.borrow_mut().incorrect_use = true;
                        error!(
                            "Unsync map has RawFromStorage value type, while we are requesting value"
                        );
                        ReadResult::HaltSpeculativeExecution(
                            "Unsync map has RawFromStorage value type, while we are requesting value"
                                .to_string(),
                        )
                    },
                }
            },
            None => ReadResult::Uninitialized,
        })
    }
}

impl<T: Transaction> ResourceGroupState<T> for SequentialState<'_, T> {
    fn set_raw_group_base_values(
        &self,
        group_key: T::Key,
        base_values: Vec<(T::Tag, T::Value)>,
    ) -> PartialVMResult<()> {
        self.unsync_map
            .set_group_base_values(group_key.clone(), base_values)
            .map_err(|e| {
                self.read_set.borrow_mut().incorrect_use = true;
                PartialVMError::new(StatusCode::UNEXPECTED_DESERIALIZATION_ERROR)
                    .with_message(e.to_string())
            })
    }

    fn read_cached_group_tagged_data_by_kind(
        &self,
        _txn_idx: TxnIndex,
        group_key: &T::Key,
        resource_tag: &T::Tag,
        target_kind: ReadKind,
        layout: UnknownOrLayout,
        patch_base_value: &dyn Fn(&T::Value, Option<&MoveTypeLayout>) -> PartialVMResult<T::Value>,
    ) -> PartialVMResult<GroupReadResult> {
        match self
            .unsync_map
            .fetch_group_tagged_data(group_key, resource_tag)
        {
            Ok(mut value) => {
                // 如果调用方提供了已知 layout，把资源组成员的存储原始值升级为 `Exchanged`。
                if let UnknownOrLayout::Known(layout) = layout {
                    if let ValueWithLayout::RawFromStorage(v) = value {
                        match patch_base_value(v.as_ref(), layout) {
                            Ok(patched_value) => {
                                let arced_layout = layout.cloned().map(TriompheArc::new);
                                self.unsync_map.update_tagged_base_value_with_layout(
                                    group_key.clone(),
                                    resource_tag.clone(),
                                    patched_value.clone(),
                                    arced_layout.clone(),
                                );

                                value = ValueWithLayout::Exchanged(
                                    TriompheArc::new(patched_value),
                                    arced_layout,
                                );
                            },
                            Err(e) => {
                                error!("Couldn't patch a group value from unsync map: {}", e);
                                self.read_set.borrow_mut().incorrect_use = true;
                                return Err(e);
                            },
                        }
                    }
                }

                match GroupReadResult::from_value::<T>(value, &target_kind) {
                    Ok(group_read_result) => {
                        if target_kind == ReadKind::Value {
                            self.read_set
                                .borrow_mut()
                                .group_reads
                                .entry(group_key.clone())
                                .or_default()
                                .insert(resource_tag.clone());
                        }
                        Ok(group_read_result)
                    },
                    Err(e) => {
                        self.read_set.borrow_mut().incorrect_use = true;
                        error!("Unsync map group read from value error {:?}", e);
                        Err(e.into())
                    },
                }
            },
            Err(UnsyncGroupError::Uninitialized) => Ok(GroupReadResult::Uninitialized),
            Err(UnsyncGroupError::TagNotFound) => {
                let empty_data_read = DataRead::Versioned(
                    Err(StorageVersion),
                    TriompheArc::<T::Value>::new(TransactionWrite::from_state_value(None)),
                    None,
                );
                self.read_set
                    .borrow_mut()
                    .group_reads
                    .entry(group_key.clone())
                    .or_default()
                    .insert(resource_tag.clone());
                Ok(GroupReadResult::from_data_read(
                    empty_data_read
                        .convert_to(&target_kind)
                        .expect("Converting from value must succeed"),
                ))
            },
        }
    }
}

pub(crate) enum ViewState<'a, T: Transaction> {
    Sync(ParallelState<'a, T>),
    Unsync(SequentialState<'a, T>),
}

impl<T: Transaction> ViewState<'_, T> {
    fn get_resource_state(&self) -> &dyn ResourceState<T> {
        match self {
            ViewState::Sync(state) => state,
            ViewState::Unsync(state) => state,
        }
    }

    fn get_resource_group_state(&self) -> &dyn ResourceGroupState<T> {
        match self {
            ViewState::Sync(state) => state,
            ViewState::Unsync(state) => state,
        }
    }
}

/// 单个块执行 worker 提供给 VM 的状态视图。
///
/// 并行模式下，底层多版本结构与其他 worker 共享，`LatestView` 会拦截 VM 读取并记录 captured reads，
/// 供后续校验。顺序模式下，它只包装 `UnsyncMap` 与本地读集。`txn_idx` 必须对应当前 worker 正在执行
/// 或刚执行的交易 index，否则依赖等待、delayed field identifier 和读取摘要都会归属到错误版本。
pub(crate) struct LatestView<'a, T: Transaction, S: TStateView<Key = T::Key>> {
    base_view: &'a S,
    pub(crate) global_module_cache:
        &'a GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>,
    pub(crate) runtime_environment: &'a RuntimeEnvironment,
    pub(crate) latest_view: ViewState<'a, T>,
    pub(crate) txn_idx: TxnIndex,
}

impl<'a, T: Transaction, S: TStateView<Key = T::Key>> LatestView<'a, T, S> {
    pub(crate) fn new(
        base_view: &'a S,
        global_module_cache: &'a GlobalModuleCache<
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        runtime_environment: &'a RuntimeEnvironment,
        latest_view: ViewState<'a, T>,
        txn_idx: TxnIndex,
    ) -> Self {
        Self {
            base_view,
            global_module_cache,
            runtime_environment,
            latest_view,
            txn_idx,
        }
    }

    #[cfg(test)]
    fn get_read_summary(&self) -> HashSet<InputOutputKey<T::Key, T::Tag>> {
        match &self.latest_view {
            ViewState::Sync(state) => state.captured_reads.borrow().get_read_summary(),
            ViewState::Unsync(state) => state.read_set.borrow().get_read_summary(),
        }
    }

    /// 取走并行执行捕获的读集。
    ///
    /// 调用后当前 `LatestView` 内的 captured reads 被清空；只能在并行路径收尾时调用。
    pub(crate) fn take_parallel_reads(
        &self,
    ) -> CapturedReads<T, ModuleId, CompiledModule, Module, AptosModuleExtension> {
        match &self.latest_view {
            ViewState::Sync(state) => state.captured_reads.take(),
            ViewState::Unsync(_) => {
                unreachable!("Take reads called in sequential setting (not captured)")
            },
        }
    }

    /// 取走顺序执行的 unsync 读集。
    ///
    /// 调用后当前顺序读集被清空；并行路径必须改用 `take_parallel_reads()`。
    pub(crate) fn take_sequential_reads(&self) -> UnsyncReadSet<T, ModuleId> {
        match &self.latest_view {
            ViewState::Sync(_) => {
                unreachable!("Take unsync reads called in parallel setting")
            },
            ViewState::Unsync(state) => state.read_set.take(),
        }
    }

    fn mark_incorrect_use(&self) {
        match &self.latest_view {
            ViewState::Sync(state) => state.captured_reads.borrow_mut().mark_incorrect_use(),
            ViewState::Unsync(state) => state.read_set.borrow_mut().incorrect_use = true,
        }
    }

    pub(crate) fn get_raw_base_value(
        &self,
        state_key: &T::Key,
    ) -> PartialVMResult<Option<StateValue>> {
        let ret = self.base_view.get_state_value(state_key).map_err(|e| {
            PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(format!(
                "Unexpected storage error for {:?}: {:?}",
                state_key, e
            ))
        });

        if ret.is_err() {
            // 即使在推测执行中，从 base view 读取也不应返回错误；该类严重错误不需要等交易最终是否提交，
            // 可以立即写日志和计数。
            let log_context = AdapterLogSchema::new(self.base_view.id(), self.txn_idx as usize);
            alert!(
                log_context,
                "[VM, StateView] Error getting data from storage for {:?}",
                state_key
            );
        }

        ret
    }

    fn patch_base_value(
        &self,
        value: &T::Value,
        layout: Option<&MoveTypeLayout>,
    ) -> PartialVMResult<T::Value> {
        // 测试专用 mock 序列化路径使用 `deserialize_to_delayed_field_u128`。
        #[cfg(test)]
        fail_point!("delayed_field_test", |_| {
            let mut ret_state_value = value.as_state_value().clone();
            if let Some(layout) = layout {
                assert_eq!(
                    layout,
                    &mock_layout(),
                    "Layout does not match expected mock layout"
                );
                if let Some(state_value) = value.as_state_value() {
                    let (value, txn_idx) = deserialize_to_delayed_field_u128(state_value.bytes())
                        .expect("Mock deserialization failed in delayed field test.");
                    let base_value = DelayedFieldValue::Aggregator(value);
                    // 复刻 `value_to_identifier` 的逻辑；测试中固定宽度为 8，真实宽度由测试序列化控制。
                    let id = self.generate_delayed_field_id(8);
                    match &self.latest_view {
                        ViewState::Sync(state) => state.set_delayed_field_value(id, base_value),
                        ViewState::Unsync(state) => state.set_delayed_field_value(id, base_value),
                    };

                    ret_state_value
                        .as_mut()
                        .expect("Cloned value checked, must be Some")
                        .set_bytes(serialize_from_delayed_field_id(id, txn_idx));
                }
            }
            Ok(TransactionWrite::from_state_value(ret_state_value))
        });

        let maybe_patched = match (value.as_state_value(), layout) {
            (Some(state_value), Some(layout)) => {
                let res = self.replace_values_with_identifiers(state_value, layout);
                match res {
                    Ok((value, _)) => Some(value),
                    Err(err) => {
                        let log_context =
                            AdapterLogSchema::new(self.base_view.id(), self.txn_idx as usize);
                        alert!(
                            log_context,
                            "[VM, ResourceView] Error during value to id replacement: {}",
                            err
                        );
                        self.mark_incorrect_use();
                        return Err(PartialVMError::new(
                            StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
                        )
                        .with_message(format!("{}", err)));
                    },
                }
            },
            (state_value, _) => state_value,
        };
        Ok(TransactionWrite::from_state_value(maybe_patched))
    }

    /// 将 state value 中的 delayed field value 替换成临时 identifier。
    ///
    /// 该函数会按给定 layout 反序列化再序列化字节，并在过程中把 aggregator/snapshot value 移入
    /// delayed field 多版本结构。返回值中的 `HashSet` 是本次生成或触碰的 identifier 集合。
    fn replace_values_with_identifiers(
        &self,
        state_value: StateValue,
        layout: &MoveTypeLayout,
    ) -> anyhow::Result<(StateValue, HashSet<DelayedFieldID>)> {
        let mapping = TemporaryValueToIdentifierMapping::new(self, self.txn_idx);
        let function_value_extension = self.as_function_value_extension();

        state_value
            .map_bytes(|bytes| {
                // 反序列化时把所有 aggregator/snapshot value 替换为相同 layout 下的唯一 identifier。
                // 真实值存放在 delayed field 多版本结构中，具体写入语义由 trait 实现维护。
                let patched_value =
                    ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
                        .with_delayed_fields_replacement(&mapping)
                        .with_func_args_deserialization(&function_value_extension)
                        .deserialize(bytes.as_ref(), layout)
                        .ok_or_else(|| {
                            anyhow::anyhow!("Failed to deserialize resource during id replacement")
                        })?;

                ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
                    .with_delayed_fields_serde()
                    .with_func_args_deserialization(&function_value_extension)
                    .serialize(&patched_value, layout)?
                    .ok_or_else(|| {
                        anyhow::anyhow!(
                            "Failed to serialize value {} after id replacement",
                            patched_value
                        )
                    })
                    .map(|b| b.into())
            })
            .map(|v| (v, mapping.into_inner()))
    }

    /// 将 state value 字节中的 delayed field identifier 替换回真实值。
    ///
    /// 这是输出物化路径的反向转换：VM 或存储层需要看到真实 bytes 时，必须用与写入时一致的 layout
    /// 反序列化 identifier 并查询 delayed field 视图。
    pub(crate) fn replace_identifiers_with_values(
        &self,
        bytes: &Bytes,
        layout: &MoveTypeLayout,
    ) -> anyhow::Result<(Bytes, HashSet<DelayedFieldID>)> {
        // 测试专用 mock 反向替换路径使用 `deserialize_to_delayed_field_id`。
        #[cfg(test)]
        fail_point!("delayed_field_test", |_| {
            assert_eq!(
                layout,
                &mock_layout(),
                "Layout does not match expected mock layout"
            );

            // 复刻 `identifier_to_value` 的逻辑。
            let (delayed_field_id, txn_idx) = deserialize_to_delayed_field_id(bytes)
                .expect("Mock deserialization failed in delayed field test.");
            let delayed_field = match &self.latest_view {
                ViewState::Sync(state) => state
                    .versioned_map
                    .delayed_fields()
                    .read_latest_predicted_value(
                        &delayed_field_id,
                        self.txn_idx,
                        ReadPosition::AfterCurrentTxn,
                    )
                    .expect("Committed value for ID must always exist"),
                ViewState::Unsync(state) => state
                    .read_delayed_field(delayed_field_id)
                    .expect("Delayed field value for ID must always exist in sequential execution"),
            };

            // 测试正确性依赖当前 proptest 的约束：只要某 key 的任意值包含 delayed field，
            // 该 key 曾经存储过的所有值都会使用同一 layout。
            Ok((
                serialize_from_delayed_field_u128(
                    delayed_field.into_aggregator_value().unwrap(),
                    txn_idx,
                ),
                HashSet::from([delayed_field_id]),
            ))
        });

        // 反序列化时把所有 aggregator/snapshot identifier 替换回相同 layout 下的真实值。
        let function_value_extension = self.as_function_value_extension();
        let value = ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
            .with_func_args_deserialization(&function_value_extension)
            .with_delayed_fields_serde()
            .deserialize(bytes, layout)
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "Failed to deserialize resource during id replacement: {:?}",
                    bytes
                )
            })?;

        let mapping = TemporaryValueToIdentifierMapping::new(self, self.txn_idx);
        let patched_bytes = ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
            .with_delayed_fields_replacement(&mapping)
            .with_func_args_deserialization(&function_value_extension)
            .serialize(&value, layout)?
            .ok_or_else(|| anyhow::anyhow!("Failed to serialize resource during id replacement"))?
            .into();
        Ok((patched_bytes, mapping.into_inner()))
    }

    fn get_reads_needing_exchange_sequential(
        &self,
        read_set: &HashSet<T::Key>,
        unsync_map: &UnsyncMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
        skip: &HashSet<T::Key>,
    ) -> Result<BTreeMap<T::Key, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>, PanicError>
    {
        read_set
            .iter()
            .filter_map(|key| {
                if skip.contains(key) {
                    return None;
                }

                match unsync_map.fetch_data(key) {
                    Some(ValueWithLayout::Exchanged(value, Some(layout))) => self
                        .filter_value_for_exchange(
                            value.as_ref(),
                            &layout,
                            delayed_write_set_ids,
                            key,
                        ),
                    Some(ValueWithLayout::Exchanged(_, None)) => None,
                    Some(ValueWithLayout::RawFromStorage(_)) => Some(Err(code_invariant_error(
                        "Cannot exchange value that was not exchanged before",
                    ))),
                    None => None,
                }
            })
            .collect()
    }

    fn get_group_reads_needing_exchange_parallel(
        &self,
        parallel_state: &ParallelState<'a, T>,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
        skip: &HashSet<T::Key>,
    ) -> PartialVMResult<BTreeMap<T::Key, (StateValueMetadata, u64)>> {
        let reads_with_delayed_fields = parallel_state
            .captured_reads
            .borrow()
            .get_group_read_values_with_delayed_fields(skip)
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect::<Vec<_>>();

        reads_with_delayed_fields
            .into_iter()
            .map(|(key, group_read)| -> PartialVMResult<_> {
                let GroupRead { inner_reads, .. } = group_read;

                // TODO[agg_v2](clean-up)：当 id 提取不再可能失败后，这里可简化成 iterator 上的 `any()`；
                // 普通资源读取路径也相同。
                let mut resources_needing_delayed_field_exchange = false;
                for data_read in inner_reads.values() {
                    if let DataRead::Versioned(_version, value, Some(layout)) = data_read {
                        let needs_exchange = self
                            .does_value_need_exchange(value, layout.as_ref(), delayed_write_set_ids)
                            .map_err(PartialVMError::from)?;

                        if needs_exchange {
                            resources_needing_delayed_field_exchange = true;
                            break;
                        }
                    }
                }
                if !resources_needing_delayed_field_exchange {
                    return Ok(None);
                }

                match self.get_resource_state_value_metadata(&key)? {
                    Some(metadata) => match parallel_state.read_group_size(&key, self.txn_idx)? {
                        Some(group_size) => Ok(Some((key, (metadata, group_size.get())))),
                        None => Err(code_invariant_error(format!(
                            "Cannot compute metadata op size for the group read {:?}",
                            key
                        ))
                        .into()),
                    },
                    None => Err(code_invariant_error(format!(
                        "Metadata op not present for the group read {:?}",
                        key
                    ))
                    .into()),
                }
            })
            .flat_map(Result::transpose)
            .collect()
    }

    fn get_group_reads_needing_exchange_sequential(
        &self,
        group_read_set: &HashMap<T::Key, HashSet<T::Tag>>,
        unsync_map: &UnsyncMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
        skip: &HashSet<T::Key>,
    ) -> PartialVMResult<BTreeMap<T::Key, (StateValueMetadata, u64)>> {
        group_read_set
            .iter()
            .filter(|(key, _tags)| !skip.contains(key))
            .map(|(key, tags)| -> PartialVMResult<_> {
                if let Some(value_vec) = unsync_map.fetch_group_data(key) {
                    // TODO[agg_v2](cleanup)：确认是否可改成 `.any()`。
                    let mut resources_needing_delayed_field_exchange = false;
                    for (tag, value_with_layout) in value_vec {
                        if tags.contains(&tag) {
                            if let ValueWithLayout::Exchanged(value, Some(layout)) =
                                value_with_layout
                            {
                                let needs_exchange = self.does_value_need_exchange(
                                    &value,
                                    layout.as_ref(),
                                    delayed_write_set_ids,
                                )?;
                                if needs_exchange {
                                    resources_needing_delayed_field_exchange = true;
                                    break;
                                }
                            }
                        }
                    }
                    if !resources_needing_delayed_field_exchange {
                        return Ok(None);
                    }
                    match self.get_resource_state_value_metadata(key)? {
                        Some(metadata) => match unsync_map.get_group_size(key) {
                            Some(group_size) => {
                                Ok(Some((key.clone(), (metadata, group_size.get()))))
                            },
                            None => Err(code_invariant_error(format!(
                                "Sequential cannot find metadata op size for the group read {:?}",
                                key
                            ))
                            .into()),
                        },
                        None => Err(code_invariant_error(format!(
                            "Sequential cannot find metadata op for the group read {:?}",
                            key,
                        ))
                        .into()),
                    }
                } else {
                    Ok(None)
                }
            })
            .flat_map(Result::transpose)
            .collect()
    }

    fn get_resource_from_group_impl(
        &self,
        group_key: &T::Key,
        resource_tag: &T::Tag,
        layout: UnknownOrLayout,
        kind: ReadKind,
    ) -> PartialVMResult<GroupReadResult> {
        let mut group_read = self
            .latest_view
            .get_resource_group_state()
            .read_cached_group_tagged_data_by_kind(
                self.txn_idx,
                group_key,
                resource_tag,
                kind,
                layout.clone(),
                &|value, layout| self.patch_base_value(value, layout),
            )?;

        if matches!(group_read, GroupReadResult::Uninitialized) {
            self.initialize_mvhashmap_base_group_contents(group_key)?;

            group_read = self
                .latest_view
                .get_resource_group_state()
                .read_cached_group_tagged_data_by_kind(
                    self.txn_idx,
                    group_key,
                    resource_tag,
                    kind,
                    layout,
                    &|value, layout| self.patch_base_value(value, layout),
                )?;
        };

        Ok(group_read)
    }

    fn get_resource_state_value_impl(
        &self,
        state_key: &T::Key,
        layout: UnknownOrLayout,
        kind: ReadKind,
    ) -> PartialVMResult<ReadResult> {
        debug_assert!(
            !state_key.is_module_path(),
            "Reading a module {:?} using ResourceView",
            state_key,
        );

        let state = self.latest_view.get_resource_state();

        let mut ret = state.read_cached_data_by_kind(
            self.txn_idx,
            state_key,
            kind,
            layout.clone(),
            &|value, layout| self.patch_base_value(value, layout),
        )?;
        if matches!(ret, ReadResult::Uninitialized) {
            let from_storage =
                TransactionWrite::from_state_value(self.get_raw_base_value(state_key)?);
            state.set_base_value(
                state_key.clone(),
                ValueWithLayout::RawFromStorage(TriompheArc::new(from_storage)),
            );

            // 并行路径可能有其他 worker 同时把 base value 写入版本化结构；不能直接使用本地刚读到的值，
            // 必须再次从 versioned map 读取。
            ret = state.read_cached_data_by_kind(
                self.txn_idx,
                state_key,
                kind,
                layout.clone(),
                &|value, layout| self.patch_base_value(value, layout),
            )?;
        }

        match ret {
            // `HaltSpeculativeExecution` 表示并行块执行已经停止，读取路径应立即返回并记录上下文。
            // 当前映射到 `SPECULATIVE_EXECUTION_ABORT_ERROR`，因为 VM 不会记录推测执行错误；
            // 一旦执行被 halt，推测日志也会被清掉，避免产生实际业务错误日志。
            ReadResult::HaltSpeculativeExecution(msg) => Err(PartialVMError::new(
                StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR,
            )
            .with_message(msg)),
            ReadResult::Uninitialized => Err(code_invariant_error(
                "base value must already be recorded in the MV data structure",
            )
            .into()),
            ReadResult::Exists(_)
            | ReadResult::Metadata(_)
            | ReadResult::Value(_, _)
            | ReadResult::ResourceSize(_) => Ok(ret),
        }
    }

    fn initialize_mvhashmap_base_group_contents(&self, group_key: &T::Key) -> PartialVMResult<()> {
        let (base_group, metadata_op): (BTreeMap<T::Tag, Bytes>, _) =
            match self.get_raw_base_value(group_key)? {
                Some(state_value) => (
                    bcs::from_bytes(state_value.bytes()).map_err(|e| {
                        PartialVMError::new(StatusCode::UNEXPECTED_DESERIALIZATION_ERROR)
                            .with_message(format!(
                                "Failed to deserialize the resource group at {:?}: {:?}",
                                group_key, e
                            ))
                    })?,
                    TransactionWrite::from_state_value(Some(state_value)),
                ),
                None => (BTreeMap::new(), TransactionWrite::from_state_value(None)),
            };
        let base_group_sentinel_ops = base_group
            .into_iter()
            .map(|(t, bytes)| {
                (
                    t,
                    TransactionWrite::from_state_value(Some(StateValue::new_legacy(bytes))),
                )
            })
            .collect();

        self.latest_view
            .get_resource_group_state()
            .set_raw_group_base_values(group_key.clone(), base_group_sentinel_ops)?;
        self.latest_view.get_resource_state().set_base_value(
            group_key.clone(),
            ValueWithLayout::RawFromStorage(TriompheArc::new(metadata_op)),
        );
        Ok(())
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> BlockSynchronizationKillSwitch
    for LatestView<'_, T, S>
{
    fn interrupt_requested(&self) -> bool {
        match &self.latest_view {
            ViewState::Sync(state) => state
                .scheduler
                .interrupt_requested(self.txn_idx, state.incarnation),
            ViewState::Unsync(_) => false,
        }
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> TResourceView for LatestView<'_, T, S> {
    type Key = T::Key;
    type Layout = MoveTypeLayout;

    fn get_resource_state_value(
        &self,
        state_key: &Self::Key,
        maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<StateValue>> {
        self.get_resource_state_value_impl(
            state_key,
            UnknownOrLayout::Known(maybe_layout),
            ReadKind::Value,
        )
        .map(|res| res.expect_value())
    }

    fn get_resource_state_value_metadata(
        &self,
        state_key: &Self::Key,
    ) -> PartialVMResult<Option<StateValueMetadata>> {
        self.get_resource_state_value_impl(state_key, UnknownOrLayout::Unknown, ReadKind::Metadata)
            .map(|res| {
                if let ReadResult::Metadata(v) = res {
                    v
                } else {
                    unreachable!("Read result must be Metadata kind")
                }
            })
    }

    fn get_resource_state_value_size(&self, state_key: &Self::Key) -> PartialVMResult<u64> {
        self.get_resource_state_value_impl(
            state_key,
            UnknownOrLayout::Unknown,
            ReadKind::ResourceSize,
        )
        .map(|res| {
            if let ReadResult::ResourceSize(v) = res {
                v.unwrap_or(0)
            } else {
                unreachable!("Read result must be ResourceSize kind")
            }
        })
    }

    fn resource_exists(&self, state_key: &Self::Key) -> PartialVMResult<bool> {
        self.get_resource_state_value_impl(state_key, UnknownOrLayout::Unknown, ReadKind::Exists)
            .map(|res| {
                if let ReadResult::Exists(v) = res {
                    v
                } else {
                    unreachable!("Read result must be Exists kind")
                }
            })
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> TResourceGroupView for LatestView<'_, T, S> {
    type GroupKey = T::Key;
    type Layout = MoveTypeLayout;
    type ResourceTag = T::Tag;

    fn resource_group_size(
        &self,
        group_key: &Self::GroupKey,
    ) -> PartialVMResult<ResourceGroupSize> {
        let mut group_read = match &self.latest_view {
            ViewState::Sync(state) => state.read_group_size(group_key, self.txn_idx)?,
            ViewState::Unsync(state) => state.unsync_map.get_group_size(group_key),
        };

        if group_read.is_none() {
            self.initialize_mvhashmap_base_group_contents(group_key)?;

            group_read = match &self.latest_view {
                ViewState::Sync(state) => state.read_group_size(group_key, self.txn_idx)?,
                ViewState::Unsync(state) => state.unsync_map.get_group_size(group_key),
            }
        };

        let group_size = group_read.ok_or_else(|| {
            code_invariant_error(format!(
                "Group size not found for the group read {:?}",
                group_key
            ))
        })?;

        Ok(group_size)
    }

    fn get_resource_from_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
        maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<Bytes>> {
        self.get_resource_from_group_impl(
            group_key,
            resource_tag,
            UnknownOrLayout::Known(maybe_layout),
            ReadKind::Value,
        )
        .map(|group_read| group_read.expect_value())
    }

    fn resource_size_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<usize> {
        self.get_resource_from_group_impl(
            group_key,
            resource_tag,
            UnknownOrLayout::Unknown,
            ReadKind::ResourceSize,
        )
        .map(|group_read| {
            if let GroupReadResult::ResourceSize(maybe_size) = group_read {
                maybe_size.unwrap_or(0) as usize
            } else {
                unreachable!("Group read result must be ResourceSize kind")
            }
        })
    }

    fn resource_exists_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<bool> {
        self.get_resource_from_group_impl(
            group_key,
            resource_tag,
            UnknownOrLayout::Unknown,
            ReadKind::Exists,
        )
        .map(|group_read| {
            if let GroupReadResult::Exists(exists) = group_read {
                exists
            } else {
                unreachable!("Group read result must be Exists kind")
            }
        })
    }

    fn release_group_cache(
        &self,
    ) -> Option<HashMap<Self::GroupKey, BTreeMap<Self::ResourceTag, Bytes>>> {
        unimplemented!("Currently resolved by ResourceGroupAdapter");
    }

    fn is_resource_groups_split_in_change_set_capable(&self) -> bool {
        true
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> StateStorageView for LatestView<'_, T, S> {
    type Key = T::Key;

    fn id(&self) -> StateViewId {
        self.base_view.id()
    }

    fn read_state_value(&self, state_key: &Self::Key) -> Result<(), StateViewError> {
        self.base_view.get_state_value(state_key)?;
        Ok(())
    }

    fn get_usage(&self) -> Result<StateStorageUsage, StateViewError> {
        self.base_view.get_usage()
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> TAggregatorV1View for LatestView<'_, T, S> {
    type Identifier = T::Key;

    fn get_aggregator_v1_state_value(
        &self,
        state_key: &Self::Identifier,
    ) -> PartialVMResult<Option<StateValue>> {
        if let ViewState::Sync(parallel_state) = &self.latest_view {
            parallel_state
                .captured_reads
                .borrow_mut()
                .capture_aggregator_v1_read(state_key.clone());
        }

        // TODO[agg_v1](cleanup)：整合 AggregatorV1。这里可以通过传入正确 layout 从状态项中提升
        // `u128` 值，这有助于交叉测试旧流程和新流程。
        // self.get_resource_state_value(state_key, Some(&MoveTypeLayout::U128))
        self.get_resource_state_value(state_key, None)
    }
}

impl<T: Transaction, S: TStateView<Key = T::Key>> TDelayedFieldView for LatestView<'_, T, S> {
    type Identifier = DelayedFieldID;
    type ResourceGroupTag = T::Tag;
    type ResourceKey = T::Key;

    fn get_delayed_field_value(
        &self,
        id: &Self::Identifier,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
        match &self.latest_view {
            ViewState::Sync(state) => get_delayed_field_value_impl(
                &state.captured_reads,
                state.versioned_map.delayed_fields(),
                &state.scheduler,
                id,
                self.txn_idx,
            ),
            ViewState::Unsync(state) => {
                state.read_set.borrow_mut().delayed_field_reads.insert(*id);
                Ok(state.unsync_map.fetch_delayed_field(id).ok_or_else(|| {
                    code_invariant_error(format!("DelayedField {:?} not found in get_delayed_field_value in sequential execution", id))
                })?)
            },
        }
    }

    fn delayed_field_try_add_delta_outcome(
        &self,
        id: &Self::Identifier,
        base_delta: &SignedU128,
        delta: &SignedU128,
        max_value: u128,
    ) -> Result<bool, PanicOr<DelayedFieldsSpeculativeError>> {
        match &self.latest_view {
            ViewState::Sync(state) => delayed_field_try_add_delta_outcome_impl(
                &state.captured_reads,
                state.versioned_map.delayed_fields(),
                &state.scheduler,
                id,
                base_delta,
                delta,
                max_value,
                self.txn_idx,
            ),
            ViewState::Unsync(state) => {
                // 顺序执行没有推测冲突，直接按当前值计算。
                let value = state.unsync_map
                    .fetch_delayed_field(id)
                    .ok_or_else(|| {
                        code_invariant_error(format!("DelayedField {:?} not found in delayed_field_try_add_delta_outcome in sequential execution", id))
                    })?
                    .into_aggregator_value()?;
                let math = BoundedMath::new(max_value);
                let before = expect_ok(math.unsigned_add_delta(value, base_delta))?;
                if math.unsigned_add_delta(before, delta).is_err() {
                    Ok(false)
                } else {
                    Ok(true)
                }
            },
        }
    }

    fn generate_delayed_field_id(&self, width: u32) -> Self::Identifier {
        let index = match &self.latest_view {
            // `SeqCst` 给并发 worker 一个全局唯一且一致可观察的 ID 分配顺序；
            // 该原子不发布 delayed field 的实际值。
            ViewState::Sync(state) => state.counter.fetch_add(1, Ordering::SeqCst),
            ViewState::Unsync(state) => {
                let mut counter = state.counter.borrow_mut();
                let id = *counter;
                *counter += 1;
                id
            },
        };

        (index, width).into()
    }

    fn validate_delayed_field_id(&self, id: &Self::Identifier) -> Result<(), PanicError> {
        let unique_index = id.extract_unique_index();

        let start_counter = match &self.latest_view {
            ViewState::Sync(state) => state.start_counter,
            ViewState::Unsync(state) => state.start_counter,
        };
        let current_counter = match &self.latest_view {
            // 与生成侧的 `SeqCst` 配合，校验时读取同一全序中的最新计数上界。
            ViewState::Sync(state) => state.counter.load(Ordering::SeqCst),
            ViewState::Unsync(state) => *state.counter.borrow(),
        };

        // 生成 identifier 时先读取 counter，再递增；因此有效 identifier 的 unique index 必须小于当前值。
        if unique_index < start_counter || unique_index >= current_counter {
            return Err(code_invariant_error(format!(
                "Invalid delayed field id: {:?} with index: {} (started from {} and reached {})",
                id, unique_index, start_counter, current_counter
            )));
        }
        Ok(())
    }

    fn get_reads_needing_exchange(
        &self,
        delayed_write_set_ids: &HashSet<Self::Identifier>,
        skip: &HashSet<Self::ResourceKey>,
    ) -> Result<
        BTreeMap<Self::ResourceKey, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>,
        PanicError,
    > {
        match &self.latest_view {
            ViewState::Sync(state) => state
                .captured_reads
                .borrow()
                .get_read_values_with_delayed_fields(self, delayed_write_set_ids, skip),
            ViewState::Unsync(state) => {
                let read_set = state.read_set.borrow();
                self.get_reads_needing_exchange_sequential(
                    &read_set.resource_reads,
                    state.unsync_map,
                    delayed_write_set_ids,
                    skip,
                )
            },
        }
    }

    fn get_group_reads_needing_exchange(
        &self,
        delayed_write_set_ids: &HashSet<Self::Identifier>,
        skip: &HashSet<Self::ResourceKey>,
    ) -> PartialVMResult<BTreeMap<Self::ResourceKey, (StateValueMetadata, u64)>> {
        match &self.latest_view {
            ViewState::Sync(state) => {
                self.get_group_reads_needing_exchange_parallel(state, delayed_write_set_ids, skip)
            },
            ViewState::Unsync(state) => {
                let read_set = state.read_set.borrow();
                self.get_group_reads_needing_exchange_sequential(
                    &read_set.group_reads,
                    state.unsync_map,
                    delayed_write_set_ids,
                    skip,
                )
            },
        }
    }
}

#[cfg(test)]
mod test {
    // TODO[agg_v2](tests)：重构这些测试，并把资源组路径纳入覆盖。
    use super::*;
    use crate::{
        captured_reads::{CapturedReads, DelayedFieldRead, DelayedFieldReadKind},
        combinatorial_tests::{
            mock_executor::MockEvent,
            types::{KeyType, ValueType},
        },
        scheduler::{DependencyResult, Scheduler, TWaitForDependency},
        view::{delayed_field_try_add_delta_outcome_impl, get_delayed_field_value_impl, ViewState},
    };
    use aptos_aggregator::{
        bounded_math::{BoundedMath, SignedU128},
        delta_math::DeltaHistory,
        types::{DelayedFieldValue, DelayedFieldsSpeculativeError, ReadPosition},
    };
    use aptos_mvhashmap::{
        types::{MVDelayedFieldsError, TxnIndex},
        unsync_map::UnsyncMap,
        versioned_delayed_fields::TVersionedDelayedFieldView,
        MVHashMap,
    };
    use aptos_types::{
        error::PanicOr,
        state_store::{state_value::StateValue, MockStateView},
        transaction::BlockExecutableTransaction,
        write_set::TransactionWrite,
    };
    use aptos_vm_types::resolver::TResourceView;
    use claims::{assert_err_eq, assert_none, assert_ok_eq, assert_some_eq};
    use move_core_types::value::{IdentifierMappingKind, MoveStructLayout, MoveTypeLayout};
    use move_vm_types::{
        delayed_values::{
            delayed_field_id::DelayedFieldID,
            derived_string_snapshot::{
                bytes_and_width_to_derived_string_struct, to_utf8_bytes_for_test,
            },
        },
        values::{Struct, Value},
    };
    use std::{
        cell::RefCell,
        collections::HashMap,
        sync::atomic::{AtomicBool, AtomicU32},
    };
    use test_case::test_case;

    #[derive(Default)]
    pub struct FakeVersionedDelayedFieldView {
        data: HashMap<DelayedFieldID, DelayedFieldValue>,
    }

    impl FakeVersionedDelayedFieldView {
        pub fn set_value(&mut self, id: DelayedFieldID, value: DelayedFieldValue) {
            self.data.insert(id, value);
        }
    }

    impl TVersionedDelayedFieldView<DelayedFieldID> for FakeVersionedDelayedFieldView {
        fn read(
            &self,
            id: &DelayedFieldID,
            _txn_idx: TxnIndex,
        ) -> Result<DelayedFieldValue, PanicOr<MVDelayedFieldsError>> {
            self.data
                .get(id)
                .cloned()
                .ok_or(PanicOr::Or(MVDelayedFieldsError::NotFound))
        }

        fn read_latest_predicted_value(
            &self,
            id: &DelayedFieldID,
            _current_txn_idx: TxnIndex,
            _read_position: ReadPosition,
        ) -> Result<DelayedFieldValue, MVDelayedFieldsError> {
            self.data
                .get(id)
                .cloned()
                .ok_or(MVDelayedFieldsError::NotFound)
        }
    }

    struct FakeWaitForDependency();

    impl TWaitForDependency for FakeWaitForDependency {
        fn wait_for_dependency(
            &self,
            _txn_idx: TxnIndex,
            _dep_txn_idx: TxnIndex,
        ) -> Result<DependencyResult, PanicError> {
            unreachable!();
        }
    }

    #[derive(Clone, Debug)]
    struct TestTransactionType {}

    impl BlockExecutableTransaction for TestTransactionType {
        type Event = MockEvent;
        type Key = KeyType<u32>;
        type Tag = u32;
        type Value = ValueType;

        fn user_txn_bytes_len(&self) -> usize {
            0
        }
    }

    #[test]
    fn test_history_updates() {
        let mut view = FakeVersionedDelayedFieldView::default();
        let captured_reads = RefCell::new(CapturedReads::<
            TestTransactionType,
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >::new(None));
        let wait_for = FakeWaitForDependency();
        let id = DelayedFieldID::new_for_test_for_u64(600);
        let max_value = 600;
        let math = BoundedMath::new(max_value);
        let txn_idx = 1;
        let storage_value = 100;
        view.set_value(id, DelayedFieldValue::Aggregator(storage_value));

        let mut base_delta = SignedU128::Positive(0);
        let base_value_ref = &mut base_delta;

        macro_rules! assert_try_add {
            ($delta:expr, $outcome:expr) => {
                assert_ok_eq!(
                    delayed_field_try_add_delta_outcome_impl(
                        &captured_reads,
                        &view,
                        &wait_for,
                        &id,
                        base_value_ref,
                        &$delta,
                        max_value,
                        txn_idx
                    ),
                    $outcome
                );
                if $outcome {
                    *base_value_ref = math.signed_add(base_value_ref, &$delta).unwrap();
                }
            };
        }

        assert_try_add!(SignedU128::Positive(300), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(100), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(450), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(200), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(350), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 500,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(600), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 500,
                    min_achieved_negative_delta: 100,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );
    }

    #[test]
    fn test_aggregator_overflows() {
        let mut view = FakeVersionedDelayedFieldView::default();
        let captured_reads = RefCell::new(CapturedReads::<
            TestTransactionType,
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >::new(None));
        let wait_for = FakeWaitForDependency();
        let id = DelayedFieldID::new_for_test_for_u64(600);
        let max_value = 600;
        let math = BoundedMath::new(max_value);
        let txn_idx = 1;
        let storage_value = 100;
        view.set_value(id, DelayedFieldValue::Aggregator(storage_value));

        let mut base_delta = SignedU128::Positive(0);
        let base_value_ref = &mut base_delta;

        macro_rules! assert_try_add {
            ($delta:expr, $outcome:expr) => {
                assert_ok_eq!(
                    delayed_field_try_add_delta_outcome_impl(
                        &captured_reads,
                        &view,
                        &wait_for,
                        &id,
                        base_value_ref,
                        &$delta,
                        max_value,
                        txn_idx
                    ),
                    $outcome
                );
                if $outcome {
                    *base_value_ref = math.signed_add(base_value_ref, &$delta).unwrap();
                }
            };
        }

        assert_try_add!(SignedU128::Positive(400), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(450), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(601), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(575), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: Some(525),
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(551), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: Some(501),
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Positive(570), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 400,
                    min_achieved_negative_delta: 50,
                    min_overflow_positive_delta: Some(501),
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );
    }

    #[test]
    fn test_aggregator_underflows() {
        let mut view = FakeVersionedDelayedFieldView::default();
        let captured_reads = RefCell::new(CapturedReads::<
            TestTransactionType,
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >::new(None));
        let wait_for = FakeWaitForDependency();
        let id = DelayedFieldID::new_for_test_for_u64(600);
        let max_value = 600;
        let math = BoundedMath::new(max_value);
        let txn_idx = 1;
        let storage_value = 200;
        view.set_value(id, DelayedFieldValue::Aggregator(storage_value));

        let mut base_delta = SignedU128::Positive(0);
        let base_value_ref = &mut base_delta;

        macro_rules! assert_try_add {
            ($delta:expr, $outcome:expr) => {
                assert_ok_eq!(
                    delayed_field_try_add_delta_outcome_impl(
                        &captured_reads,
                        &view,
                        &wait_for,
                        &id,
                        base_value_ref,
                        &$delta,
                        max_value,
                        txn_idx
                    ),
                    $outcome
                );
                if $outcome {
                    *base_value_ref = math.signed_add(base_value_ref, &$delta).unwrap();
                }
            };
        }

        assert_try_add!(SignedU128::Positive(300), true);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(650), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(550), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: Some(250),
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(525), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: Some(225),
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(540), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: Some(225),
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        assert_try_add!(SignedU128::Negative(501), false);
        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: Some(201),
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );
    }

    #[test]
    fn test_read_kind_upgrade_fail() {
        let mut view = FakeVersionedDelayedFieldView::default();
        let captured_reads = RefCell::new(CapturedReads::<
            TestTransactionType,
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >::new(None));
        let wait_for = FakeWaitForDependency();
        let id = DelayedFieldID::new_for_test_for_u64(600);
        let max_value = 600;
        let txn_idx = 1;
        let storage_value = 200;
        view.set_value(id, DelayedFieldValue::Aggregator(storage_value));

        assert_ok_eq!(
            delayed_field_try_add_delta_outcome_impl(
                &captured_reads,
                &view,
                &wait_for,
                &id,
                &SignedU128::Positive(0),
                &SignedU128::Positive(300),
                max_value,
                txn_idx
            ),
            true
        );

        assert_some_eq!(
            captured_reads
                .borrow()
                .get_delayed_field_by_kind(&id, DelayedFieldReadKind::HistoryBounded),
            DelayedFieldRead::HistoryBounded {
                restriction: DeltaHistory {
                    max_achieved_positive_delta: 300,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
                max_value,
                inner_aggregator_value: storage_value,
            }
        );

        view.set_value(id, DelayedFieldValue::Aggregator(400));
        assert_err_eq!(
            get_delayed_field_value_impl(&captured_reads, &view, &wait_for, &id, txn_idx),
            PanicOr::Or(DelayedFieldsSpeculativeError::InconsistentRead),
        );
    }

    fn create_struct_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![inner]))
    }

    fn create_vector_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::Vector(Box::new(inner))
    }

    fn create_aggregator_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![
            MoveTypeLayout::Native(IdentifierMappingKind::Aggregator, Box::new(inner.clone())),
            inner,
        ]))
    }

    fn create_aggregator_storage_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![inner.clone(), inner.clone()]))
    }

    fn create_aggregator_layout_u64() -> MoveTypeLayout {
        create_aggregator_layout(MoveTypeLayout::U64)
    }

    fn create_snapshot_storage_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![inner]))
    }

    fn create_snapshot_layout(inner: MoveTypeLayout) -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![MoveTypeLayout::Native(
            IdentifierMappingKind::Snapshot,
            Box::new(inner),
        )]))
    }

    fn create_derived_string_layout() -> MoveTypeLayout {
        MoveTypeLayout::Native(
            IdentifierMappingKind::DerivedString,
            Box::new(MoveTypeLayout::new_struct(MoveStructLayout::new(vec![
                create_string_layout(),
                create_vector_layout(MoveTypeLayout::U8),
            ]))),
        )
    }

    fn create_derived_string_storage_layout() -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::new(vec![
            create_string_layout(),
            create_vector_layout(MoveTypeLayout::U8),
        ]))
    }

    fn create_string_layout() -> MoveTypeLayout {
        MoveTypeLayout::new_struct(MoveStructLayout::Runtime(vec![MoveTypeLayout::Vector(
            Box::new(MoveTypeLayout::U8),
        )]))
    }

    fn create_aggregator_value_u64(value: u64, max_value: u64) -> Value {
        Value::struct_(Struct::pack(vec![Value::u64(value), Value::u64(max_value)]))
    }

    fn create_snapshot_value(value: Value) -> Value {
        Value::struct_(Struct::pack(vec![value]))
    }

    fn create_derived_value(value: impl ToString, width: usize) -> Value {
        bytes_and_width_to_derived_string_struct(to_utf8_bytes_for_test(value), width).unwrap()
    }

    fn create_struct_value(inner: Value) -> Value {
        Value::struct_(Struct::pack(vec![inner]))
    }

    fn create_state_value(value: &Value, layout: &MoveTypeLayout) -> StateValue {
        StateValue::new_legacy(
            ValueSerDeContext::new(None)
                .serialize(value, layout)
                .unwrap()
                .unwrap()
                .into(),
        )
    }

    #[test]
    fn test_id_value_exchange() {
        let unsync_map = UnsyncMap::new();
        let counter = RefCell::new(5);
        let base_view = MockStateView::empty();
        let start_counter = 5;
        let runtime_environment = RuntimeEnvironment::new(vec![]);
        let global_module_cache = GlobalModuleCache::empty();

        let latest_view = LatestView::<TestTransactionType, MockStateView<KeyType<u32>>>::new(
            &base_view,
            &global_module_cache,
            &runtime_environment,
            ViewState::Unsync(SequentialState::new(&unsync_map, start_counter, &counter)),
            1,
        );

        // 测试不包含 delayed field 的值不会发生 id/value 替换。
        let layout = MoveTypeLayout::new_struct(MoveStructLayout::new(vec![
            MoveTypeLayout::U64,
            MoveTypeLayout::U64,
            MoveTypeLayout::U64,
        ]));
        let value = Value::struct_(Struct::pack(vec![
            Value::u64(1),
            Value::u64(2),
            Value::u64(3),
        ]));
        let state_value = create_state_value(&value, &layout);
        let (patched_state_value, identifiers) = latest_view
            .replace_values_with_identifiers(state_value.clone(), &layout)
            .unwrap();
        assert_eq!(state_value, patched_state_value);
        assert!(
            identifiers.is_empty(),
            "No identifiers should have been replaced in this case"
        );
        let (final_state_value, identifiers) = latest_view
            .replace_identifiers_with_values(patched_state_value.bytes(), &layout)
            .unwrap();
        assert_eq!(state_value, StateValue::from(final_state_value.to_vec()));
        assert!(
            identifiers.is_empty(),
            "No identifiers should have been replaced in this case"
        );

        /*
            layout = Struct {
                agg: Aggregator<u64>
            }
        */
        let storage_layout =
            create_struct_layout(create_aggregator_storage_layout(MoveTypeLayout::U64));
        let value = create_struct_value(create_aggregator_value_u64(25, 30));
        let state_value = create_state_value(&value, &storage_layout);

        let layout = create_struct_layout(create_aggregator_layout_u64());
        let (patched_state_value, identifiers) = latest_view
            .replace_values_with_identifiers(state_value.clone(), &layout)
            .unwrap();
        assert_eq!(
            identifiers.len(),
            1,
            "One identifier should have been replaced in this case"
        );
        assert!(
            identifiers.contains(&DelayedFieldID::new_with_width(5, 8)),
            "The value 25 should have been replaced in the identifier 5"
        );
        let (final_state_value, identifiers) = latest_view
            .replace_identifiers_with_values(patched_state_value.bytes(), &layout)
            .unwrap();
        assert_eq!(state_value, StateValue::from(final_state_value.to_vec()));
        assert_eq!(
            identifiers.len(),
            1,
            "One identifier should have been replaced in this case"
        );

        /*
            layout = Struct {
                aggregators: vec![Aggregator<u64>]
            }
        */
        let storage_layout = create_struct_layout(create_vector_layout(
            create_aggregator_storage_layout(MoveTypeLayout::U64),
        ));
        let value = create_struct_value(
            Value::vector_unchecked(vec![
                create_aggregator_value_u64(20, 50),
                create_aggregator_value_u64(35, 65),
                create_aggregator_value_u64(0, 20),
            ])
            .unwrap(),
        );
        let state_value = create_state_value(&value, &storage_layout);

        let layout = create_struct_layout(create_vector_layout(create_aggregator_layout_u64()));
        let (patched_state_value, identifiers) = latest_view
            .replace_values_with_identifiers(state_value.clone(), &layout)
            .unwrap();
        assert_eq!(
            identifiers.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );
        assert_eq!(
            counter,
            RefCell::new(9),
            "The counter should have been updated to 9"
        );
        let patched_value = Value::struct_(Struct::pack(vec![Value::vector_unchecked(vec![
            Value::struct_(Struct::pack(vec![
                Value::u64(DelayedFieldID::new_with_width(6, 8).as_u64()),
                Value::u64(50),
            ])),
            Value::struct_(Struct::pack(vec![
                Value::u64(DelayedFieldID::new_with_width(7, 8).as_u64()),
                Value::u64(65),
            ])),
            Value::struct_(Struct::pack(vec![
                Value::u64(DelayedFieldID::new_with_width(8, 8).as_u64()),
                Value::u64(20),
            ])),
        ])
        .unwrap()]));
        assert_eq!(
            patched_state_value,
            create_state_value(&patched_value, &storage_layout),
        );
        let (final_state_value, identifiers) = latest_view
            .replace_identifiers_with_values(patched_state_value.bytes(), &layout)
            .unwrap();
        assert_eq!(state_value, StateValue::from(final_state_value.to_vec()));
        assert_eq!(
            identifiers.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );

        /*
            layout = Struct {
                aggregators: vec![AggregatorSnapshot<u128>]
            }
        */
        let storage_layout = create_struct_layout(create_vector_layout(
            create_snapshot_storage_layout(MoveTypeLayout::U128),
        ));
        let value = create_struct_value(
            Value::vector_unchecked(vec![
                create_snapshot_value(Value::u128(20)),
                create_snapshot_value(Value::u128(35)),
                create_snapshot_value(Value::u128(0)),
            ])
            .unwrap(),
        );
        let state_value = create_state_value(&value, &storage_layout);

        let layout = create_struct_layout(create_vector_layout(create_snapshot_layout(
            MoveTypeLayout::U128,
        )));
        let (patched_state_value, identifiers) = latest_view
            .replace_values_with_identifiers(state_value.clone(), &layout)
            .unwrap();
        assert_eq!(
            identifiers.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );
        assert_eq!(
            counter,
            RefCell::new(12),
            "The counter should have been updated to 12"
        );
        let patched_value = Value::struct_(Struct::pack(vec![Value::vector_unchecked(vec![
            create_snapshot_value(Value::u128(
                DelayedFieldID::new_with_width(9, 16).as_u64() as u128
            )),
            create_snapshot_value(Value::u128(
                DelayedFieldID::new_with_width(10, 16).as_u64() as u128
            )),
            create_snapshot_value(Value::u128(
                DelayedFieldID::new_with_width(11, 16).as_u64() as u128
            )),
        ])
        .unwrap()]));
        assert_eq!(
            patched_state_value,
            create_state_value(&patched_value, &storage_layout),
        );
        let (final_state_value, identifiers2) = latest_view
            .replace_identifiers_with_values(patched_state_value.bytes(), &layout)
            .unwrap();
        assert_eq!(state_value, StateValue::from(final_state_value.to_vec()));
        assert_eq!(
            identifiers2.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );
        assert_eq!(identifiers, identifiers2);

        /*
            layout = Struct {
                snap: vec![DerivedStringSnapshot]
            }
        */
        let storage_layout =
            create_struct_layout(create_vector_layout(create_derived_string_storage_layout()));
        let value = create_struct_value(
            Value::vector_unchecked(vec![
                create_derived_value("hello", 60),
                create_derived_value("ab", 55),
                create_derived_value("c", 50),
            ])
            .unwrap(),
        );
        let state_value = create_state_value(&value, &storage_layout);

        let layout = create_struct_layout(create_vector_layout(create_derived_string_layout()));
        let (patched_state_value, identifiers) = latest_view
            .replace_values_with_identifiers(state_value.clone(), &layout)
            .unwrap();
        assert_eq!(
            identifiers.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );
        assert_eq!(
            counter,
            RefCell::new(15),
            "The counter should have been updated to 15"
        );

        let patched_value = Value::struct_(Struct::pack(vec![Value::vector_unchecked(vec![
            DelayedFieldID::new_with_width(12, 60)
                .into_derived_string_struct()
                .unwrap(),
            DelayedFieldID::new_with_width(13, 55)
                .into_derived_string_struct()
                .unwrap(),
            DelayedFieldID::new_with_width(14, 50)
                .into_derived_string_struct()
                .unwrap(),
        ])
        .unwrap()]));
        assert_eq!(
            patched_state_value,
            create_state_value(&patched_value, &storage_layout),
        );
        let (final_state_value, identifiers2) = latest_view
            .replace_identifiers_with_values(patched_state_value.bytes(), &layout)
            .unwrap();
        assert_eq!(state_value, StateValue::from(final_state_value.to_vec()));
        assert_eq!(
            identifiers2.len(),
            3,
            "Three identifiers should have been replaced in this case"
        );
        assert_eq!(identifiers, identifiers2);
    }

    struct Holder {
        unsync_map: UnsyncMap<KeyType<u32>, u32, ValueType, DelayedFieldID>,
        counter: RefCell<u32>,
        base_view: MockStateView<KeyType<u32>>,
        empty_global_module_cache:
            GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>,
        runtime_environment: RuntimeEnvironment,
        skip_module_validation: AtomicBool,
    }

    impl Holder {
        fn new(data: HashMap<KeyType<u32>, StateValue>, start_counter: u32) -> Self {
            let unsync_map = UnsyncMap::new();
            let counter = RefCell::new(start_counter);
            let base_view = MockStateView::new(data);
            let runtime_environment = RuntimeEnvironment::new(vec![]);
            let skip_module_validation = AtomicBool::new(true);

            Self {
                unsync_map,
                counter,
                base_view,
                empty_global_module_cache: GlobalModuleCache::empty(),
                runtime_environment,
                skip_module_validation,
            }
        }
    }

    fn create_sequential_latest_view<'a>(
        h: &'a Holder,
    ) -> LatestView<'a, TestTransactionType, MockStateView<KeyType<u32>>> {
        let sequential_state: SequentialState<'a, TestTransactionType> =
            SequentialState::new(&h.unsync_map, *h.counter.borrow(), &h.counter);

        LatestView::<'a, TestTransactionType, MockStateView<KeyType<u32>>>::new(
            &h.base_view,
            &h.empty_global_module_cache,
            &h.runtime_environment,
            ViewState::Unsync(sequential_state),
            1,
        )
    }

    struct ComparisonHolder {
        start_counter: u32,
        holder: Holder,
        counter: AtomicU32,
        base_view: MockStateView<KeyType<u32>>,
        runtime_environment: RuntimeEnvironment,
        versioned_map: MVHashMap<KeyType<u32>, u32, ValueType, DelayedFieldID>,
        scheduler: Scheduler,
    }

    impl ComparisonHolder {
        fn new(data: HashMap<KeyType<u32>, StateValue>, start_counter: u32) -> Self {
            let holder = Holder::new(data.clone(), start_counter);
            let counter = AtomicU32::new(start_counter);
            let base_view = MockStateView::new(data);
            let versioned_map = MVHashMap::new();
            let scheduler = Scheduler::new(30);
            let runtime_environment = RuntimeEnvironment::new(vec![]);

            Self {
                start_counter,
                holder,
                counter,
                base_view,
                runtime_environment,
                versioned_map,
                scheduler,
            }
        }

        fn new_view(&self) -> ViewsComparison<'_> {
            let latest_view_seq = create_sequential_latest_view(&self.holder);
            let latest_view_par =
                LatestView::<TestTransactionType, MockStateView<KeyType<u32>>>::new(
                    &self.base_view,
                    &self.holder.empty_global_module_cache,
                    &self.runtime_environment,
                    ViewState::Sync(ParallelState::new(
                        &self.versioned_map,
                        SchedulerWrapper::V1(&self.scheduler, &self.holder.skip_module_validation),
                        self.start_counter,
                        &self.counter,
                        0,
                    )),
                    1,
                );

            ViewsComparison {
                latest_view_seq,
                latest_view_par,
            }
        }
    }

    struct ViewsComparison<'a> {
        latest_view_seq: LatestView<'a, TestTransactionType, MockStateView<KeyType<u32>>>,
        latest_view_par: LatestView<'a, TestTransactionType, MockStateView<KeyType<u32>>>,
    }

    impl ViewsComparison<'_> {
        fn assert_res_eq<T, E>(&self, res_seq: Result<T, E>, res_par: Result<T, E>) -> Result<T, E>
        where
            T: std::fmt::Debug + PartialEq,
            E: std::fmt::Debug,
        {
            assert_eq!(res_seq.is_ok(), res_par.is_ok());
            if let Ok(res_seq) = res_seq {
                assert_ok_eq!(&res_par, &res_seq);
            }

            assert_eq!(
                self.latest_view_par.get_read_summary(),
                self.latest_view_seq.get_read_summary()
            );

            res_par
        }

        fn get_resource_state_value(
            &self,
            state_key: &KeyType<u32>,
            maybe_layout: Option<&MoveTypeLayout>,
        ) -> PartialVMResult<Option<StateValue>> {
            let seq = self
                .latest_view_seq
                .get_resource_state_value(state_key, maybe_layout);
            let par = self
                .latest_view_par
                .get_resource_state_value(state_key, maybe_layout);

            self.assert_res_eq(seq, par)
        }

        fn resource_exists(&self, state_key: &KeyType<u32>) -> PartialVMResult<bool> {
            let seq = self.latest_view_seq.resource_exists(state_key);
            let par = self.latest_view_par.resource_exists(state_key);

            self.assert_res_eq(seq, par)
        }

        fn get_resource_state_value_metadata(
            &self,
            state_key: &KeyType<u32>,
        ) -> PartialVMResult<Option<StateValueMetadata>> {
            let seq = self
                .latest_view_seq
                .get_resource_state_value_metadata(state_key);
            let par = self
                .latest_view_par
                .get_resource_state_value_metadata(state_key);

            self.assert_res_eq(seq, par)
        }

        fn get_reads_needing_exchange(
            &self,
            delayed_write_set_ids: &HashSet<DelayedFieldID>,
            skip: &HashSet<KeyType<u32>>,
        ) -> Result<
            BTreeMap<KeyType<u32>, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>,
            PanicError,
        > {
            let seq = self
                .latest_view_seq
                .get_reads_needing_exchange(delayed_write_set_ids, skip);
            let par = self
                .latest_view_par
                .get_reads_needing_exchange(delayed_write_set_ids, skip);

            self.assert_res_eq(
                seq.as_ref().map(|m| {
                    m.iter()
                        .map(|(k, (metadata, size, layout))| (*k, (metadata, size, layout.clone())))
                        .collect::<BTreeMap<_, _>>()
                }),
                par.as_ref().map(|m| {
                    m.iter()
                        .map(|(k, (metadata, size, layout))| (*k, (metadata, size, layout.clone())))
                        .collect::<BTreeMap<_, _>>()
                }),
            )
            .unwrap();
            par
        }

        fn get_delayed_field_value(
            &self,
            id: &DelayedFieldID,
        ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
            let seq = self.latest_view_seq.get_delayed_field_value(id);
            let par = self.latest_view_par.get_delayed_field_value(id);

            self.assert_res_eq(seq, par)
        }
    }

    #[test]
    fn test_missing_same() {
        let holder = ComparisonHolder::new(HashMap::new(), 1000);
        let views = holder.new_view();

        assert_ok_eq!(
            views.get_resource_state_value(&KeyType::<u32>(1), None),
            None
        );

        assert_ok_eq!(views.resource_exists(&KeyType::<u32>(1)), false,);

        assert_ok_eq!(
            views.get_resource_state_value_metadata(&KeyType::<u32>(1)),
            None,
        );
    }

    #[test]
    fn test_non_value_reads_not_recorded() {
        let state_value = create_state_value(&Value::u64(12321), &MoveTypeLayout::U64);
        let data = HashMap::from([(KeyType::<u32>(1), state_value.clone())]);

        let holder = ComparisonHolder::new(data, 1000);
        let views = holder.new_view();

        assert_ok_eq!(views.resource_exists(&KeyType::<u32>(1)), true);
        assert!(views
            .get_resource_state_value_metadata(&KeyType::<u32>(1))
            .unwrap()
            .is_some(),);

        assert_eq!(views.latest_view_par.get_read_summary(), HashSet::new());
        assert_eq!(views.latest_view_seq.get_read_summary(), HashSet::new());
    }

    fn assert_fetch_eq<V: TransactionWrite>(
        fetched: Option<ValueWithLayout<V>>,
        expected_maybe_write: Option<V>,
        expected_maybe_layout: Option<MoveTypeLayout>,
    ) {
        match fetched {
            Some(ValueWithLayout::Exchanged(write, layout)) => {
                let expected_write = expected_maybe_write.unwrap();
                assert_eq!(write.write_op_kind(), expected_write.write_op_kind());
                assert_eq!(write.bytes(), expected_write.bytes());
                assert_eq!(write.as_state_value(), expected_write.as_state_value());
                assert_eq!(
                    layout.as_ref().map(|v| v.as_ref()),
                    expected_maybe_layout.as_ref()
                );
            },
            Some(ValueWithLayout::RawFromStorage(_)) => panic!("Unexpected RawFromStorage"),
            None => {
                assert_none!(expected_maybe_write);
                assert_none!(expected_maybe_layout);
            },
        }
    }

    #[test]
    fn test_regular_read_operations() {
        let state_value = create_state_value(&Value::u64(12321), &MoveTypeLayout::U64);
        let data = HashMap::from([(KeyType::<u32>(1), state_value.clone())]);

        let holder = ComparisonHolder::new(data, 1000);
        let views = holder.new_view();

        assert_ok_eq!(
            views.get_resource_state_value(&KeyType::<u32>(1), None),
            Some(state_value.clone())
        );

        assert_fetch_eq(
            holder.holder.unsync_map.fetch_data(&KeyType::<u32>(1)),
            Some(TransactionWrite::from_state_value(Some(state_value))),
            None,
        );
    }

    #[test_case(Some(true))]
    #[test_case(Some(false))]
    #[test_case(None)]
    fn test_aggregator_read_operations(check_metadata: Option<bool>) {
        let storage_layout =
            create_struct_layout(create_aggregator_storage_layout(MoveTypeLayout::U64));
        let value = create_struct_value(create_aggregator_value_u64(25, 30));
        let state_value = create_state_value(&value, &storage_layout);
        let data = HashMap::from([(KeyType::<u32>(1), state_value.clone())]);

        let start_counter = 1000;
        let id = DelayedFieldID::new_with_width(start_counter, 8);

        let holder = ComparisonHolder::new(data, start_counter);
        let views = holder.new_view();

        let patched_value = create_struct_value(create_aggregator_value_u64(id.as_u64(), 30));
        let patched_state_value = create_state_value(&patched_value, &storage_layout);

        match check_metadata {
            Some(true) => {
                views
                    .get_resource_state_value_metadata(&KeyType::<u32>(1))
                    .unwrap();
            },
            Some(false) => {
                assert_ok_eq!(views.resource_exists(&KeyType::<u32>(1)), true,);
            },
            None => {},
        };

        let layout = create_struct_layout(create_aggregator_layout_u64());
        assert_ok_eq!(
            views.get_resource_state_value(&KeyType::<u32>(1), Some(&layout)),
            Some(patched_state_value.clone())
        );
        assert!(views
            .get_reads_needing_exchange(&HashSet::from([id]), &HashSet::new())
            .unwrap()
            .contains_key(&KeyType::<u32>(1)));
        assert_fetch_eq(
            holder.holder.unsync_map.fetch_data(&KeyType::<u32>(1)),
            Some(TransactionWrite::from_state_value(Some(
                patched_state_value,
            ))),
            Some(layout),
        );
    }

    #[test]
    fn test_read_operations() {
        let state_value_3 = create_state_value(&Value::u64(12321), &MoveTypeLayout::U64);
        let mut data = HashMap::new();
        data.insert(KeyType::<u32>(3), state_value_3.clone());
        let storage_layout =
            create_struct_layout(create_aggregator_storage_layout(MoveTypeLayout::U64));
        let value = create_struct_value(create_aggregator_value_u64(25, 30));
        let state_value_4 = create_state_value(&value, &storage_layout);
        data.insert(KeyType::<u32>(4), state_value_4);

        let start_counter = 1000;
        let id = DelayedFieldID::new_with_width(start_counter, 8);
        let holder = ComparisonHolder::new(data, start_counter);
        let views = holder.new_view();

        assert_eq!(
            views
                .get_resource_state_value(&KeyType::<u32>(1), None)
                .unwrap(),
            None
        );
        let layout = create_struct_layout(create_aggregator_layout_u64());
        assert_eq!(
            views
                .get_resource_state_value(&KeyType::<u32>(2), Some(&layout))
                .unwrap(),
            None
        );
        assert_eq!(
            views
                .get_resource_state_value(&KeyType::<u32>(3), None)
                .unwrap(),
            Some(state_value_3.clone())
        );

        // TODO[agg_v2](test)：这里会打印
        // Ok(Versioned(Err(StorageVersion), ValueType { bytes: Some(b"!0\0\0\0\0\0\0"), metadata: None }, None))
        // 需要确认 `Err(StorageVersion)` 是否符合预期。
        println!(
            "data: {:?}",
            holder
                .versioned_map
                .data()
                .fetch_data_no_record(&KeyType::<u32>(3), 1)
        );

        let patched_value = create_struct_value(create_aggregator_value_u64(id.as_u64(), 30));
        let state_value_4 = create_state_value(&patched_value, &storage_layout);
        assert_eq!(
            views
                .get_resource_state_value(&KeyType::<u32>(4), Some(&layout))
                .unwrap(),
            Some(state_value_4.clone())
        );

        // 抛出异常时读摘要不会被使用，因此不要求顺序/并行摘要完全匹配。
        // assert_err_eq!(
        //     views.get_delayed_field_value(&DelayedFieldID::new_for_test_for_u64(1005)),
        //     PanicOr::Or(DelayedFieldsSpeculativeError::NotFound(DelayedFieldID::new_for_test_for_u64(1005))),
        // );

        assert_ok_eq!(
            views.get_delayed_field_value(&id),
            DelayedFieldValue::Aggregator(25),
        );

        let captured_reads = views.latest_view_par.take_parallel_reads();
        assert!(captured_reads.validate_data_reads(holder.versioned_map.data(), 1));
        // TODO(aggr_v2)：确认该测试用例的期望语义。
        let _read_set_with_delayed_fields = captured_reads.get_read_values_with_delayed_fields(
            &views.latest_view_par,
            &HashSet::new(),
            &HashSet::new(),
        );

        // TODO[agg_v2](test)：这里会打印以下读集：
        // read: (KeyType(4, false), Versioned(Err(StorageVersion), Some(Struct(Runtime([Struct(Runtime([Tagged(IdentifierMapping(Aggregator), U64), U64]))])))))
        // read: (KeyType(2, false), Versioned(Err(StorageVersion), Some(Struct(Runtime([Struct(Runtime([Tagged(IdentifierMapping(Aggregator), U64), U64]))])))))
        // for read in read_set_with_delayed_fields {
        //     println!("read: {:?}", read);
        // }

        // TODO[agg_v2](test)：该断言当前失败。
        // let data_read = DataRead::Versioned(Ok((1,0)), Arc::new(TransactionWrite::from_state_value(Some(state_value_4))), Some(Arc::new(layout)));
        // assert!(read_set_with_delayed_fields.any(|x| x == (&KeyType::<u32>(4), &data_read)));
    }
}
