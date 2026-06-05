// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    abstract_write_op::{
        AbstractResourceWriteOp, GroupWrite, InPlaceDelayedFieldChangeOp,
        ResourceGroupInPlaceDelayedFieldChangeOp, WriteWithDelayedFieldsOp,
    },
    module_and_script_storage::module_storage::AptosModuleStorage,
    module_write_set::{ModuleWrite, ModuleWriteSet},
    resolver::ExecutorView,
};
use aptos_aggregator::{
    delayed_change::DelayedChange,
    delta_change_set::{serialize, DeltaOp},
    resolver::AggregatorV1Resolver,
};
use aptos_types::{
    contract_event::ContractEvent,
    error::{code_invariant_error, PanicError},
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValueMetadata,
    },
    transaction::ChangeSet as StorageChangeSet,
    write_set::{TransactionWrite, WriteOp, WriteOpSize, WriteSetMut},
};
use move_binary_format::errors::{Location, PartialVMError, PartialVMResult, VMResult};
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::IdentStr,
    language_storage::{ModuleId, CORE_CODE_ADDRESS},
    value::MoveTypeLayout,
    vm_status::StatusCode,
};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use rand::Rng;
use std::{
    collections::{
        btree_map::Entry::{Occupied, Vacant},
        BTreeMap,
    },
    hash::Hash,
};
use triomphe::Arc as TriompheArc;

/// 对两个输入 type layout 做抽样一致性检查。
///
/// layout 比较是递归操作，成本较高；该函数只在调用方已经确信 layout 应该一致时使用，
/// 用低频抽样捕捉 VM 内部不变量被破坏的情况。
pub fn randomly_check_layout_matches(
    layout_1: Option<&MoveTypeLayout>,
    layout_2: Option<&MoveTypeLayout>,
) -> Result<(), PanicError> {
    if layout_1.is_some() != layout_2.is_some() {
        return Err(code_invariant_error(format!(
            "Layouts don't match when they are expected to: {:?} and {:?}",
            layout_1, layout_2
        )));
    }
    if layout_1.is_some() {
        // 两个 layout 是否相等需要递归比较，代价较高。这里的调用点已经知道它们应该匹配，
        // 因此只抽样校验，用于发现不应该发生的 VM invariant 破坏。
        let mut rng = rand::thread_rng();
        let random_number: u32 = rng.gen_range(0, 100);
        if random_number == 1 && layout_1 != layout_2 {
            return Err(code_invariant_error(format!(
                "Layouts don't match when they are expected to: {:?} and {:?}",
                layout_1, layout_2
            )));
        }
    }
    Ok(())
}

/// VM 产生的内部 change set。
///
/// **WARNING**: 与 `VMOutput` 一样，该类型只用于 VM/executor 内部。它按资源写入、events、
/// delayed field changes 和 Aggregator V1 changes 分开保存，以便并行执行、冲突检测和延迟物化。
/// storage 后端应使用 `aptos_types::transaction::ChangeSet`，因为那一层要求所有写入已经是
/// concrete 且顺序冻结的 `WriteSet`。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct VMChangeSet {
    resource_write_set: BTreeMap<StateKey, AbstractResourceWriteOp>,
    events: Vec<(ContractEvent, Option<MoveTypeLayout>)>,

    // delayed field changes 与普通 writes 分离保存，以降低并行执行冲突；构造最终
    // transaction output 时再物化回资源或 events。
    delayed_field_change_set: BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>,

    // TODO[agg_v1](cleanup) 废弃 aggregator_v1 相关字段。
    aggregator_v1_write_set: BTreeMap<StateKey, WriteOp>,
    aggregator_v1_delta_set: BTreeMap<StateKey, DeltaOp>,
}

macro_rules! squash_writes_pair {
    ($write_entry:ident, $additional_write:ident) => {
        // creation 后接 deletion 会被 squash 成 no-op，此时需要把旧 write op 从 write set 中移除。
        let noop = !WriteOp::squash($write_entry.get_mut(), $additional_write).map_err(|e| {
            PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                .with_message(format!("Error while squashing two write ops: {}.", e))
        })?;
        if noop {
            $write_entry.remove();
        }
    };
}

impl VMChangeSet {
    pub fn empty() -> Self {
        Self {
            resource_write_set: BTreeMap::new(),
            events: vec![],
            delayed_field_change_set: BTreeMap::new(),
            aggregator_v1_write_set: BTreeMap::new(),
            aggregator_v1_delta_set: BTreeMap::new(),
        }
    }

    pub fn new(
        resource_write_set: BTreeMap<StateKey, AbstractResourceWriteOp>,
        events: Vec<(ContractEvent, Option<MoveTypeLayout>)>,
        delayed_field_change_set: BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>,
        aggregator_v1_write_set: BTreeMap<StateKey, WriteOp>,
        aggregator_v1_delta_set: BTreeMap<StateKey, DeltaOp>,
    ) -> Self {
        Self {
            resource_write_set,
            events,
            delayed_field_change_set,
            aggregator_v1_write_set,
            aggregator_v1_delta_set,
        }
    }

    // TODO[agg_v2](cleanup) 评估是否能删除该构造器，统一使用 `new`。
    pub fn new_expanded(
        resource_write_set: BTreeMap<StateKey, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
        resource_group_write_set: BTreeMap<StateKey, GroupWrite>,
        aggregator_v1_write_set: BTreeMap<StateKey, WriteOp>,
        aggregator_v1_delta_set: BTreeMap<StateKey, DeltaOp>,
        delayed_field_change_set: BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>,
        reads_needing_delayed_field_exchange: BTreeMap<
            StateKey,
            (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>),
        >,
        group_reads_needing_delayed_field_exchange: BTreeMap<StateKey, (StateValueMetadata, u64)>,
        events: Vec<(ContractEvent, Option<MoveTypeLayout>)>,
    ) -> PartialVMResult<Self> {
        Ok(Self::new(
            resource_write_set
                .into_iter()
                .map::<PartialVMResult<_>, _>(|(k, (w, l))| {
                    Ok((
                        k,
                        AbstractResourceWriteOp::from_resource_write_with_maybe_layout(w, l),
                    ))
                })
                .chain(
                    resource_group_write_set
                        .into_iter()
                        .map(|(k, w)| Ok((k, AbstractResourceWriteOp::WriteResourceGroup(w)))),
                )
                .chain(reads_needing_delayed_field_exchange.into_iter().map(
                    |(k, (metadata, size, layout))| {
                        Ok((
                            k,
                            AbstractResourceWriteOp::InPlaceDelayedFieldChange(
                                InPlaceDelayedFieldChangeOp {
                                    layout,
                                    materialized_size: size,
                                    metadata,
                                },
                            ),
                        ))
                    },
                ))
                .chain(group_reads_needing_delayed_field_exchange.into_iter().map(
                    |(k, (metadata, materialized_size))| {
                        Ok((
                            k,
                            AbstractResourceWriteOp::ResourceGroupInPlaceDelayedFieldChange(
                                ResourceGroupInPlaceDelayedFieldChangeOp {
                                    metadata,
                                    materialized_size,
                                },
                            ),
                        ))
                    },
                ))
                .try_fold::<_, _, PartialVMResult<BTreeMap<_, _>>>(
                    BTreeMap::new(),
                    |mut acc, element| {
                        let (key, value) = element?;
                        if acc.insert(key, value).is_some() {
                            Err(PartialVMError::new(
                                StatusCode::DELAYED_FIELD_OR_BLOCKSTM_CODE_INVARIANT_ERROR,
                            )
                            .with_message(
                                "Found duplicate key across resource change sets.".to_string(),
                            ))
                        } else {
                            Ok(acc)
                        }
                    },
                )?,
            events,
            delayed_field_change_set,
            aggregator_v1_write_set,
            aggregator_v1_delta_set,
        ))
    }

    /// 将 VM 内部 change set 转换成 fully serialized 的 storage 表示。
    ///
    /// 转换会在以下情况下失败：
    /// - Aggregator V1 deltas 尚未物化；
    /// - delayed field changes 尚未 patch 回资源/events；
    /// - resource group 写入仍保持拆分或抽象形式，尚未组合成 concrete resource write。
    ///
    /// 调用方可以额外传入本交易发布的 module writes；它们会与资源写入和 aggregator writes 一起
    /// 冻结为 storage 层的 `WriteSet`。
    pub fn try_combine_into_storage_change_set(
        self,
        module_write_set: ModuleWriteSet,
    ) -> Result<StorageChangeSet, PanicError> {
        // 只有当 dynamic_change_set_optimizations 没有留下待处理输出时，才能在这里直接转换为
        // `TransactionOutput` 使用的 storage change set。若 delayed field 或 resource group 已经
        // 产出抽象写入，则必须在知道并行执行上下文和验证结果的 BlockExecutor 中完成组合/物化。
        let Self {
            resource_write_set,
            aggregator_v1_write_set,
            aggregator_v1_delta_set,
            delayed_field_change_set,
            events,
        } = self;

        if !aggregator_v1_delta_set.is_empty() {
            return Err(code_invariant_error(
                "Cannot convert from VMChangeSet with non-materialized Aggregator V1 deltas to ChangeSet.",
            ));
        }
        if !delayed_field_change_set.is_empty() {
            return Err(code_invariant_error(
                "Cannot convert from VMChangeSet with non-materialized Delayed Field changes to ChangeSet.",
            ));
        }

        let mut write_set_mut = WriteSetMut::default();
        write_set_mut.extend(
            resource_write_set
                .into_iter()
                .map(|(k, v)| {
                    Ok((
                        k,
                        v.try_into_concrete_write().ok_or_else(|| {
                            code_invariant_error(
                                "Cannot convert from VMChangeSet with non-materialized write set",
                            )
                        })?,
                    ))
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        write_set_mut.extend(module_write_set.into_write_ops());
        write_set_mut.extend(aggregator_v1_write_set);

        let events = events.into_iter().map(|(e, _)| e).collect();
        let write_set = write_set_mut
            .freeze()
            .expect("Freezing a WriteSet does not fail.");
        Ok(StorageChangeSet::new(write_set, events))
    }

    pub fn concrete_write_set_iter(&self) -> impl Iterator<Item = (&StateKey, Option<&WriteOp>)> {
        self.resource_write_set()
            .iter()
            .map(|(k, v)| (k, v.try_as_concrete_write()))
            .chain(
                self.aggregator_v1_write_set()
                    .iter()
                    .map(|(k, v)| (k, Some(v))),
            )
    }

    pub fn resource_write_set(&self) -> &BTreeMap<StateKey, AbstractResourceWriteOp> {
        &self.resource_write_set
    }

    // 仅供 `into_transaction_output_with_materialized_writes` 使用：executor 已经完成 delta 物化，
    // 这里把结果并入 aggregator write set。
    pub(crate) fn extend_aggregator_v1_write_set(
        &mut self,
        additional_aggregator_writes: impl Iterator<Item = (StateKey, WriteOp)>,
    ) {
        self.aggregator_v1_write_set
            .extend(additional_aggregator_writes)
    }

    // 仅供 `into_transaction_output_with_materialized_writes` 使用：executor 提供 delayed field
    // 物化后的 concrete resource writes，且大小必须与 VM 先前记录的 materialized size 一致。
    pub(crate) fn extend_resource_write_set(
        &mut self,
        materialized_resource_writes: impl Iterator<Item = (StateKey, WriteOp)>,
    ) -> Result<(), PanicError> {
        for (key, new_write) in materialized_resource_writes {
            let abstract_write = self.resource_write_set.get_mut(&key).ok_or_else(|| {
                code_invariant_error(format!(
                    "Cannot patch a resource which does not exist, for: {:?}.",
                    key
                ))
            })?;

            if let AbstractResourceWriteOp::Write(w) = &abstract_write {
                return Err(code_invariant_error(format!(
                    "Trying to patch the value that is already materialized: {:?}: {:?} into {:?}.",
                    key, w, new_write
                )));
            }

            let new_length = new_write.write_op_size().write_len();
            let old_length = abstract_write.materialized_size().write_len();
            if new_length != old_length {
                return Err(code_invariant_error(format!(
                    "Trying to patch the value that changed size during materialization: {:?}: {:?} into {:?}. \nValues {:?} into {:?}.", key, old_length, new_length, abstract_write, new_write,
                )));
            }

            *abstract_write = AbstractResourceWriteOp::Write(new_write);
        }
        Ok(())
    }

    /// 用物化后的 events 替换原 events。
    ///
    /// 输入顺序由 caller 保证与 Move session 产生的事件顺序一致；这里会丢弃 layout，因为 storage
    /// 事件只需要 concrete `ContractEvent`。
    pub(crate) fn set_events(&mut self, materialized_events: impl Iterator<Item = ContractEvent>) {
        self.events = materialized_events
            .map(|event| (event, None))
            .collect::<Vec<_>>();
    }

    pub(crate) fn drain_delayed_field_change_set(
        &mut self,
    ) -> BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>> {
        std::mem::take(&mut self.delayed_field_change_set)
    }

    pub(crate) fn drain_aggregator_v1_delta_set(&mut self) -> BTreeMap<StateKey, DeltaOp> {
        std::mem::take(&mut self.aggregator_v1_delta_set)
    }

    pub fn aggregator_v1_write_set(&self) -> &BTreeMap<StateKey, WriteOp> {
        &self.aggregator_v1_write_set
    }

    pub fn aggregator_v1_delta_set(&self) -> &BTreeMap<StateKey, DeltaOp> {
        &self.aggregator_v1_delta_set
    }

    pub fn delayed_field_change_set(
        &self,
    ) -> &BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>> {
        &self.delayed_field_change_set
    }

    pub fn events(&self) -> &[(ContractEvent, Option<MoveTypeLayout>)] {
        &self.events
    }

    /// 物化当前 change set 中的 Aggregator V1 deltas。
    ///
    /// 所有 delta 会通过 resolver 读取当前精确值并转换成 writes，然后并入现有 aggregator writes。
    /// Aggregator V2/delayed field change set 不在这里处理。
    pub fn try_materialize_aggregator_v1_delta_set(
        &mut self,
        resolver: &impl AggregatorV1Resolver,
    ) -> VMResult<()> {
        let into_write =
            |(state_key, delta): (StateKey, DeltaOp)| -> VMResult<(StateKey, WriteOp)> {
                // 交易提交前必须得到 aggregator 的真实值，因此 materialization 使用 resolver 的精确读取路径。
                let write = resolver
                    .try_convert_aggregator_v1_delta_into_write_op(&state_key, &delta)
                    .map_err(|e| {
                        // Aggregator V1 错误需要设置 abort location，才能构造出兼容 Move 层语义的 `VMStatus`。
                        const AGGREGATOR_V1_ADDRESS: AccountAddress = CORE_CODE_ADDRESS;
                        const AGGREGATOR_V1_MODULE_NAME: &IdentStr = ident_str!("aggregator");
                        e.finish(Location::Module(ModuleId::new(
                            AGGREGATOR_V1_ADDRESS,
                            AGGREGATOR_V1_MODULE_NAME.into(),
                        )))
                    })?;
                Ok((state_key, write))
            };

        let aggregator_v1_delta_set = std::mem::take(&mut self.aggregator_v1_delta_set);
        let materialized_aggregator_delta_set = aggregator_v1_delta_set
            .into_iter()
            .map(into_write)
            .collect::<VMResult<BTreeMap<StateKey, WriteOp>>>()?;
        self.aggregator_v1_write_set
            .extend(materialized_aggregator_delta_set);
        Ok(())
    }

    fn squash_additional_aggregator_v1_changes(
        aggregator_v1_write_set: &mut BTreeMap<StateKey, WriteOp>,
        aggregator_v1_delta_set: &mut BTreeMap<StateKey, DeltaOp>,
        additional_aggregator_v1_write_set: BTreeMap<StateKey, WriteOp>,
        additional_aggregator_v1_delta_set: BTreeMap<StateKey, DeltaOp>,
    ) -> PartialVMResult<()> {
        // 先合并 deltas。delta 的顺序有语义，必须按已有 change set 后追加 incoming change set 的顺序合并。
        for (state_key, additional_delta_op) in additional_aggregator_v1_delta_set {
            if let Some(write_op) = aggregator_v1_write_set.get_mut(&state_key) {
                // delta 跟在已有 write op 之后：直接把 delta 应用到该 write 的字节值上。
                match write_op.bytes() {
                    Some(bytes) => {
                        // 在 creation 或 modification 的基础值上应用 delta。
                        // TODO[agg_v1](cleanup): aggregator change sets 携带非序列化信息后，
                        // 这里将不再需要反序列化基础值。
                        let base: u128 = bcs::from_bytes(bytes)
                            .expect("Deserializing into an aggregator value always succeeds");
                        let value = additional_delta_op
                            .apply_to(base)
                            .map_err(PartialVMError::from)?;
                        write_op.set_bytes(serialize(&value).into())
                    },
                    None => {
                        // 对已删除条目应用 delta 不应发生；返回 VM invariant error，避免在执行路径中 panic。
                        return Err(PartialVMError::new(
                            StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                        )
                        .with_message(
                            "Cannot squash delta which was already deleted.".to_string(),
                        ));
                    },
                }
            } else {
                // 否则这是该 state key 的新 delta，或者是已有 delta 的后续 delta。
                match aggregator_v1_delta_set.entry(state_key) {
                    Occupied(entry) => {
                        // 将新 delta 合并到已有 delta 后面，保留严格顺序。
                        entry
                            .into_mut()
                            .merge_with_next_delta(additional_delta_op)
                            .map_err(PartialVMError::from)?;
                    },
                    Vacant(entry) => {
                        // 首次看到该 state key 的 delta，直接记录。
                        entry.insert(additional_delta_op);
                    },
                }
            }
        }

        // 再合并 write ops。新的 write 可以覆盖同 key 上尚未物化的 delta。
        for (state_key, additional_write_op) in additional_aggregator_v1_write_set {
            match aggregator_v1_write_set.entry(state_key) {
                Occupied(mut entry) => {
                    squash_writes_pair!(entry, additional_write_op);
                },
                Vacant(entry) => {
                    // 这是新的 write op；它会覆盖同 key 上累积的 delta，因此需要先移除该 delta。
                    let removed_delta = aggregator_v1_delta_set.remove(entry.key());

                    // delta 表示已有值上的修改，因此不能在其后再出现 creation。
                    if removed_delta.is_some() && additional_write_op.is_creation() {
                        return Err(PartialVMError::new(
                            StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                        )
                        .with_message(
                            "Cannot create a resource after modification with a delta.".to_string(),
                        ));
                    }

                    entry.insert(additional_write_op);
                },
            }
        }

        Ok(())
    }

    fn squash_additional_delayed_field_changes(
        change_set: &mut BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>,
        additional_change_set: BTreeMap<DelayedFieldID, DelayedChange<DelayedFieldID>>,
    ) -> PartialVMResult<()> {
        let merged_changes = additional_change_set
            .into_iter()
            .map(|(id, additional_change)| {
                let prev_change =
                    if let Some(dependent_id) = additional_change.get_merge_dependent_id() {
                        if change_set.contains_key(&id) {
                            return (
                                id,
                                Err(code_invariant_error(format!(
                                "Aggregator change set contains both {:?} and its dependent {:?}",
                                id, dependent_id
                            ))
                                .into()),
                            );
                        }
                        change_set.get(&dependent_id)
                    } else {
                        change_set.get(&id)
                    };
                (
                    id,
                    DelayedChange::merge_two_changes(prev_change, &additional_change),
                )
            })
            .collect::<Vec<_>>();

        for (id, merged_change) in merged_changes.into_iter() {
            change_set.insert(id, merged_change.map_err(PartialVMError::from)?);
        }
        Ok(())
    }

    fn squash_additional_resource_write_ops<
        K: Hash + Eq + PartialEq + Ord + Clone + std::fmt::Debug,
    >(
        write_set: &mut BTreeMap<K, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
        additional_write_set: BTreeMap<K, (WriteOp, Option<TriompheArc<MoveTypeLayout>>)>,
    ) -> Result<(), PanicError> {
        for (key, additional_entry) in additional_write_set.into_iter() {
            match write_set.entry(key.clone()) {
                Occupied(mut entry) => {
                    // layout 匹配时，把已有 entry 和追加 entry squash 到同一个 write op。
                    let (additional_write_op, additional_type_layout) = additional_entry;
                    let (write_op, type_layout) = entry.get_mut();
                    randomly_check_layout_matches(
                        type_layout.as_deref(),
                        additional_type_layout.as_deref(),
                    )?;
                    let noop = !WriteOp::squash(write_op, additional_write_op).map_err(|e| {
                        code_invariant_error(format!("Error while squashing two write ops: {}.", e))
                    })?;
                    if noop {
                        entry.remove();
                    }
                },
                Vacant(entry) => {
                    entry.insert(additional_entry);
                },
            }
        }
        Ok(())
    }

    // 仅因测试需要暴露为 pub(crate)。
    pub(crate) fn squash_additional_resource_writes(
        write_set: &mut BTreeMap<StateKey, AbstractResourceWriteOp>,
        additional_write_set: BTreeMap<StateKey, AbstractResourceWriteOp>,
    ) -> Result<(), PanicError> {
        use AbstractResourceWriteOp::*;
        for (key, additional_entry) in additional_write_set.into_iter() {
            match write_set.entry(key.clone()) {
                Vacant(entry) => {
                    entry.insert(additional_entry);
                },
                Occupied(mut entry) => {
                    let (to_delete, to_overwrite) = match (entry.get_mut(), &additional_entry) {
                        (Write(write_op), Write(additional_write_op)) => {
                            let to_delete = !WriteOp::squash(write_op, additional_write_op.clone())
                                .map_err(|e| {
                                    code_invariant_error(format!(
                                        "Error while squashing two write ops: {}.",
                                        e
                                    ))
                                })?;
                            (to_delete, false)
                        },
                        (
                            WriteWithDelayedFields(WriteWithDelayedFieldsOp {
                                write_op,
                                layout,
                                materialized_size,
                            }),
                            WriteWithDelayedFields(WriteWithDelayedFieldsOp {
                                write_op: additional_write_op,
                                layout: additional_layout,
                                materialized_size: additional_materialized_size,
                            }),
                        ) => {
                            randomly_check_layout_matches(Some(layout), Some(additional_layout))?;
                            let to_delete = !WriteOp::squash(write_op, additional_write_op.clone())
                                .map_err(|e| {
                                    code_invariant_error(format!(
                                        "Error while squashing two write ops: {}.",
                                        e
                                    ))
                                })?;
                            *materialized_size = *additional_materialized_size;
                            (to_delete, false)
                        },
                        (
                            WriteResourceGroup(group),
                            WriteResourceGroup(GroupWrite {
                                metadata_op: additional_metadata_op,
                                inner_ops: additional_inner_ops,
                                maybe_group_op_size: additional_maybe_group_op_size,
                                prev_group_size: _, // 故意保留已有 group.prev_group_size。
                            }),
                        ) => {
                            // group metadata 的 creation 后接 deletion 会被 squash 成 no-op，此时移除旧
                            // `GroupWrite`，并丢弃成员级更新。
                            let to_delete = !WriteOp::squash(
                                &mut group.metadata_op,
                                additional_metadata_op.clone(),
                            )
                            .map_err(|e| {
                                code_invariant_error(format!(
                                    "Error while squashing two group write metadata ops: {}.",
                                    e
                                ))
                            })?;
                            if to_delete {
                                (true, false)
                            } else {
                                Self::squash_additional_resource_write_ops(
                                    &mut group.inner_ops,
                                    additional_inner_ops.clone(),
                                )?;

                                group.maybe_group_op_size = *additional_maybe_group_op_size;

                                //
                                // `prev_group_size` 必须保留第一次读取到的值，用于 storage pricing 和并行验证。
                                //

                                (false, false)
                            }
                        },
                        (
                            WriteWithDelayedFields(WriteWithDelayedFieldsOp {
                                materialized_size,
                                ..
                            }),
                            InPlaceDelayedFieldChange(InPlaceDelayedFieldChangeOp {
                                materialized_size: additional_materialized_size,
                                ..
                            }),
                        ) => {
                            // 只读 delayed field 不会改变资源大小；若大小不同，说明 patch/读集不变量已破坏。
                            if materialized_size != &Some(*additional_materialized_size) {
                                return Err(code_invariant_error(format!(
                                    "Trying to squash writes where read has different size: {:?}: {:?}",
                                    materialized_size,
                                    additional_materialized_size
                                )));
                            }
                            // 更新后的 read 应已经读到原 write，并包含继续物化所需的全部信息。
                            (false, false)
                        },
                        (
                            WriteResourceGroup(GroupWrite {
                                maybe_group_op_size: materialized_size,
                                ..
                            }),
                            ResourceGroupInPlaceDelayedFieldChange(
                                ResourceGroupInPlaceDelayedFieldChangeOp {
                                    materialized_size: additional_materialized_size,
                                    ..
                                },
                            ),
                        ) => {
                            // group 内 delayed field read 不改变 group 大小；大小变化属于 VM/executor invariant 破坏。
                            if materialized_size.map(|v| v.get())
                                != Some(*additional_materialized_size)
                            {
                                return Err(code_invariant_error(format!(
                                    "Trying to squash group writes where read has different size: {:?}: {:?}",
                                    materialized_size,
                                    additional_materialized_size
                                )));
                            }
                            // 更新后的 read 应已经读到原 group write，并包含继续物化所需的全部信息。
                            (false, false)
                        },
                        // 如果旧值只是 delayed field read，后续真实 write 覆盖该 read 记录。
                        (
                            InPlaceDelayedFieldChange(_),
                            WriteWithDelayedFields(_) | InPlaceDelayedFieldChange(_),
                        )
                        | (
                            ResourceGroupInPlaceDelayedFieldChange(_),
                            WriteResourceGroup(_) | ResourceGroupInPlaceDelayedFieldChange(_),
                        ) => (false, true),
                        (
                            Write(_),
                            WriteWithDelayedFields(_)
                            | WriteResourceGroup(_)
                            | InPlaceDelayedFieldChange(_)
                            | ResourceGroupInPlaceDelayedFieldChange(_),
                        )
                        | (
                            WriteWithDelayedFields(_),
                            Write(_)
                            | WriteResourceGroup(_)
                            | ResourceGroupInPlaceDelayedFieldChange(_),
                        )
                        | (
                            WriteResourceGroup(_),
                            Write(_) | WriteWithDelayedFields(_) | InPlaceDelayedFieldChange(_),
                        )
                        | (
                            InPlaceDelayedFieldChange(_),
                            Write(_)
                            | WriteResourceGroup(_)
                            | ResourceGroupInPlaceDelayedFieldChange(_),
                        )
                        | (
                            ResourceGroupInPlaceDelayedFieldChange(_),
                            Write(_) | WriteWithDelayedFields(_) | InPlaceDelayedFieldChange(_),
                        ) => {
                            return Err(code_invariant_error(format!(
                                "Trying to squash incompatible writes: {:?}: {:?} into {:?}.",
                                entry.key(),
                                entry.get(),
                                additional_entry
                            )));
                        },
                    };

                    if to_overwrite {
                        entry.insert(additional_entry);
                    } else if to_delete {
                        entry.remove();
                    }
                },
            }
        }
        Ok(())
    }

    pub fn squash_additional_change_set(
        &mut self,
        additional_change_set: Self,
    ) -> PartialVMResult<()> {
        let Self {
            resource_write_set: additional_resource_write_set,
            aggregator_v1_write_set: additional_aggregator_write_set,
            aggregator_v1_delta_set: additional_aggregator_delta_set,
            delayed_field_change_set: additional_delayed_field_change_set,
            events: additional_events,
        } = additional_change_set;

        Self::squash_additional_aggregator_v1_changes(
            &mut self.aggregator_v1_write_set,
            &mut self.aggregator_v1_delta_set,
            additional_aggregator_write_set,
            additional_aggregator_delta_set,
        )?;
        Self::squash_additional_resource_writes(
            &mut self.resource_write_set,
            additional_resource_write_set,
        )?;
        Self::squash_additional_delayed_field_changes(
            &mut self.delayed_field_change_set,
            additional_delayed_field_change_set,
        )?;
        self.events.extend(additional_events);
        Ok(())
    }

    pub fn has_creation(&self) -> bool {
        self.write_set_size_iter()
            .any(|(_key, op_size)| matches!(op_size, WriteOpSize::Creation { .. }))
    }
}

/// 从 storage 表示构造 VM 内部 change set。
///
/// **WARNING**: 该函数假定 dynamic change set optimizations 已关闭。生成的 write set 应直接应用到
/// storage；在 delayed field/resource group 优化开启的上下文中，无法从这种 storage 输入恢复出正确的
/// 细粒度 reads。
///
/// 这里提到的两个优化都用于降低交易间冲突：
/// - 交换 delayed fields，把物化推迟到执行末端；
/// - 拆开 resource groups，把 group 内每个资源单独处理。
///
/// **WARNING**: 复杂度为 O(#write_ops)，因为需要遍历 blobs 并拆分成 resources 或 modules。
/// 该路径只用于支持带 write-set payload 的交易。
///
/// 注意：该函数不会拆分 resource group 内的逐项更新。
pub fn create_vm_change_set_with_module_write_set_when_delayed_field_optimization_disabled(
    change_set: StorageChangeSet,
) -> (VMChangeSet, ModuleWriteSet) {
    let (write_set, events) = change_set.into_inner();

    // storage 表示回灌时不应包含单独的 aggregator writes；这里把写入按 StateKey 类型重新分到
    // resource write set 和 module write set。
    let mut resource_write_set = BTreeMap::new();
    let mut module_write_ops = BTreeMap::new();

    for (state_key, write_op) in write_set.expect_into_write_op_iter() {
        if let StateKeyInner::AccessPath(ap) = state_key.inner() {
            if let Some(module_id) = ap.try_get_module_id() {
                module_write_ops.insert(state_key, ModuleWrite::new(module_id, write_op));
                continue;
            }
        }

        // TODO[agg_v1](fix) 其他写入在这里都应是 resource，但第一版 aggregator 以 table item 实现。
        // 将 MVHashMap 拆成 data 和 aggregators 后应重新审视这个分类。

        // 当前不在 `is_delayed_field_optimization_capable` 上下文，layout 可以设为 `None`。
        resource_write_set.insert(state_key, AbstractResourceWriteOp::Write(write_op));
    }

    // 当前不在 `is_delayed_field_optimization_capable` 上下文，event layout 可以设为 `None`。
    let events = events.into_iter().map(|event| (event, None)).collect();
    let change_set = VMChangeSet::new(
        resource_write_set,
        events,
        BTreeMap::new(),
        BTreeMap::new(),
        BTreeMap::new(),
    );

    let module_write_set = ModuleWriteSet::new(module_write_ops);
    (change_set, module_write_set)
}

pub struct WriteOpInfo<'a> {
    pub key: &'a StateKey,
    pub op_size: WriteOpSize,
    pub prev_size: u64,
    pub metadata_mut: &'a mut StateValueMetadata,
}

/// change set 表示需要提供的核心能力。
///
/// storage pricing 和执行输出校验只依赖这些能力：统计 write op 数量、按顺序遍历 write size，
/// 遍历 events，并在计费阶段拿到每个 write 的历史大小和可变 metadata。
pub trait ChangeSetInterface {
    fn num_write_ops(&self) -> usize;

    fn write_set_size_iter(&self) -> impl Iterator<Item = (&StateKey, WriteOpSize)>;

    fn events_iter(&self) -> impl Iterator<Item = &ContractEvent>;

    fn write_op_info_iter_mut<'a>(
        &'a mut self,
        executor_view: &'a dyn ExecutorView,
        module_storage: &'a impl AptosModuleStorage,
        fix_prev_materialized_size: bool,
    ) -> impl Iterator<Item = PartialVMResult<WriteOpInfo<'a>>>;
}

impl ChangeSetInterface for VMChangeSet {
    fn num_write_ops(&self) -> usize {
        // 这里只统计已经是 write op 的 resources 和 aggregators；deltas 还没有物化，events 也不是 write op。
        self.resource_write_set().len() + self.aggregator_v1_write_set().len()
    }

    fn write_set_size_iter(&self) -> impl Iterator<Item = (&StateKey, WriteOpSize)> {
        self.resource_write_set()
            .iter()
            .map(|(k, v)| (k, v.materialized_size()))
            .chain(
                self.aggregator_v1_write_set()
                    .iter()
                    .map(|(k, v)| (k, v.write_op_size())),
            )
    }

    fn write_op_info_iter_mut<'a>(
        &'a mut self,
        executor_view: &'a dyn ExecutorView,
        _module_storage: &'a impl AptosModuleStorage,
        fix_prev_materialized_size: bool,
    ) -> impl Iterator<Item = PartialVMResult<WriteOpInfo<'a>>> {
        let resources = self.resource_write_set.iter_mut().map(move |(key, op)| {
            Ok(WriteOpInfo {
                key,
                op_size: op.materialized_size(),
                prev_size: op.prev_materialized_size(
                    key,
                    executor_view,
                    fix_prev_materialized_size,
                )?,
                metadata_mut: op.metadata_mut(),
            })
        });
        let v1_aggregators = self.aggregator_v1_write_set.iter_mut().map(|(key, op)| {
            Ok(WriteOpInfo {
                key,
                op_size: op.write_op_size(),
                prev_size: executor_view
                    .get_aggregator_v1_state_value_size(key)?
                    .unwrap_or(0),
                metadata_mut: op.metadata_mut(),
            })
        });

        resources.chain(v1_aggregators)
    }

    fn events_iter(&self) -> impl Iterator<Item = &ContractEvent> {
        self.events().iter().map(|(e, _)| e)
    }
}

// 测试位于 test_change_set.rs。
