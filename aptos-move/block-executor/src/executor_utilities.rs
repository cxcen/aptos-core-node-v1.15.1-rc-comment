// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    counters, errors::*, task::ExecutorTask, txn_last_input_output::TxnLastInputOutput,
    view::LatestView,
};
use aptos_logger::error;
use aptos_mvhashmap::{
    types::{TxnIndex, ValueWithLayout},
    MVHashMap,
};
use aptos_types::{
    contract_event::TransactionEvent,
    error::{code_invariant_error, PanicError},
    state_store::TStateView,
    transaction::BlockExecutableTransaction as Transaction,
    write_set::TransactionWrite,
};
use aptos_vm_logging::{alert, clear_speculative_txn_logs, prelude::*};
use aptos_vm_types::resolver::ResourceGroupSize;
use bytes::Bytes;
use fail::fail_point;
use move_core_types::value::MoveTypeLayout;
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use rand::{thread_rng, Rng};
use std::collections::BTreeMap;
use triomphe::Arc as TriompheArc;

// TODO(clean-up): 为提升可读性，后续把这些宏改成函数；当前由于类型和 API 不匹配还不能直接替换。
macro_rules! groups_to_finalize {
    ($outputs:expr, $($txn_idx:expr),*) => {{
        let group_write_ops = $outputs.resource_group_metadata_ops($($txn_idx),*);

        group_write_ops.into_iter()
            .map(|val| (val, false))
            .chain([()].into_iter().flat_map(|_| {
                // 只有 group_write_ops 迭代完成后才惰性求值。
                $outputs.group_reads_needing_delayed_field_exchange($($txn_idx),*)
                    .into_iter()
                    .map(|(key, metadata)| {
                        ((key, TransactionWrite::from_state_value(Some(
                            StateValue::new_with_metadata(Bytes::new(), metadata)
                        ))), true)
                    })
            }))
    }};
}

// 选择并准备需要为 delayed fields 替换 ID 的 resource writes。
// - 需要替换的 reads：如果数据不是 Exchanged 格式，则返回错误。
// - 普通 resource writes：只选择带 layout 且不是 deletion 的写入。
//
// 需要 exchange 的 reads 也不会包含 deletion（见 value_exchange.rs 中的 does_value_need_exchange
// 逻辑），因此返回值保证都不是 deletion。
macro_rules! resource_writes_to_materialize {
    ($writes:expr, $outputs:expr, $data_source:expr, $($txn_idx:expr),*) => {{
	$outputs
        .reads_needing_delayed_field_exchange($($txn_idx),*)
        .into_iter()
	    .map(|(key, metadata, layout)| -> Result<_, PanicError> {
	        let (value, existing_layout) = $data_source.fetch_exchanged_data(&key, $($txn_idx),*)?;
            randomly_check_layout_matches(Some(&existing_layout), Some(layout.as_ref()))?;
            let new_value = TriompheArc::new(TransactionWrite::from_state_value(Some(
                StateValue::new_with_metadata(
                    value.bytes().cloned().unwrap_or_else(Bytes::new),
                    metadata,
                ))
            ));
            Ok((key, new_value, layout))
        })
        .chain(
	        $writes.into_iter().filter_map(|(key, (value, maybe_layout))| {
		        maybe_layout.map(|layout| {
                    (!value.is_deletion()).then_some(Ok((key, value, layout)))
                }).flatten()
            })
        )
        .collect::<Result<Vec<_>, _>>()
    }};
}

pub(crate) use groups_to_finalize;
pub(crate) use resource_writes_to_materialize;

pub(crate) fn map_finalized_group<T: Transaction>(
    group_key: T::Key,
    finalized_group: Vec<(T::Tag, ValueWithLayout<T::Value>)>,
    group_size: ResourceGroupSize,
    metadata_op: T::Value,
    is_read_needing_exchange: bool,
) -> Result<
    (
        T::Key,
        T::Value,
        Vec<(T::Tag, ValueWithLayout<T::Value>)>,
        ResourceGroupSize,
    ),
    PanicError,
> {
    let metadata_is_deletion = metadata_op.is_deletion();

    if is_read_needing_exchange && metadata_is_deletion {
        // value 需要 exchange，但交易执行期间没有写入/修改它；此时 metadata op 不能是 deletion。
        Err(code_invariant_error(
            "Value only read and exchanged, but metadata op is Deletion".to_string(),
        ))
    } else if finalized_group.is_empty() != metadata_is_deletion {
        // finalize_group 已经应用 deletion。
        Err(code_invariant_error(format!(
            "Group is empty = {} but op is deletion = {} in parallel execution",
            finalized_group.is_empty(),
            metadata_is_deletion
        )))
    } else {
        Ok((group_key, metadata_op, finalized_group, group_size))
    }
}

pub(crate) fn serialize_groups<T: Transaction>(
    finalized_groups: Vec<(
        T::Key,
        T::Value,
        Vec<(T::Tag, TriompheArc<T::Value>)>,
        ResourceGroupSize,
    )>,
) -> Result<Vec<(T::Key, T::Value)>, ResourceGroupSerializationError> {
    fail_point!(
        "fail-point-resource-group-serialization",
        !finalized_groups.is_empty(),
        |_| Err(ResourceGroupSerializationError)
    );

    finalized_groups
        .into_iter()
        .map(
            |(group_key, mut metadata_op, finalized_group, group_size)| {
                let btree: BTreeMap<T::Tag, Bytes> = finalized_group
                    .into_iter()
                    .map(|(resource_tag, arc_v)| {
                        let bytes = arc_v
                            .extract_raw_bytes()
                            .expect("Deletions should already be applied");
                        (resource_tag, bytes)
                    })
                    .collect();

                match bcs::to_bytes(&btree) {
                    Ok(group_bytes) => {
                        if (!btree.is_empty() || group_size.get() != 0)
                            && group_bytes.len() as u64 != group_size.get()
                        {
                            alert!(
                                "Serialized resource group size mismatch key = {:?} num items {}, \
				 len {} recorded size {}, op {:?}",
                                group_key,
                                btree.len(),
                                group_bytes.len(),
                                group_size.get(),
                                metadata_op,
                            );
                            Err(ResourceGroupSerializationError)
                        } else {
                            metadata_op.set_bytes(group_bytes.into());
                            Ok((group_key, metadata_op))
                        }
                    },
                    Err(e) => {
                        alert!("Unexpected resource group error {:?}", e);
                        Err(ResourceGroupSerializationError)
                    },
                }
            },
        )
        .collect()
}

pub(crate) fn gen_id_start_value(sequential: bool) -> u32 {
    // ID 是易失性的。每次选择不同随机前缀，便于在 exchange 被遗漏时更容易暴露问题。最坏情况下
    // 如果生产环境发生遗漏，也应让错误 block 无法提交并导致链停，而不是静默提交错误状态。
    // 顺序执行和并行执行使用不同范围，进一步降低混淆概率。

    let offset = if sequential { 0 } else { 1000 };
    thread_rng().gen_range(1 + offset, 1000 + offset) * 1_000_000
}

pub(crate) fn map_id_to_values_in_group_writes<
    T: Transaction,
    S: TStateView<Key = T::Key> + Sync,
>(
    finalized_groups: Vec<(
        T::Key,
        T::Value,
        Vec<(T::Tag, ValueWithLayout<T::Value>)>,
        ResourceGroupSize,
    )>,
    latest_view: &LatestView<T, S>,
) -> Result<
    Vec<(
        T::Key,
        T::Value,
        Vec<(T::Tag, TriompheArc<T::Value>)>,
        ResourceGroupSize,
    )>,
    PanicError,
> {
    let mut patched_finalized_groups = Vec::with_capacity(finalized_groups.len());
    for (group_key, group_metadata_op, resource_vec, group_size) in finalized_groups.into_iter() {
        let mut patched_resource_vec = Vec::with_capacity(resource_vec.len());
        for (tag, value_with_layout) in resource_vec.into_iter() {
            let value = match value_with_layout {
                ValueWithLayout::RawFromStorage(value) => value,
                ValueWithLayout::Exchanged(value, None) => value,
                ValueWithLayout::Exchanged(value, Some(layout)) => TriompheArc::new(
                    replace_ids_with_values(&value, layout.as_ref(), latest_view)?,
                ),
            };
            patched_resource_vec.push((tag, value));
        }
        patched_finalized_groups.push((
            group_key,
            group_metadata_op,
            patched_resource_vec,
            group_size,
        ));
    }
    Ok(patched_finalized_groups)
}

// 对 resource write set 中每个 delayed field，把标识符替换回值（忽略其他写入）。当前也顺带
// 检查 key 是否唯一。
pub(crate) fn map_id_to_values_in_write_set<T: Transaction, S: TStateView<Key = T::Key> + Sync>(
    resource_write_set: Vec<(T::Key, TriompheArc<T::Value>, TriompheArc<MoveTypeLayout>)>,
    latest_view: &LatestView<T, S>,
) -> Result<Vec<(T::Key, T::Value)>, PanicError> {
    resource_write_set
        .into_iter()
        .map(|(key, write_op, layout)| {
            Ok::<_, PanicError>((
                key,
                replace_ids_with_values(&write_op, &layout, latest_view)?,
            ))
        })
        .collect::<std::result::Result<_, PanicError>>()
}

// 对事件中的每个 delayed field，把 delayed field 标识符替换回值。
pub(crate) fn map_id_to_values_events<T: Transaction, S: TStateView<Key = T::Key> + Sync>(
    events: Box<dyn Iterator<Item = (T::Event, Option<MoveTypeLayout>)>>,
    latest_view: &LatestView<T, S>,
) -> Result<Vec<T::Event>, PanicError> {
    events
        .map(|(event, layout)| {
            if let Some(layout) = layout {
                let event_data = event.get_event_data();
                latest_view
                    .replace_identifiers_with_values(&Bytes::from(event_data.to_vec()), &layout)
                    .map(|(bytes, _)| {
                        let mut patched_event = event;
                        patched_event.set_event_data(bytes.to_vec());
                        patched_event
                    })
                    .map_err(|_| {
                        code_invariant_error(format!(
                            "Failed to replace identifiers with values in an event {:?}",
                            layout
                        ))
                    })
            } else {
                Ok(event)
            }
        })
        .collect::<Result<Vec<_>, PanicError>>()
}

// 解析输入 `value`，并把 delayed field 标识符替换为对应值。
fn replace_ids_with_values<T: Transaction, S: TStateView<Key = T::Key> + Sync>(
    value: &TriompheArc<T::Value>,
    layout: &MoveTypeLayout,
    latest_view: &LatestView<T, S>,
) -> Result<T::Value, PanicError> {
    let mut value = (**value).clone();

    if let Some(value_bytes) = value.bytes() {
        let patched_bytes = latest_view
            .replace_identifiers_with_values(value_bytes, layout)
            .map_err(|_| {
                code_invariant_error(format!(
                    "Failed to replace identifiers with values in a resource {:?}",
                    layout
                ))
            })?
            .0;
        value.set_bytes(patched_bytes);
        Ok(value)
    } else {
        Err(code_invariant_error(format!(
            "Value to be exchanged doesn't have bytes: {:?}",
            value,
        )))
    }
}

pub(crate) fn update_transaction_on_abort<T, E>(
    txn_idx: TxnIndex,
    last_input_output: &TxnLastInputOutput<T, E::Output>,
    versioned_cache: &MVHashMap<T::Key, T::Tag, T::Value, DelayedFieldID>,
) where
    T: Transaction,
    E: ExecutorTask<Txn = T>,
{
    counters::SPECULATIVE_ABORT_COUNT.inc();

    // 被 abort 的推测执行日志必须清理，不能上报给最终交易结果。
    clear_speculative_txn_logs(txn_idx as usize);

    // 当前 incarnation 无效且已成功 abort，将最新 write/delta sets 标记为 estimates。
    if let Some(keys) = last_input_output.modified_resource_keys(txn_idx) {
        for (k, _) in keys {
            versioned_cache.data().mark_estimate(&k, txn_idx);
        }
    }

    // group metadata 与普通 data/resource 位于同一个 versioned cache。这里不把 metadata change
    // 标记为 estimate；交易执行改变 metadata 后一定会触发 suffix validation。真正影响执行行为
    // 的估计交给 group size 处理，后者采用启发式方法。
    last_input_output
        .for_each_resource_group_key_and_tags(txn_idx, |key, tags| {
            versioned_cache
                .group_data()
                .mark_estimate(key, txn_idx, tags);
            Ok(())
        })
        .expect("Passed closure always returns Ok");

    if let Some(keys) = last_input_output.delayed_field_keys(txn_idx) {
        for k in keys {
            versioned_cache.delayed_fields().mark_estimate(&k, txn_idx);
        }
    }
}
