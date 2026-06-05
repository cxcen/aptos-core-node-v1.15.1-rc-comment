// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 因测试中使用 delayed_field_mock_serialization 而加 cfg，避免非测试构建告警。
#[cfg(test)]
use crate::types::delayed_field_mock_serialization::{
    deserialize_to_delayed_field_id, mock_layout,
};
use crate::view::{LatestView, ViewState};
use aptos_aggregator::{
    resolver::TDelayedFieldView,
    types::{DelayedFieldValue, ReadPosition},
};
use aptos_mvhashmap::{types::TxnIndex, versioned_delayed_fields::TVersionedDelayedFieldView};
use aptos_types::{
    error::{code_invariant_error, PanicError},
    state_store::{state_value::StateValueMetadata, TStateView},
    transaction::BlockExecutableTransaction as Transaction,
    write_set::TransactionWrite,
};
use bytes::Bytes;
// 因测试中使用 delayed_field_mock_serialization 而加 cfg，避免非测试构建告警。
#[cfg(test)]
use fail::fail_point;
use move_binary_format::errors::PartialVMResult;
use move_core_types::value::{IdentifierMappingKind, MoveTypeLayout};
use move_vm_runtime::AsFunctionValueExtension;
use move_vm_types::{
    delayed_values::delayed_field_id::{DelayedFieldID, ExtractWidth, TryFromMoveValue},
    value_serde::{FunctionValueExtension, ValueSerDeContext, ValueToIdentifierMapping},
    value_traversal::find_identifiers_in_value,
    values::Value,
};
use std::{cell::RefCell, collections::HashSet};
use triomphe::Arc as TriompheArc;

pub(crate) struct TemporaryValueToIdentifierMapping<'a, T: Transaction, S: TStateView<Key = T::Key>>
{
    latest_view: &'a LatestView<'a, T, S>,
    txn_idx: TxnIndex,
    // 使用该 mapping 做 id/value 双向替换时触达的 delayed field keys。
    delayed_field_ids: RefCell<HashSet<DelayedFieldID>>,
}

impl<'a, T: Transaction, S: TStateView<Key = T::Key>> TemporaryValueToIdentifierMapping<'a, T, S> {
    pub fn new(latest_view: &'a LatestView<'a, T, S>, txn_idx: TxnIndex) -> Self {
        Self {
            latest_view,
            txn_idx,
            delayed_field_ids: RefCell::new(HashSet::new()),
        }
    }

    fn generate_delayed_field_id(&self, width: u32) -> DelayedFieldID {
        self.latest_view.generate_delayed_field_id(width)
    }

    pub fn into_inner(self) -> HashSet<DelayedFieldID> {
        self.delayed_field_ids.into_inner()
    }
}

// 对 aggregators V2，反序列化时 value 会被替换成 identifier，序列化时再替换回 value。被“提升”
// 出来的值由 `LatestView` 缓存在 aggregators 多版本数据结构中。
impl<T: Transaction, S: TStateView<Key = T::Key>> ValueToIdentifierMapping
    for TemporaryValueToIdentifierMapping<'_, T, S>
{
    fn value_to_identifier(
        &self,
        kind: &IdentifierMappingKind,
        layout: &MoveTypeLayout,
        value: Value,
    ) -> PartialVMResult<DelayedFieldID> {
        let (base_value, width) = DelayedFieldValue::try_from_move_value(layout, value, kind)?;
        let id = self.generate_delayed_field_id(width);
        match &self.latest_view.latest_view {
            ViewState::Sync(state) => state.set_delayed_field_value(id, base_value),
            ViewState::Unsync(state) => state.set_delayed_field_value(id, base_value),
        };
        self.delayed_field_ids.borrow_mut().insert(id);
        Ok(id)
    }

    fn identifier_to_value(
        &self,
        layout: &MoveTypeLayout,
        identifier: DelayedFieldID,
    ) -> PartialVMResult<Value> {
        self.delayed_field_ids.borrow_mut().insert(identifier);
        let delayed_field = match &self.latest_view.latest_view {
            ViewState::Sync(state) => state
                .versioned_map
                .delayed_fields()
                .read_latest_predicted_value(
                    &identifier,
                    self.txn_idx,
                    ReadPosition::AfterCurrentTxn,
                )
                .expect("Committed value for ID must always exist"),
            ViewState::Unsync(state) => state
                .read_delayed_field(identifier)
                .expect("Delayed field value for ID must always exist in sequential execution"),
        };
        delayed_field.try_into_move_value(layout, identifier.extract_width())
    }
}

impl<T, S> LatestView<'_, T, S>
where
    T: Transaction,
    S: TStateView<Key = T::Key>,
{
    /// 给定已经把 value 替换成 identifier 的字节串，返回其中出现的 identifier 集合。
    fn extract_identifiers_from_value(
        &self,
        bytes: &Bytes,
        layout: &MoveTypeLayout,
    ) -> anyhow::Result<HashSet<DelayedFieldID>> {
        // 因测试中使用 deserialize_to_delayed_field_id 而加 cfg。
        #[cfg(test)]
        fail_point!("delayed_field_test", |_| {
            assert_eq!(
                *layout,
                mock_layout(),
                "Layout does not match expected mock layout"
            );

            let (id, _) = deserialize_to_delayed_field_id(bytes)
                .expect("Mock deserialization failed in delayed field test.");
            Ok(HashSet::from([id]))
        });

        // TODO[agg_v2](optimize): 这里会遍历 value 两次：
        // 1. 反序列化；
        // 2. 查找 identifier 并填充集合。
        // 后续可考虑提前缓存 identifier，或与反序列化流程合并。
        let function_value_extension = self.as_function_value_extension();
        let value = ValueSerDeContext::new(function_value_extension.max_value_nest_depth())
            .with_func_args_deserialization(&function_value_extension)
            .with_delayed_fields_serde()
            .deserialize(bytes, layout)
            .ok_or_else(|| {
                anyhow::anyhow!("Failed to deserialize resource during id replacement")
            })?;

        let mut identifiers = HashSet::new();
        find_identifiers_in_value(&value, &mut identifiers)?;
        // TODO[agg_v2](cleanup): 这里把 delayed ids 转成泛型参数类型的方式较粗糙。
        Ok(identifiers.into_iter().map(DelayedFieldID::from).collect())
    }

    // deletion 会返回 PanicError。
    pub(crate) fn does_value_need_exchange(
        &self,
        value: &T::Value,
        layout: &MoveTypeLayout,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
    ) -> Result<bool, PanicError> {
        if let Some(bytes) = value.bytes() {
            self.extract_identifiers_from_value(bytes, layout)
                .map(|identifiers_in_read| !delayed_write_set_ids.is_disjoint(&identifiers_in_read))
                .map_err(|e| {
                    code_invariant_error(format!("Identifier extraction failed with {:?}", e))
                })
        } else {
            // deletion 在该路径中是错误。
            Err(code_invariant_error(
                "Delete shouldn't be in values considered for exchange",
            ))
        }
    }

    // 排除 deletion，以及不包含本交易写过的 delayed field ID 的 value。
    pub(crate) fn filter_value_for_exchange(
        &self,
        value: &T::Value,
        layout: &TriompheArc<MoveTypeLayout>,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
        key: &T::Key,
    ) -> Option<
        Result<
            (
                T::Key,
                (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>),
            ),
            PanicError,
        >,
    > {
        if value.is_deletion() {
            None
        } else {
            self.does_value_need_exchange(value, layout, delayed_write_set_ids)
                .map_or_else(
                    |e| Some(Err(e)),
                    |needs_exchange| {
                        needs_exchange.then(|| {
                            Ok((
                                key.clone(),
                                (
                                    value.as_state_value_metadata().unwrap().clone(),
                                    value.write_op_size().write_len().unwrap(),
                                    layout.clone(),
                                ),
                            ))
                        })
                    },
                )
        }
    }
}
