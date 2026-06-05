// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! aggregator/delayed field 访问 storage 和执行器推测视图的 resolver trait。
//!
//! V1 aggregator 直接读取 table item；V2 delayed field 需要读取 `DelayedFieldID`
//! 对应的值、生成交易/区块内唯一 id，并在最终化时找出需要 delayed value exchange
//! 的资源或资源组。trait 的错误类型刻意区分：storage/VM 读取失败使用
//! `PartialVMError`，并行推测不一致使用 `DelayedFieldsSpeculativeError`，扩展内部
//! 不变量破坏使用 `PanicError`。

use crate::{
    aggregator_v1_extension::{addition_v1_error, subtraction_v1_error},
    bounded_math::SignedU128,
    delta_change_set::{serialize, DeltaOp},
    types::{DelayedFieldValue, DelayedFieldsSpeculativeError, DeltaApplicationFailureReason},
};
use aptos_types::{
    error::{code_invariant_error, PanicError, PanicOr},
    state_store::{
        state_key::StateKey,
        state_value::{StateValue, StateValueMetadata},
        StateView,
    },
    write_set::WriteOp,
};
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{language_storage::StructTag, value::MoveTypeLayout, vm_status::StatusCode};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use std::{
    collections::{BTreeMap, HashSet},
    fmt::Debug,
};
use triomphe::Arc as TriompheArc;

/// 旧版 `TAggregatorV1View` 只服务 table-backed aggregator；新版
/// `TDelayedFieldView` 覆盖 Aggregator/Snapshot/Derived delayed field。

/// 从状态存储查询 Aggregator V1 值。
pub trait TAggregatorV1View {
    type Identifier: Debug;

    /// Aggregator V1 是独立 state item，因此返回模式和 module/resource 读取一致：
    ///   - `Ok(None)`：storage 中没有该 aggregator 值；
    ///   - `Ok(Some(...))`：值存在；
    ///   - `Err(...)`：storage 错误、反序列化错误或 delta 应用失败。
    fn get_aggregator_v1_state_value(
        &self,
        id: &Self::Identifier,
    ) -> PartialVMResult<Option<StateValue>>;

    fn get_aggregator_v1_value(&self, id: &Self::Identifier) -> PartialVMResult<Option<u128>> {
        let maybe_state_value = self.get_aggregator_v1_state_value(id)?;
        match maybe_state_value {
            Some(state_value) => Ok(Some(bcs::from_bytes(state_value.bytes()).map_err(|e| {
                PartialVMError::new(StatusCode::UNEXPECTED_DESERIALIZATION_ERROR)
                    .with_message(format!("Failed to deserialize aggregator value: {:?}", e))
            })?)),
            None => Ok(None),
        }
    }

    /// Aggregator V1 是 state item，因此也有 metadata，例如用于计算 storage refund。
    fn get_aggregator_v1_state_value_metadata(
        &self,
        id: &Self::Identifier,
    ) -> PartialVMResult<Option<StateValueMetadata>> {
        // 读取 metadata 必须精确读出 state value，不能只依赖大小估计。
        let maybe_state_value = self.get_aggregator_v1_state_value(id)?;
        Ok(maybe_state_value.map(StateValue::into_metadata))
    }

    fn get_aggregator_v1_state_value_size(
        &self,
        id: &Self::Identifier,
    ) -> PartialVMResult<Option<u64>> {
        let maybe_state_value = self.get_aggregator_v1_state_value(id)?;
        Ok(maybe_state_value.map(|v| v.size() as u64))
    }

    /// 将一个 V1 delta 按给定 state key 物化为 write op。
    ///
    /// 这是 Block-STM/执行器最终化边界的一部分：先读取 storage 基值，再校验
    /// `DeltaOp` 历史并序列化结果。deleted aggregator 返回 speculative abort；
    /// V1 的 overflow/underflow 映射成 Move abort，其它历史错误表示内部不变量异常。
    fn try_convert_aggregator_v1_delta_into_write_op(
        &self,
        id: &Self::Identifier,
        delta_op: &DeltaOp,
    ) -> PartialVMResult<WriteOp> {
        let base = self.get_aggregator_v1_value(id)?.ok_or_else(|| {
            PartialVMError::new(StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR)
                .with_message("Cannot convert delta for deleted aggregator".to_string())
        })?;
        delta_op
            .apply_to(base)
            .map_err(|e| match &e {
                PanicOr::Or(DelayedFieldsSpeculativeError::DeltaApplication {
                    reason: DeltaApplicationFailureReason::Overflow,
                    ..
                }) => addition_v1_error(e),
                PanicOr::Or(DelayedFieldsSpeculativeError::DeltaApplication {
                    reason: DeltaApplicationFailureReason::Underflow,
                    ..
                }) => subtraction_v1_error(e),
                // V1 只预期 overflow/underflow 两种用户可见失败，其它应用错误是 bug。
                _ => code_invariant_error(format!("Unexpected delta application error: {:?}", e))
                    .into(),
            })
            .map(|result| WriteOp::legacy_modification(serialize(&result).into()))
    }
}

pub trait AggregatorV1Resolver: TAggregatorV1View<Identifier = StateKey> {}

impl<T> AggregatorV1Resolver for T where T: TAggregatorV1View<Identifier = StateKey> {}

impl<S> TAggregatorV1View for S
where
    S: StateView,
{
    type Identifier = StateKey;

    fn get_aggregator_v1_state_value(
        &self,
        state_key: &Self::Identifier,
    ) -> PartialVMResult<Option<StateValue>> {
        self.get_state_value(state_key).map_err(|e| {
            PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(format!(
                "Aggregator value not found for {:?}: {:?}",
                state_key, e
            ))
        })
    }
}

/// 从状态存储和推测执行视图查询 delayed field。
///
/// 覆盖 Aggregator V2、Snapshot 和 Derived string。实现通常由 VM session 或
/// Block-STM state view 提供，既要能读取当前推测值，也要能在最终输出阶段查找
/// 需要 delayed value exchange 的资源。
pub trait TDelayedFieldView {
    type Identifier;
    type ResourceKey;
    type ResourceGroupTag;

    /// 获取 delayed field 当前可见值。
    fn get_delayed_field_value(
        &self,
        id: &Self::Identifier,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>>;

    /// 查询是否可以继续应用一个 delta。
    ///
    /// `base_delta` 是此前已经检查过的累计 delta，`delta` 是本次新增量。这样实现
    /// 可以保持无状态，不必记录之前的 native 调用；顺序执行和并行推测都能用同一接口。
    ///
    /// 例如：
    /// `try_add_delta_outcome(base_delta = 0, delta = 5) -> true`
    /// `try_add_delta_outcome(base_delta = 5, delta = 3) -> true`
    /// `try_add_delta_outcome(base_delta = 8, delta = 2) -> false`
    /// `try_add_delta_outcome(base_delta = 8, delta = 3) -> false`
    /// `try_add_delta_outcome(base_delta = 8, delta = -3) -> true`
    /// `try_add_delta_outcome(base_delta = 5, delta = 2) -> true`
    fn delayed_field_try_add_delta_outcome(
        &self,
        id: &Self::Identifier,
        base_delta: &SignedU128,
        delta: &SignedU128,
        max_value: u128,
    ) -> Result<bool, PanicOr<DelayedFieldsSpeculativeError>>;

    /// 生成区块内唯一的 delayed field id，用于创建新的 Aggregator/Snapshot/Derived。
    ///
    /// `width` 记录该 delayed field 最终替换进 Move 值时占用的字节宽度。
    fn generate_delayed_field_id(&self, width: u32) -> Self::Identifier;

    /// 校验 delayed field id 是否属于当前执行上下文可接受的 id 空间。
    fn validate_delayed_field_id(&self, id: &Self::Identifier) -> Result<(), PanicError>;

    /// 返回需要 delayed value exchange 的普通资源。
    ///
    /// 条件：
    /// 1. 交易执行期间读取过该资源；
    /// 2. VM Change Set 中没有直接写该资源；
    /// 3. 该资源内部含有本 delayed field change set 涉及的 id。
    ///
    /// 执行器用返回的 key、metadata 和 layout 在 value exchange 后把资源补进交易输出。
    fn get_reads_needing_exchange(
        &self,
        delayed_write_set_ids: &HashSet<Self::Identifier>,
        skip: &HashSet<Self::ResourceKey>,
    ) -> Result<
        BTreeMap<Self::ResourceKey, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>,
        PanicError,
    >;

    /// 返回需要 delayed value exchange 的资源组。
    ///
    /// 条件：
    /// 1. 组内至少一个资源在交易执行期间被读取；
    /// 2. VM Change Set 中没有直接写该资源组；
    /// 3. 组内至少一个资源含有本 delayed field change set 涉及的 id。
    ///
    /// 返回值为 `(resource key, (metadata, resource group size))`，供执行器在
    /// exchange 后把资源组补进交易输出。
    fn get_group_reads_needing_exchange(
        &self,
        delayed_write_set_ids: &HashSet<Self::Identifier>,
        skip: &HashSet<Self::ResourceKey>,
    ) -> PartialVMResult<BTreeMap<Self::ResourceKey, (StateValueMetadata, u64)>>;
}

pub trait DelayedFieldResolver:
    TDelayedFieldView<Identifier = DelayedFieldID, ResourceKey = StateKey, ResourceGroupTag = StructTag>
{
}

impl<T> DelayedFieldResolver for T where
    T: TDelayedFieldView<
        Identifier = DelayedFieldID,
        ResourceKey = StateKey,
        ResourceGroupTag = StructTag,
    >
{
}

impl<S> TDelayedFieldView for S
where
    S: StateView,
{
    type Identifier = DelayedFieldID;
    type ResourceGroupTag = StructTag;
    type ResourceKey = StateKey;

    fn get_delayed_field_value(
        &self,
        _id: &Self::Identifier,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
        unimplemented!("get_delayed_field_value not implemented")
    }

    fn delayed_field_try_add_delta_outcome(
        &self,
        _id: &Self::Identifier,
        _base_delta: &SignedU128,
        _delta: &SignedU128,
        _max_value: u128,
    ) -> Result<bool, PanicOr<DelayedFieldsSpeculativeError>> {
        unimplemented!("delayed_field_try_add_delta_outcome not implemented")
    }

    /// `StateView` 默认实现没有 delayed id 生成能力；实际 VM resolver 必须覆盖它。
    fn generate_delayed_field_id(&self, _width: u32) -> Self::Identifier {
        unimplemented!("generate_delayed_field_id not implemented")
    }

    fn validate_delayed_field_id(&self, _id: &Self::Identifier) -> Result<(), PanicError> {
        unimplemented!()
    }

    // `get_reads_needing_exchange` 只查看本地 MVHashMap 信息，失败均为代码不变量错误，
    // 因此返回 `PanicError`。资源组版本还要读取整组 metadata，可能遇到 speculative
    // 或 storage 错误，所以返回 `PartialVMResult` 以保留错误类别。

    fn get_reads_needing_exchange(
        &self,
        _delayed_write_set_ids: &HashSet<Self::Identifier>,
        _skip: &HashSet<Self::ResourceKey>,
    ) -> Result<
        BTreeMap<Self::ResourceKey, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>,
        PanicError,
    > {
        unimplemented!("get_reads_needing_exchange not implemented")
    }

    fn get_group_reads_needing_exchange(
        &self,
        _delayed_write_set_ids: &HashSet<Self::Identifier>,
        _skip: &HashSet<Self::ResourceKey>,
    ) -> PartialVMResult<BTreeMap<Self::ResourceKey, (StateValueMetadata, u64)>> {
        unimplemented!("get_group_reads_needing_exchange not implemented")
    }
}
