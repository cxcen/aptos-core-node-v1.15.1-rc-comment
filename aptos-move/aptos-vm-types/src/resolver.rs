// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_aggregator::resolver::{TAggregatorV1View, TDelayedFieldView};
use aptos_types::{
    serde_helper::bcs_utils::size_u32_as_uleb128,
    state_store::{
        errors::StateViewError,
        state_key::StateKey,
        state_storage_usage::StateStorageUsage,
        state_value::{StateValue, StateValueMetadata},
        StateView, StateViewId,
    },
    write_set::WriteOp,
};
use bytes::Bytes;
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::{language_storage::StructTag, value::MoveTypeLayout, vm_status::StatusCode};
use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
use std::collections::{BTreeMap, HashMap};

/// 允许对正在进行的交易执行发出即时中断请求。
///
/// 典型用途是 BlockExecutor 已经因为 gas limit 或只提交 block prefix 等原因停止继续执行时，
/// 让无意义的 speculative execution 尽早返回，避免继续产生不会被提交的 VM output。
pub trait BlockSynchronizationKillSwitch {
    fn interrupt_requested(&self) -> bool;
}

pub struct NoopBlockSynchronizationKillSwitch {}

impl BlockSynchronizationKillSwitch for NoopBlockSynchronizationKillSwitch {
    fn interrupt_requested(&self) -> bool {
        false
    }
}

/// 从状态视图中查询资源的抽象接口。
///
/// 该 trait 位于 VM/executor 层：调用方知道自己读取的是资源，并可选择传入 layout 以支持
/// delayed field 处理。storage 后端只提供通用 key-value 读取，错误会在适配层映射为 VM storage error。
pub trait TResourceView {
    type Key;
    type Layout;

    /// 返回资源状态值。
    ///
    /// - `Ok(None)`：资源不存在于 storage；
    /// - `Ok(Some(...))`：资源存在；
    /// - `Err(...)`：storage 读取或 VM 适配错误。
    fn get_resource_state_value(
        &self,
        state_key: &Self::Key,
        maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<StateValue>>;

    fn get_resource_bytes(
        &self,
        state_key: &Self::Key,
        maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<Bytes>> {
        let maybe_state_value = self.get_resource_state_value(state_key, maybe_layout)?;
        Ok(maybe_state_value.map(|state_value| state_value.bytes().clone()))
    }

    // 这些方法不应通过 `get_resource_state_value` 自动实现：它们不传入 `maybe_layout`，
    // 也不需要知道资源是否包含 delayed fields。
    fn get_resource_state_value_metadata(
        &self,
        state_key: &Self::Key,
    ) -> PartialVMResult<Option<StateValueMetadata>>;

    fn get_resource_state_value_size(&self, state_key: &Self::Key) -> PartialVMResult<u64>;

    fn resource_exists(&self, state_key: &Self::Key) -> PartialVMResult<bool>;
}

/// resource group 成员级读取接口。
///
/// group 自身的 metadata 和 exists 查询仍通过 `TResourceView` 对 group key 的对应接口解析
///（`get_resource_state_value_metadata` 和 `resource_exists`）。这样可以暂时保持接口简单，
/// 同时让成员资源读取、size 和存在性检查支持更细粒度的并行执行验证。
pub trait TResourceGroupView {
    type GroupKey;
    type ResourceTag;
    type Layout;

    /// 返回 resolver 是否具备把 resource group 拆分进 `VMChangeSet` 的能力。
    ///
    /// 不具备能力的 resolver 必须返回 false；具备能力的 resolver 可以基于链上 config 或运行参数决定。
    fn is_resource_groups_split_in_change_set_capable(&self) -> bool {
        false
    }

    /// 返回 resource group 在已观察 tag 上的最新 size。
    ///
    /// 并行执行期间该值可能是 speculative estimate，随后会被验证。只要 executor 暂时认为估计正确，
    /// 交易就可以确定性地推导行为，例如首读计费或 write-related gas。实现需要让
    /// `resource_group_size`、`resource_exists` 和 metadata 查询大体一致（例如 exists 为 true 时
    /// size 不能为 0）；若不一致，应返回错误，因为后续验证必然失败。
    ///
    /// 只有在静止且正确的状态上执行时，收集到的 size 才保证是真实值。并行场景下它类似分支预测：
    /// 错误预测会在验证阶段被捕获；预测正确时，可以避免不必要的 R/W 冲突，例如固定大小成员更新。
    fn resource_group_size(&self, group_key: &Self::GroupKey)
        -> PartialVMResult<ResourceGroupSize>;

    fn get_resource_from_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
        maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<Bytes>>;

    /// 返回 group 内单个成员资源在本交易修改前的大小。
    ///
    /// resource group 写入的 storage fee 需要知道交易 change set 应用后的 group size，而
    /// `resource_group_size` 提供的是应用前总大小。调用方会用该方法得到每个被修改成员的旧大小，
    /// 再结合新写入大小推导应用后 size；不存在或已删除的成员返回 0。
    fn resource_size_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<usize>;

    /// 返回 group 内成员资源是否存在，用于维持 resource group 的兼容性安全机制。
    ///
    /// 兼容性规则是：修改或删除成员时该成员必须已经存在；创建成员时该成员此前不能存在。
    /// 普通资源路径会 assert 这类不变量；resource group 历史行为是让用户交易以
    /// `INVARIANT_VIOLATION_ERROR` 失败，状态不变且链不中止。这里显式检查存在性以保留该行为，
    /// 同时在并行执行中避免完整 group 级 R/W 冲突。
    fn resource_exists_in_group(
        &self,
        group_key: &Self::GroupKey,
        resource_tag: &Self::ResourceTag,
    ) -> PartialVMResult<bool>;

    fn release_group_cache(
        &self,
    ) -> Option<HashMap<Self::GroupKey, BTreeMap<Self::ResourceTag, Bytes>>>;
}

/// 查询状态存储信息的接口，例如 state usage。
pub trait StateStorageView {
    type Key;

    fn id(&self) -> StateViewId;

    /// 从 DB 读取 state value，用于 module writes 的 read-before-write 约束。
    fn read_state_value(&self, state_key: &Self::Key) -> Result<(), StateViewError>;

    fn get_usage(&self) -> Result<StateStorageUsage, StateViewError>;
}

/// 执行阶段使用的细粒度状态视图。
///
/// - `StateView` 面向 storage 后端（例如 DB），只提供通用 key-value 访问，返回 bytes 或 state values。
/// - `ExecutorView` 面向 executor（例如 BlockSTM）。执行 block 时，调用方知道访问类型，
///   例如这次读取的是 resource、aggregator 还是 delayed field。细粒度接口允许按访问类型优化，
///   并保持 VM 执行抽象和 storage 抽象分离。
///
/// 当前 `StateView` 有一个基础 `ExecutorView` 实现，供测试和简单调用场景使用。
/// TODO: 审计并重新评估默认实现，例如不应通过基于 state view 的默认实现解析 AggregatorV2，
/// 因为它不提供 value exchange 能力。
pub trait TExecutorView<K, T, L, V>:
    TResourceView<Key = K, Layout = L>
    + TAggregatorV1View<Identifier = K>
    + TDelayedFieldView<Identifier = DelayedFieldID, ResourceKey = K, ResourceGroupTag = T>
    + StateStorageView<Key = K>
{
}

impl<A, K, T, L, V> TExecutorView<K, T, L, V> for A where
    A: TResourceView<Key = K, Layout = L>
        + TAggregatorV1View<Identifier = K>
        + TDelayedFieldView<Identifier = DelayedFieldID, ResourceKey = K, ResourceGroupTag = T>
        + StateStorageView<Key = K>
{
}

pub trait ExecutorView: TExecutorView<StateKey, StructTag, MoveTypeLayout, WriteOp> {}

impl<T> ExecutorView for T where T: TExecutorView<StateKey, StructTag, MoveTypeLayout, WriteOp> {}

pub trait ResourceGroupView:
    TResourceGroupView<GroupKey = StateKey, ResourceTag = StructTag, Layout = MoveTypeLayout>
{
}

impl<T> ResourceGroupView for T where
    T: TResourceGroupView<GroupKey = StateKey, ResourceTag = StructTag, Layout = MoveTypeLayout>
{
}

/// `StateView` 的直接适配实现。
impl<S> TResourceView for S
where
    S: StateView,
{
    type Key = StateKey;
    type Layout = MoveTypeLayout;

    fn get_resource_state_value(
        &self,
        state_key: &Self::Key,
        _maybe_layout: Option<&Self::Layout>,
    ) -> PartialVMResult<Option<StateValue>> {
        self.get_state_value(state_key)
            .map_err(|e| map_storage_error(state_key, e))
    }

    fn get_resource_state_value_metadata(
        &self,
        state_key: &Self::Key,
    ) -> PartialVMResult<Option<StateValueMetadata>> {
        self.get_state_value(state_key).map_or_else(
            |e| Err(map_storage_error(state_key, e)),
            |maybe_state_value| Ok(maybe_state_value.map(StateValue::into_metadata)),
        )
    }

    fn get_resource_state_value_size(&self, state_key: &Self::Key) -> PartialVMResult<u64> {
        self.get_state_value(state_key).map_or_else(
            |e| Err(map_storage_error(state_key, e)),
            |maybe_state_value| {
                Ok(maybe_state_value.map_or(0, |state_value| state_value.size() as u64))
            },
        )
    }

    fn resource_exists(&self, state_key: &Self::Key) -> PartialVMResult<bool> {
        self.get_state_value(state_key).map_or_else(
            |e| Err(map_storage_error(state_key, e)),
            |maybe_state_value| Ok(maybe_state_value.is_some()),
        )
    }
}

fn map_storage_error<E: std::fmt::Debug>(state_key: &StateKey, e: E) -> PartialVMError {
    PartialVMError::new(StatusCode::STORAGE_ERROR).with_message(format!(
        "Unexpected storage error for resource at {:?}: {:?}",
        state_key, e
    ))
}

impl<S> StateStorageView for S
where
    S: StateView,
{
    type Key = StateKey;

    fn id(&self) -> StateViewId {
        self.id()
    }

    fn read_state_value(&self, state_key: &Self::Key) -> Result<(), StateViewError> {
        self.get_state_value(state_key)?;
        Ok(())
    }

    fn get_usage(&self) -> Result<StateStorageUsage, StateViewError> {
        self.get_usage()
    }
}

impl<S> BlockSynchronizationKillSwitch for S
where
    S: StateView,
{
    fn interrupt_requested(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ResourceGroupSize {
    Concrete(u64),
    /// `Combined` 表示通过成员级组成部分推导出的 group size。
    ///
    /// 当 group 内单个成员正在变化时，executor 可以用它计算变更后的 group size。公式基于
    /// BCS 对 `BTreeMap` 的序列化方式：
    /// `varint encoding len(num_tagged_resources) + all_tagged_resources_size`。
    /// 若 `num_tagged_resources` 为 0，size 为 0，因为 storage 不保存空 resource group。
    Combined {
        num_tagged_resources: usize,
        all_tagged_resources_size: u64,
    },
}

impl ResourceGroupSize {
    pub fn zero_combined() -> Self {
        Self::Combined {
            num_tagged_resources: 0,
            all_tagged_resources_size: 0,
        }
    }

    pub fn zero_concrete() -> Self {
        Self::Concrete(0)
    }

    pub fn get(&self) -> u64 {
        match self {
            Self::Concrete(size) => *size,
            Self::Combined {
                num_tagged_resources,
                all_tagged_resources_size,
            } => {
                if *num_tagged_resources == 0 {
                    0
                } else {
                    size_u32_as_uleb128(*num_tagged_resources) as u64 + *all_tagged_resources_size
                }
            },
        }
    }
}
