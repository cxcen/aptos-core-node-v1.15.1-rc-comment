// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(any(test, feature = "testing"))]
use crate::state_store::state_slot::StateSlotKind;
use crate::{
    account_address::AccountAddress,
    state_store::{
        errors::StateViewError, state_key::StateKey, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, state_value::StateValue,
    },
    transaction::Version,
};
use aptos_crypto::HashValue;
use bytes::Bytes;
use move_core_types::{language_storage::StructTag, move_resource::MoveResource};
#[cfg(any(test, feature = "testing"))]
use std::hash::Hash;
use std::ops::Deref;

pub mod errors;
pub mod hot_state;
pub mod state_key;
pub mod state_slot;
pub mod state_storage_usage;
pub mod state_value;
pub mod table;

pub const NUM_STATE_SHARDS: usize = 16;

/// 读取状态视图时返回的统一结果类型。
pub type StateViewResult<T, E = StateViewError> = std::result::Result<T, E>;

/// 定义全局状态只读快照的 trait。
///
/// 该视图会传给 VM 执行交易；在执行期间，VM 从该视图读取到的内容应对应同一个状态版本。
pub trait TStateView {
    type Key;

    /// 标识该视图用途，供日志和调试使用。
    fn id(&self) -> StateViewId {
        StateViewId::Miscellaneous
    }

    /// 获取 epoch 结束时的状态存储用量信息。
    fn get_usage(&self) -> StateViewResult<StateStorageUsage>;

    /// 返回该视图之后的版本。
    fn next_version(&self) -> Version {
        // TODO(HotState): 重新审视。
        // 目前仅由 HotStateOpAccumulator 用于判断是否刷新已处于热状态的条目。
        unimplemented!()
    }

    /// 返回该视图对应的版本。
    ///
    /// 空的 "pre-genesis" 状态视图版本为 None。
    fn version(&self) -> Option<Version> {
        self.next_version().checked_sub(1)
    }

    /// 获取给定 state key 对应的 state slot。
    fn get_state_slot(&self, _state_key: &Self::Key) -> StateViewResult<StateSlot> {
        // TODO(HotState): 如果更多 view 会访问该接口，则为它们实现。
        unimplemented!()
    }

    /// 获取给定 state key 对应的 state value。
    fn get_state_value(&self, state_key: &Self::Key) -> StateViewResult<Option<StateValue>> {
        // 如果未专门实现，则委托给 get_state_slot。
        self.get_state_slot(state_key)
            .map(StateSlot::into_state_value_opt)
    }

    /// 获取给定 state key 对应的 state value 字节。
    fn get_state_value_bytes(&self, state_key: &Self::Key) -> StateViewResult<Option<Bytes>> {
        let val_opt = self.get_state_value(state_key)?;
        Ok(val_opt.map(|val| val.bytes().clone()))
    }

    /// 检查给定 state key 对应的状态值是否存在。
    fn contains_state_value(&self, state_key: &Self::Key) -> StateViewResult<bool> {
        self.get_state_value(state_key).map(|opt| opt.is_some())
    }
}

/// 使用标准 `StateKey` 作为 key 的全局状态只读视图。
pub trait StateView: TStateView<Key = StateKey> {}

impl<T: TStateView<Key = StateKey>> StateView for T {}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
/// 状态视图用途标识。
pub enum StateViewId {
    /// state-sync 正在应用一个交易 chunk。
    ChunkExecution {
        first_version: Version,
    },
    /// LEC 正在应用一个区块。
    BlockExecution {
        block_id: HashValue,
    },
    /// VmValidator 正在验证传入交易。
    TransactionValidation {
        base_version: Version,
    },
    /// 用于测试、db-bootstrapper 等场景，通常不会传给 VM。
    Miscellaneous,
    Replay,
}

impl<R, S, K> TStateView for R
where
    R: Deref<Target = S>,
    S: TStateView<Key = K>,
{
    type Key = K;

    fn id(&self) -> StateViewId {
        self.deref().id()
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.deref().get_usage()
    }

    fn next_version(&self) -> Version {
        self.deref().next_version()
    }

    fn get_state_slot(&self, state_key: &K) -> StateViewResult<StateSlot> {
        self.deref().get_state_slot(state_key)
    }

    fn get_state_value(&self, state_key: &K) -> StateViewResult<Option<StateValue>> {
        self.deref().get_state_value(state_key)
    }
}

/// 仅测试使用、支持泛型 key 的基础 [StateView] 实现。
#[cfg(any(test, feature = "testing"))]
pub struct MockStateView<K> {
    data: std::collections::HashMap<K, StateSlot>,
}

#[cfg(any(test, feature = "testing"))]
impl<K: Eq + Hash> MockStateView<K> {
    pub fn empty() -> Self {
        Self {
            data: std::collections::HashMap::new(),
        }
    }

    pub fn new(data: std::collections::HashMap<K, StateValue>) -> Self {
        Self {
            data: data
                .into_iter()
                .map(|(k, v)| {
                    (
                        k,
                        StateSlot::new_without_state_key(StateSlotKind::ColdOccupied {
                            value_version: 0,
                            value: v,
                        }),
                    )
                })
                .collect(),
        }
    }

    pub fn new_with_state_slot(data: std::collections::HashMap<K, StateSlot>) -> Self {
        Self { data }
    }
}

#[cfg(any(test, feature = "testing"))]
impl<K: Clone + Eq + Hash> TStateView for MockStateView<K> {
    type Key = K;

    fn get_state_slot(&self, state_key: &Self::Key) -> StateViewResult<StateSlot> {
        Ok(self
            .data
            .get(state_key)
            .cloned()
            .unwrap_or_else(|| StateSlot::new_without_state_key(StateSlotKind::ColdVacant)))
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        unimplemented!("Irrelevant for tests");
    }
}

/// 从状态视图读取 Move resource 的扩展方法。
pub trait MoveResourceExt: MoveResource {
    fn fetch_move_resource(
        state_view: &dyn StateView,
        address: &AccountAddress,
    ) -> StateViewResult<Option<Self>> {
        let state_key = StateKey::resource_typed::<Self>(address)?;
        Ok(state_view
            .get_state_value_bytes(&state_key)?
            .map(|bytes| bcs::from_bytes(&bytes))
            .transpose()?)
    }

    fn fetch_move_resource_from_group(
        state_view: &dyn StateView,
        address: &AccountAddress,
        group: &StructTag,
    ) -> StateViewResult<Option<Self>> {
        let rg = state_view
            .get_state_value_bytes(&StateKey::resource_group(address, group))?
            .map(|data| bcs::from_bytes::<std::collections::BTreeMap<StructTag, Vec<u8>>>(&data))
            .transpose()?;
        if let Some(group) = rg {
            if let Some(data) = group.get(&Self::struct_tag()) {
                return Ok(Some(bcs::from_bytes::<Self>(data)?));
            }
        }
        Ok(None)
    }
}

impl<T: MoveResource> MoveResourceExt for T {}
