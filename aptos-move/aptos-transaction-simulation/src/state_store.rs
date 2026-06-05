// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{genesis::GENESIS_CHANGE_SET_HEAD, Account, AccountData};
use anyhow::{anyhow, bail, Result};
use aptos_types::{
    account_config::{
        primary_apt_store, CoinStoreResource, FungibleStoreResource, ObjectCoreResource,
        ObjectGroupResource,
    },
    chain_id::ChainId,
    event::EventHandle,
    on_chain_config::{FeatureFlag, Features, OnChainConfig},
    state_store::{
        state_key::StateKey, state_slot::StateSlot, state_storage_usage::StateStorageUsage,
        state_value::StateValue, StateViewId, StateViewResult, TStateView,
    },
    transaction::Version,
    write_set::{TransactionWrite, WriteSet},
    AptosCoinType,
};
use bytes::Bytes;
use move_binary_format::{deserializer::DeserializerConfig, CompiledModule};
use move_core_types::{
    account_address::AccountAddress,
    language_storage::{ModuleId, StructTag},
    move_resource::{MoveResource, MoveStructType},
};
use parking_lot::RwLock;
use serde::Serialize;
use std::collections::{BTreeMap, HashMap};
/***************************************************************************************************
 * Traits
 *
 **************************************************************************************************/
/// 在 [`TStateView`] 只读能力之上增加本地状态写入和辅助查询的 trait。
///
/// 该接口让 simulation 可以统一操作本地内存状态、远端 fork 状态上的 delta，或测试自定义状态。
/// 它使用与 VM 相同的 `StateKey`、`StateValue`、`WriteSet` 编码，但不会触发真实 AptosDB 提交。
///
/// 交易模拟代码应优先依赖这个 trait，而不是某个具体 store，实现之间才能保持可迁移。
pub trait SimulationStateStore: TStateView<Key = StateKey> {
    /// 写入指定 `state_key` 对应的状态值。
    fn set_state_value(&self, state_key: StateKey, state_val: StateValue) -> Result<()>;
    /// 在本地 overlay 中删除指定 `state_key`。
    fn remove_state_value(&self, state_key: &StateKey) -> Result<()>;
    /// 批量应用 `WriteSet`，语义等同于按顺序执行其中每个 state write。
    fn apply_write_set(&self, write_set: &WriteSet) -> Result<()>;

    /// 将 Move resource 以 BCS 形式写入指定账号地址。
    ///
    /// Rust 类型必须实现 [`MoveResource`]，以便构造与链上资源一致的 `StateKey`。
    fn set_resource<R>(&self, addr: AccountAddress, resource: &R) -> Result<()>
    where
        R: MoveResource + Serialize,
    {
        let state_key = StateKey::resource_typed::<R>(&addr)?;

        self.set_state_value(
            state_key,
            StateValue::new_legacy(bcs::to_bytes(resource)?.into()),
        )
    }
    /// 从指定账号地址读取并反序列化 Move resource。
    ///
    /// 如果状态不存在返回 `None`；BCS 反序列化错误会作为模拟错误返回。
    fn get_resource<R: MoveResource>(&self, addr: AccountAddress) -> Result<Option<R>> {
        let state_key = StateKey::resource_typed::<R>(&addr)?;

        match self.get_state_value_bytes(&state_key)? {
            Some(blob) => Ok(Some(bcs::from_bytes::<R>(&blob)?)),
            None => Ok(None),
        }
    }
    /// 原地修改指定账号地址下的 Move resource。
    ///
    /// 该 helper 先读取、交给闭包修改，再写回本地 overlay；缺失资源会返回错误。
    fn modify_resource<R, F>(&self, addr: AccountAddress, modify: F) -> Result<()>
    where
        R: MoveResource + Serialize,
        F: FnOnce(&mut R) -> Result<()>,
    {
        let mut resource = match self.get_resource(addr)? {
            Some(resource) => resource,
            None => bail!("failed to modify resource -- resource does not exist"),
        };
        modify(&mut resource)?;
        self.set_resource(addr, &resource)
    }

    fn get_resource_group<G: MoveResource>(
        &self,
        addr: AccountAddress,
    ) -> Result<Option<BTreeMap<StructTag, Vec<u8>>>> {
        let state_key = StateKey::resource_group(&addr, &G::struct_tag());

        match self.get_state_value_bytes(&state_key)? {
            Some(blob) => Ok(Some(bcs::from_bytes(&blob)?)),
            None => Ok(None),
        }
    }

    fn set_resource_group<G: MoveResource>(
        &self,
        addr: AccountAddress,
        resource_group: &BTreeMap<StructTag, Vec<u8>>,
    ) -> Result<()> {
        self.set_state_value(
            StateKey::resource_group(&addr, &G::struct_tag()),
            StateValue::new_legacy(bcs::to_bytes(resource_group)?.into()),
        )
    }

    /// 写入一个 on-chain config。
    ///
    /// 该写入只影响当前 simulation store，不会触发 reconfiguration 或共识通知。
    fn set_on_chain_config<C>(&self, config: &C) -> Result<()>
    where
        C: OnChainConfig + Serialize,
    {
        self.set_state_value(
            StateKey::on_chain_config::<C>()?,
            StateValue::new_legacy(bcs::to_bytes(&config)?.into()),
        )
    }
    /// 读取一个 on-chain config。
    ///
    /// 读取失败通常表示基础状态没有初始化对应资源，或本地 delta 删除了该配置。
    fn get_on_chain_config<C>(&self) -> Result<C>
    where
        Self: Sized,
        C: OnChainConfig,
    {
        C::fetch_config(self).ok_or_else(|| {
            anyhow!(
                "failed to fetch on-chain config: {:?}",
                std::any::type_name::<C>()
            )
        })
    }
    /// 原地修改一个 on-chain config。
    ///
    /// 与 `set_on_chain_config` 一样，这只改变本地 overlay，不会自动执行任何 Move reconfiguration。
    fn modify_on_chain_config<C, F>(&self, modify: F) -> Result<()>
    where
        Self: Sized,
        C: OnChainConfig + Serialize,
        F: FnOnce(&mut C) -> Result<()>,
    {
        let mut config = self.get_on_chain_config::<C>()?;
        modify(&mut config)?;
        self.set_on_chain_config(&config)
    }

    /// 写入已序列化的 Move module blob。
    fn add_module_blob(&self, module_id: &ModuleId, blob: impl Into<Bytes>) -> Result<()> {
        self.set_state_value(
            StateKey::module_id(module_id),
            StateValue::new_legacy(blob.into()),
        )
    }
    /// 序列化并写入 Move module。
    fn add_module(&self, module: &CompiledModule) -> Result<()> {
        let mut blob = vec![];
        module.serialize(&mut blob)?;

        self.set_state_value(
            StateKey::module_id(&module.self_id()),
            StateValue::new_legacy(blob.into()),
        )
    }
    /// 读取并反序列化 Move module。
    ///
    /// 反序列化配置取自当前 on-chain feature flags，因此可以模拟不同 feature 版本下的模块格式限制。
    fn get_module(&self, module_id: &ModuleId) -> Result<Option<CompiledModule>>
    where
        Self: Sized,
    {
        let features = self.get_features()?;
        let deserializer_config = DeserializerConfig::new(
            features.get_max_binary_format_version(),
            features.get_max_identifier_size(),
        );

        let blob = match self.get_state_value_bytes(&StateKey::module_id(module_id))? {
            Some(bytes) => bytes,
            None => return Ok(None),
        };

        let m = CompiledModule::deserialize_with_config(&blob, &deserializer_config)?;

        Ok(Some(m))
    }

    /// 读取用于标识链网络的 [`ChainId`] 资源。
    fn get_chain_id(&self) -> Result<ChainId>
    where
        Self: Sized,
    {
        self.get_on_chain_config()
    }

    /// 写入用于标识链网络的 [`ChainId`] 资源。
    fn set_chain_id(&self, chain_id: ChainId) -> Result<()> {
        self.set_on_chain_config(&chain_id)
    }

    /// 读取链上 feature flags。
    fn get_features(&self) -> Result<Features>
    where
        Self: Sized,
    {
        self.get_on_chain_config()
    }

    /// 写入链上 feature flags。
    fn set_features(&self, features: Features) -> Result<()> {
        let bytes = bcs::to_bytes(&features)?;

        self.set_state_value(
            StateKey::resource(Features::address(), &Features::struct_tag()).unwrap(),
            StateValue::new_legacy(bytes.into()),
        )
    }

    /// 将 `AccountData` 转成 write set 后应用到当前 store。
    fn add_account_data(&self, account_data: &AccountData) -> Result<()> {
        let write_set = account_data.to_writeset();
        self.apply_write_set(&write_set)
    }

    /// 创建账号数据并写入当前 store。
    ///
    /// 余额资源类型由当前 feature flags 决定，可模拟 legacy coin store、fungible store
    /// 和 concurrent balance 的不同组合。
    fn store_and_fund_account(
        &self,
        account: Account,
        balance: u64,
        seq_num: u64,
    ) -> Result<AccountData>
    where
        Self: Sized,
    {
        let features: Features = self.get_on_chain_config().unwrap_or_default();
        let use_fa_balance = features.is_enabled(FeatureFlag::NEW_ACCOUNTS_DEFAULT_TO_FA_APT_STORE);
        let use_concurrent_balance =
            features.is_enabled(FeatureFlag::DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE);

        let data = AccountData::with_account(
            account,
            balance,
            seq_num,
            use_fa_balance,
            use_concurrent_balance,
        );

        self.add_account_data(&data)?;
        Ok(data)
    }

    /// 从 legacy coin store 读取账号 APT 余额。
    fn get_apt_balance_legacy(&self, address: AccountAddress) -> Result<u64> {
        let coin_store = match self.get_resource::<CoinStoreResource<AptosCoinType>>(address)? {
            Some(coin_store) => coin_store,
            None => return Ok(0),
        };

        Ok(coin_store.coin())
    }

    /// 从 primary fungible store 读取账号 APT 余额。
    fn get_apt_balance_fungible_store(&self, address: AccountAddress) -> Result<u64> {
        let primary_store_object_address = primary_apt_store(address);
        let resource_group =
            match self.get_resource_group::<ObjectGroupResource>(primary_store_object_address)? {
                Some(resource_group) => resource_group,
                None => return Ok(0),
            };
        let fungible_store: FungibleStoreResource =
            match resource_group.get(&FungibleStoreResource::struct_tag()) {
                Some(blob) => bcs::from_bytes(blob)?,
                None => return Ok(0),
            };

        Ok(fungible_store.balance)
    }

    /// 读取账号总 APT 余额。
    ///
    /// 返回值包含 legacy coin store 和 fungible store 两部分，便于跨迁移阶段模拟。
    fn get_apt_balance(&self, address: AccountAddress) -> Result<u64> {
        Ok(self.get_apt_balance_legacy(address)? + self.get_apt_balance_fungible_store(address)?)
    }

    /// 直接增加账号 fungible store 中的 APT 余额。
    ///
    /// 这是本地状态 patch，不会执行 mint、deposit 或事件逻辑。
    fn fund_apt_fungible_store(&self, address: AccountAddress, amount: u64) -> Result<(u64, u64)> {
        let primary_store_object_address = primary_apt_store(address);

        let mut resource_group = self
            .get_resource_group::<ObjectGroupResource>(primary_store_object_address)?
            .unwrap_or_else(BTreeMap::new);

        resource_group
            .entry(ObjectCoreResource::struct_tag())
            .or_insert(bcs::to_bytes(&ObjectCoreResource::new(
                address,
                false,
                EventHandle::new(
                    aptos_types::event::EventKey::new(0, primary_store_object_address),
                    0,
                ),
            ))?);

        let mut fungible_store = match resource_group.get(&FungibleStoreResource::struct_tag()) {
            Some(blob) => bcs::from_bytes(blob)?,
            None => FungibleStoreResource::new(AccountAddress::TEN, 0, false),
        };

        let before = fungible_store.balance;
        fungible_store.balance += amount;
        let after = fungible_store.balance;

        resource_group.insert(
            FungibleStoreResource::struct_tag(),
            bcs::to_bytes(&fungible_store)?,
        );

        self.set_resource_group::<ObjectGroupResource>(
            primary_store_object_address,
            &resource_group,
        )?;

        Ok((before, after))
    }
}

/***************************************************************************************************
 * Empty State View
 *
 **************************************************************************************************/
/// 不包含任何状态的基础 view。
///
/// 常作为纯本地 simulation 的 base；所有读都返回缺失，所有写都必须落在上层 delta 中。
#[derive(Debug, Clone)]
pub struct EmptyStateView;

impl TStateView for EmptyStateView {
    type Key = StateKey;

    fn get_state_value(&self, _state_key: &Self::Key) -> StateViewResult<Option<StateValue>> {
        Ok(None)
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }

    fn contains_state_value(&self, _state_key: &Self::Key) -> StateViewResult<bool> {
        Ok(false)
    }

    fn next_version(&self) -> Version {
        0
    }
}

/***************************************************************************************************
 * Either State View
 *
 **************************************************************************************************/
/// 在两种 `StateView` 实现之间做静态分发。
///
/// session 用它在本地空状态和远端 debugger state view 之间复用同一套 overlay 逻辑。
#[derive(Debug, Clone)]
pub enum EitherStateView<L, R> {
    Left(L),
    Right(R),
}

impl<L, R, K> TStateView for EitherStateView<L, R>
where
    L: TStateView<Key = K>,
    R: TStateView<Key = K>,
{
    type Key = K;

    fn id(&self) -> StateViewId {
        match self {
            Self::Left(l) => l.id(),
            Self::Right(r) => r.id(),
        }
    }

    fn get_state_slot(&self, state_key: &Self::Key) -> StateViewResult<StateSlot> {
        match self {
            Self::Left(l) => l.get_state_slot(state_key),
            Self::Right(r) => r.get_state_slot(state_key),
        }
    }

    fn get_state_value(&self, state_key: &Self::Key) -> StateViewResult<Option<StateValue>> {
        match self {
            Self::Left(l) => l.get_state_value(state_key),
            Self::Right(r) => r.get_state_value(state_key),
        }
    }

    fn get_state_value_bytes(&self, state_key: &Self::Key) -> StateViewResult<Option<Bytes>> {
        match self {
            Self::Left(l) => l.get_state_value_bytes(state_key),
            Self::Right(r) => r.get_state_value_bytes(state_key),
        }
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        match self {
            Self::Left(l) => l.get_usage(),
            Self::Right(r) => r.get_usage(),
        }
    }

    fn contains_state_value(&self, state_key: &Self::Key) -> StateViewResult<bool> {
        match self {
            Self::Left(l) => l.contains_state_value(state_key),
            Self::Right(r) => r.contains_state_value(state_key),
        }
    }

    fn next_version(&self) -> Version {
        match self {
            Self::Left(l) => l.next_version(),
            Self::Right(r) => r.next_version(),
        }
    }
}

/***************************************************************************************************
 * Delta State Store
 *
 **************************************************************************************************/

/// 在基础 state view 之上叠加本地变更的状态 store。
///
/// `states` 中的 `Some` 覆盖 base 中的值，`None` 表示本地删除。读路径总是先查本地 delta，
/// 未命中时才回退到 base，因此它适合在远端状态上进行可丢弃的交易模拟。
pub struct DeltaStateStore<V> {
    base: V,
    states: RwLock<HashMap<StateKey, Option<StateValue>>>,
}

impl<V> TStateView for DeltaStateStore<V>
where
    V: TStateView<Key = StateKey>,
{
    type Key = StateKey;

    fn get_state_slot(&self, state_key: &Self::Key) -> StateViewResult<StateSlot> {
        let value_opt = self.get_state_value(state_key)?.map(|value| (0, value));
        Ok(StateSlot::from_db_get(state_key.clone(), value_opt))
    }

    fn get_state_value(&self, state_key: &Self::Key) -> StateViewResult<Option<StateValue>> {
        if let Some(res) = self.states.read().get(state_key) {
            return Ok(res.clone());
        }
        self.base.get_state_value(state_key)
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        Ok(StateStorageUsage::Untracked)
    }

    fn contains_state_value(&self, state_key: &Self::Key) -> StateViewResult<bool> {
        match self.states.read().get(state_key) {
            Some(Some(_)) => return Ok(true),
            Some(None) => return Ok(false),
            None => (),
        }

        self.base.contains_state_value(state_key)
    }

    fn next_version(&self) -> Version {
        self.base.next_version()
    }
}

impl<V> SimulationStateStore for DeltaStateStore<V>
where
    V: TStateView<Key = StateKey>,
{
    fn set_state_value(&self, state_key: StateKey, state_val: StateValue) -> Result<()> {
        self.states.write().insert(state_key, Some(state_val));
        Ok(())
    }

    fn remove_state_value(&self, state_key: &StateKey) -> Result<()> {
        let mut states = self.states.write();

        match states.get_mut(state_key) {
            Some(val) => *val = None,
            None => {
                states.insert(state_key.clone(), None);
            },
        }

        Ok(())
    }

    fn apply_write_set(&self, write_set: &WriteSet) -> Result<()> {
        let mut states = self.states.write();

        for (state_key, write_op) in write_set.write_op_iter() {
            match write_op.as_state_value() {
                None => match states.get_mut(state_key) {
                    Some(val) => *val = None,
                    None => {
                        states.insert(state_key.clone(), None);
                    },
                },
                Some(state_val) => {
                    states.insert(state_key.clone(), Some(state_val));
                },
            }
        }

        Ok(())
    }
}

impl<V> DeltaStateStore<V> {
    /// 使用指定基础 view 创建空 delta store。
    pub fn new_with_base(base: V) -> Self {
        Self {
            base,
            states: RwLock::new(HashMap::new()),
        }
    }

    /// 使用指定基础 view 和一组初始覆盖值创建 delta store。
    pub fn new_with_base_and_state_values(
        base: V,
        state_vals: impl IntoIterator<Item = (StateKey, StateValue)>,
    ) -> Self {
        Self {
            base,
            states: RwLock::new(state_vals.into_iter().map(|(k, v)| (k, Some(v))).collect()),
        }
    }

    pub fn new_with_base_and_delta(base: V, delta: HashMap<StateKey, Option<StateValue>>) -> Self {
        Self {
            base,
            states: RwLock::new(delta),
        }
    }

    pub fn delta(&self) -> HashMap<StateKey, Option<StateValue>> {
        self.states.read().clone()
    }
}

impl<V> Clone for DeltaStateStore<V>
where
    V: Clone,
{
    fn clone(&self) -> Self {
        Self {
            base: self.base.clone(),
            states: RwLock::new(self.states.read().clone()),
        }
    }
}

/***************************************************************************************************
 * In Memory State Store
 *
 **************************************************************************************************/
/// 面向 simulation 的简单内存 key-value store。
///
/// 当前它是 [`DeltaStateStore<EmptyStateView>`] 的别名；这是实现细节，未来可能变化，但公开
/// API 会保持兼容。
pub type InMemoryStateStore = DeltaStateStore<EmptyStateView>;

impl InMemoryStateStore {
    /// 创建空的内存状态 store。
    pub fn new() -> Self {
        Self::new_with_base(EmptyStateView)
    }

    /// 用给定状态值创建内存状态 store。
    pub fn new_with_state_values(
        state_vals: impl IntoIterator<Item = (StateKey, StateValue)>,
    ) -> Self {
        Self::new_with_base_and_state_values(EmptyStateView, state_vals)
    }

    /// 从指定 Aptos genesis write set 创建内存状态 store。
    pub fn from_genesis(write_set: &WriteSet, chain_id: ChainId) -> Self {
        let state_store = Self::new();

        state_store.set_chain_id(chain_id).unwrap();
        state_store.apply_write_set(write_set).unwrap();

        state_store
    }

    /// 使用当前开发分支生成的 genesis 创建内存状态 store。
    pub fn from_head_genesis() -> Self {
        Self::from_genesis(GENESIS_CHANGE_SET_HEAD.write_set(), ChainId::test())
    }

    /// 转换为按 key 排序的状态映射，方便序列化和测试比较。
    pub fn to_btree_map(&self) -> BTreeMap<StateKey, StateValue> {
        self.states
            .read()
            .iter()
            .flat_map(|(k, v)| v.as_ref().map(|v| (k.clone(), v.clone())))
            .collect()
    }
}

impl Default for InMemoryStateStore {
    fn default() -> Self {
        Self::new()
    }
}

/***************************************************************************************************
 * Tests
 *
 **************************************************************************************************/
#[cfg(test)]
mod tests {
    use super::*;
    use proptest::{collection::vec, prelude::*};
    use std::collections::BTreeMap;

    /// 生成测试用 [`StateKey`] 的 strategy；当前使用最长 4 字节的 raw key。
    fn key_strategy() -> impl Strategy<Value = StateKey> {
        vec(any::<u8>(), 0..=4).prop_map(|bytes| StateKey::raw(&bytes))
    }

    /// 生成测试用 [`StateValue`] 的 strategy；当前使用最长 4 字节的 legacy value。
    fn val_strategy() -> impl Strategy<Value = StateValue> {
        vec(any::<u8>(), 0..=4).prop_map(|bytes| StateValue::new_legacy(bytes.into()))
    }

    /// 测试用的状态 store 操作。
    #[derive(Debug, Clone)]
    enum Op {
        Read(StateKey),
        Write(StateKey, StateValue),
        Delete(StateKey),
    }

    impl Arbitrary for Op {
        type Parameters = ();
        type Strategy = BoxedStrategy<Self>;

        fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
            prop_oneof![
                key_strategy().prop_map(Op::Read),
                (key_strategy(), val_strategy()).prop_map(|(key, val)| { Op::Write(key, val) }),
                key_strategy().prop_map(Op::Delete)
            ]
            .boxed()
        }
    }

    proptest! {
        /// 验证逐条写入 delta 的行为与直接写入基础 store 后读取一致。
        #[test]
        fn test_delta_state_store_has_correct_semantics(
            initial_state in vec((key_strategy(), val_strategy()), 0..=10),
            ops in vec(any::<Op>(), 1..100),
        ) {
            use Op::*;

            let base = InMemoryStateStore::new_with_state_values(initial_state);
            let raw = base.clone();
            let delta = DeltaStateStore::new_with_base(&base);

            for op in ops {
                match op {
                    Write(key, val) => {
                        raw.set_state_value(key.clone(), val.clone()).unwrap();
                        delta.set_state_value(key, val).unwrap();
                    }
                    Delete(key) => {
                        raw.remove_state_value(&key).unwrap();
                        delta.remove_state_value(&key).unwrap();
                    }
                    Read(key) => {
                        assert_eq!(raw.get_state_value(&key).unwrap(), delta.get_state_value(&key).unwrap());
                    }
                }
            }
        }

        /// 验证以 write set 形式写入 delta 的行为与直接写入基础 store 后读取一致。
        #[test]
        fn test_delta_state_store_has_correct_semantics_for_write_set(
            initial_state in vec((key_strategy(), val_strategy()), 0..=10),
            write_set_ops in vec((key_strategy(), prop::option::of(val_strategy())), 1..100),
            reads in vec(key_strategy(), 1..30),
        ) {
            let base = InMemoryStateStore::new_with_state_values(initial_state);
            let raw = base.clone();
            let delta = DeltaStateStore::new_with_base(&base);

            let write_set = WriteSet::new_for_test(write_set_ops);
            raw.apply_write_set(&write_set).unwrap();
            delta.apply_write_set(&write_set).unwrap();

            for key in reads {
                assert_eq!(raw.get_state_value(&key).unwrap(), delta.get_state_value(&key).unwrap());
            }
        }

        /// 验证 [`InMemoryStateStore`] 的行为等同于普通 key-value `BTreeMap`。
        #[test]
        fn test_in_memory_state_store_behaves_like_btree_map(ops in vec(any::<Op>(), 1..100)) {
            use Op::*;

            let mut map = BTreeMap::new();
            let store1 = InMemoryStateStore::new();
            let store2 = InMemoryStateStore::new();

            // store1 把所有写/删操作合成为一个 write set；读操作不产生状态变化。
            store1.apply_write_set(&WriteSet::new_for_test(ops.clone().into_iter().filter_map(|op| match op {
                Write(key, val) => Some((key, Some(val))),
                Delete(key) => Some((key, None)),
                Read(_) => None,
            }))).unwrap();

            // store2 和参考 `BTreeMap` 逐条应用操作，用来和批量 write set 路径对照。
            for op in ops {
                match op {
                    Write(key, val) => {
                        map.insert(key.clone(), val.clone());
                        store2.set_state_value(key, val).unwrap();
                    }
                    Delete(key) => {
                        map.remove(&key);
                        store2.remove_state_value(&key).unwrap();
                    }
                    Read(key) => {
                        assert_eq!(map.get(&key), store2.get_state_value(&key).unwrap().as_ref());
                    }
                }

                assert_eq!(map, store2.to_btree_map());
            }

            assert_eq!(map, store1.to_btree_map());
        }
    }
}
