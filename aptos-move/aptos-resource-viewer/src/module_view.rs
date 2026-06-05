// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::anyhow;
use aptos_logger::info;
use aptos_types::{
    on_chain_config::{Features, OnChainConfig},
    state_store::{state_key::StateKey, state_value::StateValue, StateView, StateViewId},
    vm::modules::AptosModuleExtension,
};
use aptos_vm_environment::{
    environment::AptosEnvironment, prod_configs::aptos_prod_deserializer_config,
};
use aptos_vm_logging::log_schema::AdapterLogSchema;
use hashbrown::Equivalent;
use move_binary_format::{
    deserializer::DeserializerConfig,
    errors::{Location, PartialVMError, VMResult},
    CompiledModule,
};
use move_bytecode_utils::compiled_module_viewer::CompiledModuleView;
use move_core_types::{
    account_address::AccountAddress, identifier::IdentStr, language_storage::ModuleId,
    vm_status::StatusCode,
};
use move_vm_runtime::{
    Module, ModuleStorage, NoOpLayoutCache, RuntimeEnvironment, WithRuntimeEnvironment,
};
use move_vm_types::{
    code::{ModuleCache, ModuleCode, ModuleCodeBuilder, UnsyncModuleCache},
    module_storage_error,
};
use std::{cell::RefCell, collections::HashMap, hash::Hash, sync::Arc};

/// 基于 `StateView` 的轻量模块查看器，供 resource viewer 反序列化和注解类型使用。
///
/// 这里的缓存只保存已从状态读取并反序列化的 `CompiledModule`，避免同一次静态查看中
/// 反复读取模块字节。它不持有 VM runtime 状态，也不提供执行期的模块发布/校验语义。
pub struct ModuleView<'a, S> {
    module_cache: RefCell<HashMap<ModuleId, Arc<CompiledModule>>>,
    deserializer_config: DeserializerConfig,
    state_view: &'a S,
}

impl<'a, S: StateView> ModuleView<'a, S> {
    pub fn new(state_view: &'a S) -> Self {
        let features = Features::fetch_config(state_view).unwrap_or_default();
        let deserializer_config = aptos_prod_deserializer_config(&features);

        Self {
            module_cache: RefCell::new(HashMap::new()),
            deserializer_config,
            state_view,
        }
    }
}

impl<S: StateView> CompiledModuleView for ModuleView<'_, S> {
    type Item = Arc<CompiledModule>;

    fn view_compiled_module(&self, module_id: &ModuleId) -> anyhow::Result<Option<Self::Item>> {
        let mut module_cache = self.module_cache.borrow_mut();
        if let Some(module) = module_cache.get(module_id) {
            return Ok(Some(module.clone()));
        }

        let state_key = StateKey::module_id(module_id);
        Ok(
            match self
                .state_view
                .get_state_value_bytes(&state_key)
                .map_err(|e| anyhow!("Error retrieving module {:?}: {:?}", module_id, e))?
            {
                Some(bytes) => {
                    let compiled_module =
                        CompiledModule::deserialize_with_config(&bytes, &self.deserializer_config)
                            .map_err(|status| {
                                anyhow!(
                                    "Module {:?} deserialize with error code {:?}",
                                    module_id,
                                    status
                                )
                            })?;

                    let compiled_module = Arc::new(compiled_module);
                    module_cache.insert(module_id.clone(), compiled_module.clone());
                    Some(compiled_module)
                },
                None => None,
            },
        )
    }
}

/// 表示用于校验或查看的状态快照，包含原始状态、模块缓存和执行环境配置。
///
/// 这个结构会复用 VM 的 `ModuleStorage`/`ModuleCache` 接口，以便按需构建已反序列化
/// 或已验证的模块；但状态快照是否仍然新鲜由持有者负责。调用者在切换快照后需要选择
/// 只重置 `state_view`，还是同时重建环境和清空缓存。
pub struct CachedModuleView<S> {
    /// 用于校验或查看的原始状态快照。
    pub state_view: S,
    /// 保存执行配置和 runtime environment；配置来自当前状态快照。
    pub environment: AptosEnvironment,
    /// 带版本号的 Move 模块缓存，保存已反序列化和已验证的模块。
    ///
    /// 版本号来自状态槽版本。读取缓存命中后仍会对照当前 `StateView` 的版本；如果链上
    /// 已提交更新的模块字节，则重新反序列化并写回缓存。这个检测只覆盖模块字节变化，
    /// 不自动代表 Aptos environment 本身也已重新构建。
    pub module_cache:
        UnsyncModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension, usize>,
}

impl<S: StateView> CachedModuleView<S> {
    /// 基于状态快照创建新的查看状态，同时初始化空模块缓存和来自该状态的 VM 配置。
    pub fn new(state_view: S) -> Self {
        info!(
            AdapterLogSchema::new(state_view.id(), 0),
            "Validation environment and module cache created"
        );
        let environment = AptosEnvironment::new(&state_view);
        Self {
            state_view,
            environment,
            module_cache: UnsyncModuleCache::empty(),
        }
    }

    /// 将状态快照替换为新的 `state_view`，但不清空模块缓存，也不重建 VM 环境。
    ///
    /// 后续模块读取会用状态槽版本检测已缓存模块是否过期；如果新快照还需要新的链上配置，
    /// 调用者应使用 [`Self::reset_all`]。
    pub fn reset_state_view(&mut self, state_view: S) {
        self.state_view = state_view;
    }

    /// 返回当前 state view ID，供调用者判断它是否能和其他 state view 一起使用。
    pub fn state_view_id(&self) -> StateViewId {
        self.state_view.id()
    }

    /// 将状态整体切换到新快照，同时清空模块缓存并用新状态重建 VM 环境。
    pub fn reset_all(&mut self, state_view: S) {
        self.state_view = state_view;
        self.environment = AptosEnvironment::new(&self.state_view);
        self.module_cache = UnsyncModuleCache::empty();
    }

    fn try_override_bytes_and_deserialized_into_compiled_module_with_ext(
        &self,
        mut state_value: StateValue,
        address: &AccountAddress,
        name: &IdentStr,
    ) -> VMResult<(CompiledModule, Arc<AptosModuleExtension>)> {
        // TODO: 等 mainnet framework 使用新的 option module 后移除这个覆盖逻辑。
        if let Some(bytes) = self
            .runtime_environment()
            .get_module_bytes_override(address, name)
        {
            state_value.set_bytes(bytes);
        }
        let compiled_module = self
            .environment
            .runtime_environment()
            .deserialize_into_compiled_module(state_value.bytes())?;
        let extension = Arc::new(AptosModuleExtension::new(state_value));
        Ok((compiled_module, extension))
    }
}

impl<S: StateView> NoOpLayoutCache for CachedModuleView<S> {}

impl<S> WithRuntimeEnvironment for CachedModuleView<S> {
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        self.environment.runtime_environment()
    }
}

impl<S: StateView> ModuleCache for CachedModuleView<S> {
    type Deserialized = CompiledModule;
    type Extension = AptosModuleExtension;
    type Key = ModuleId;
    type Verified = Module;
    type Version = usize;

    fn insert_deserialized_module(
        &self,
        key: Self::Key,
        deserialized_code: Self::Deserialized,
        extension: Arc<Self::Extension>,
        version: Self::Version,
    ) -> VMResult<Arc<ModuleCode<Self::Deserialized, Self::Verified, Self::Extension>>> {
        self.module_cache
            .insert_deserialized_module(key, deserialized_code, extension, version)
    }

    fn insert_verified_module(
        &self,
        key: Self::Key,
        verified_code: Self::Verified,
        extension: Arc<Self::Extension>,
        version: Self::Version,
    ) -> VMResult<Arc<ModuleCode<Self::Deserialized, Self::Verified, Self::Extension>>> {
        self.module_cache
            .insert_verified_module(key, verified_code, extension, version)
    }

    fn get_module_or_build_with<Q>(
        &self,
        key: &Q,
        builder: &dyn ModuleCodeBuilder<
            Key = Self::Key,
            Deserialized = Self::Deserialized,
            Verified = Self::Verified,
            Extension = Self::Extension,
        >,
    ) -> VMResult<
        Option<(
            Arc<ModuleCode<Self::Deserialized, Self::Verified, Self::Extension>>,
            Self::Version,
        )>,
    >
    where
        Q: Hash + Equivalent<Self::Key>,
        Self::Key: for<'a> From<&'a Q>,
    {
        let (module, version) = match self.module_cache.get_module_or_build_with(key, builder)? {
            None => {
                return Ok(None);
            },
            Some(module_and_version) => module_and_version,
        };

        // 从当前状态读取真实存在的状态槽版本和值，用它判断缓存中的模块是否过期。
        let key: Self::Key = Self::Key::from(key);
        let state_slot = self
            .state_view
            .get_state_slot(&StateKey::module_id(&key))
            .map_err(|err| module_storage_error!(key.address(), key.name(), err))?;
        let (value_version, state_value) = match state_slot.into_state_value_and_version_opt() {
            Some((value_version, state_value)) => (value_version as usize, state_value),
            None => {
                return Err(
                    PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                        .with_message(format!(
                            "Module {}::{} cannot be found in storage, but exists in cache",
                            key.address(),
                            key.name()
                        ))
                        .finish(Location::Undefined),
                )
            },
        };
        // 反序列化只依赖本地配置，因此这里仅检测模块字节是否变化。若要让已验证模块也
        // 对链上配置变化完全敏感，还需要额外检测 Aptos environment 是否过期。
        Ok(if version == value_version {
            Some((module, version))
        } else {
            let (compiled_module, extension) = self
                .try_override_bytes_and_deserialized_into_compiled_module_with_ext(
                    state_value,
                    key.address(),
                    key.name(),
                )?;

            let new_version = value_version;
            let new_module_code = self.module_cache.insert_deserialized_module(
                key.clone(),
                compiled_module,
                extension,
                new_version,
            )?;
            Some((new_module_code, new_version))
        })
    }

    fn num_modules(&self) -> usize {
        self.module_cache.num_modules()
    }
}
impl<S: StateView> CompiledModuleView for CachedModuleView<S> {
    type Item = Arc<CompiledModule>;

    fn view_compiled_module(&self, module_id: &ModuleId) -> anyhow::Result<Option<Self::Item>> {
        Ok(self.unmetered_get_deserialized_module(module_id.address(), module_id.name())?)
    }
}

impl<S: StateView> ModuleCodeBuilder for CachedModuleView<S> {
    type Deserialized = CompiledModule;
    type Extension = AptosModuleExtension;
    type Key = ModuleId;
    type Verified = Module;

    fn build(
        &self,
        key: &Self::Key,
    ) -> VMResult<Option<ModuleCode<Self::Deserialized, Self::Verified, Self::Extension>>> {
        let state_value = match self
            .state_view
            .get_state_value(&StateKey::module_id(key))
            .map_err(|err| module_storage_error!(key.address(), key.name(), err))?
        {
            Some(state_value) => state_value,
            None => return Ok(None),
        };
        let (compiled_module, extension) = self
            .try_override_bytes_and_deserialized_into_compiled_module_with_ext(
                state_value,
                key.address(),
                key.name(),
            )?;
        let module = ModuleCode::from_deserialized(compiled_module, extension);
        Ok(Some(module))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use aptos_types::state_store::{state_slot::StateSlot, state_value::StateValue, MockStateView};
    use move_binary_format::file_format::empty_module_with_dependencies_and_friends;
    use move_core_types::ident_str;
    use move_vm_runtime::ModuleStorage;
    use std::collections::HashMap;

    fn module_state_value(module: CompiledModule) -> StateValue {
        let mut bytes = vec![];
        module.serialize(&mut bytes).unwrap();
        StateValue::new_legacy(bytes.into())
    }

    #[test]
    fn test_module_cache_consistency() {
        // 状态中先放入 3 个模块。
        let a =
            empty_module_with_dependencies_and_friends("a", vec![], vec![]).set_default_version();
        let b =
            empty_module_with_dependencies_and_friends("b", vec![], vec![]).set_default_version();
        let c =
            empty_module_with_dependencies_and_friends("c", vec![], vec![]).set_default_version();

        let state_view = MockStateView::new(HashMap::from([
            (
                StateKey::module_id(&a.self_id()),
                module_state_value(a.clone()),
            ),
            (
                StateKey::module_id(&b.self_id()),
                module_state_value(b.clone()),
            ),
            (
                StateKey::module_id(&c.self_id()),
                module_state_value(c.clone()),
            ),
        ]));
        let mut state = CachedModuleView::new(state_view);
        assert_eq!(state.module_cache.num_modules(), 0);

        assert!(state
            .unmetered_get_deserialized_module(&AccountAddress::ZERO, ident_str!("d"))
            .unwrap()
            .is_none());
        assert_eq!(
            &a,
            state
                .unmetered_get_deserialized_module(a.self_addr(), a.self_name())
                .unwrap()
                .unwrap()
                .as_ref()
        );
        assert_eq!(
            &c,
            state
                .unmetered_get_deserialized_module(c.self_addr(), c.self_name())
                .unwrap()
                .unwrap()
                .as_ref()
        );

        assert_eq!(state.module_cache.num_modules(), 2);
        assert_eq!(state.module_cache.get_module_version(&a.self_id()), Some(0));
        assert_eq!(state.module_cache.get_module_version(&b.self_id()), None);
        assert_eq!(state.module_cache.get_module_version(&c.self_id()), Some(0));

        // 修改模块 "a" 的依赖，并新增模块 "d"。
        let d =
            empty_module_with_dependencies_and_friends("d", vec![], vec![]).set_default_version();
        let a_new = empty_module_with_dependencies_and_friends("a", vec!["b", "c"], vec![])
            .set_default_version();
        assert_ne!(&a, &a_new);

        let key_a = StateKey::module_id(&a_new.self_id());
        let key_d = StateKey::module_id(&d.self_id());
        let key_b = StateKey::module_id(&b.self_id());
        let key_c = StateKey::module_id(&c.self_id());
        let new_state_view = MockStateView::new_with_state_slot(HashMap::from([
            // 新代码：
            (
                key_a.clone(),
                StateSlot::from_db_get(key_a, Some((1, module_state_value(a_new.clone())))),
            ),
            (
                key_d.clone(),
                StateSlot::from_db_get(key_d, Some((0, module_state_value(d.clone())))),
            ),
            // 旧代码：
            (
                key_b.clone(),
                StateSlot::from_db_get(key_b, Some((0, module_state_value(b.clone())))),
            ),
            (
                key_c.clone(),
                StateSlot::from_db_get(key_c, Some((0, module_state_value(c.clone())))),
            ),
        ]));
        state.reset_state_view(new_state_view);

        // 模块 "a" 应返回新代码版本。
        assert_eq!(
            &a_new,
            state
                .unmetered_get_deserialized_module(a_new.self_addr(), a_new.self_name())
                .unwrap()
                .unwrap()
                .as_ref()
        );
        assert_eq!(
            &d,
            state
                .unmetered_get_deserialized_module(d.self_addr(), d.self_name())
                .unwrap()
                .unwrap()
                .as_ref()
        );

        assert_eq!(state.module_cache.num_modules(), 3);
        assert_eq!(state.module_cache.get_module_version(&a.self_id()), Some(1));
        assert_eq!(state.module_cache.get_module_version(&c.self_id()), Some(0));
        assert_eq!(state.module_cache.get_module_version(&d.self_id()), Some(0));

        // 获取已验证模块，同时加载传递闭包中的模块 "b" 和 "c"。
        assert!(state
            .unmetered_get_eagerly_verified_module(a_new.self_addr(), a_new.self_name())
            .unwrap()
            .is_some());
        assert_eq!(state.module_cache.num_modules(), 4);
        assert_eq!(state.module_cache.get_module_version(&a.self_id()), Some(1));
        assert_eq!(state.module_cache.get_module_version(&b.self_id()), Some(0));
        assert_eq!(state.module_cache.get_module_version(&c.self_id()), Some(0));
        assert_eq!(state.module_cache.get_module_version(&d.self_id()), Some(0));
    }
}
