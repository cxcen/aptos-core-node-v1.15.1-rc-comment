// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    code_cache_global::GlobalModuleCache,
    counters::{
        GLOBAL_LAYOUT_CACHE_NUM_ENTRIES, GLOBAL_MODULE_CACHE_NUM_MODULES,
        GLOBAL_MODULE_CACHE_SIZE_IN_BYTES, NUM_INTERNED_MODULE_IDS, NUM_INTERNED_TYPES,
        NUM_INTERNED_TYPE_VECS, STRUCT_NAME_INDEX_MAP_NUM_ENTRIES,
    },
};
use aptos_gas_schedule::gas_feature_versions::RELEASE_V1_34;
use aptos_types::{
    block_executor::{
        config::BlockExecutorModuleCacheLocalConfig,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    error::PanicError,
    state_store::StateView,
    vm::modules::AptosModuleExtension,
};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_types::module_and_script_storage::AsAptosCodeStorage;
use cfg_if::cfg_if;
use move_binary_format::{
    errors::{Location, VMError},
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress, ident_str, language_storage::ModuleId, vm_status::VMStatus,
};
use move_vm_runtime::{Module, ModuleStorage, RuntimeEnvironment, WithRuntimeEnvironment};
use move_vm_types::code::WithSize;
use parking_lot::{Mutex, MutexGuard};
use std::{hash::Hash, ops::Deref, sync::Arc};

/// 用指定消息触发告警；测试模式下改为输出到标准输出，避免测试依赖告警基础设施。
macro_rules! alert_or_println {
    ($($arg:tt)*) => {
        if cfg!(any(test, feature = "testing")) {
            println!($($arg)*)
        } else {

            use aptos_vm_logging::{alert, prelude::CRITICAL_ERRORS};
            use aptos_logger::error;
            alert!($($arg)*);
        }
    };
}

#[cfg(fuzzing)]
/// fuzzing 使用的全局模块 hot cache 快照，用于比较同一 block 的并行和顺序执行。
/// 它在首次执行 block 前捕获 cache 状态，并在执行后回滚。
pub type ModuleHotCacheSnapshot =
    GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>;

/// 管理模块 cache 和执行环境，必要时跨多个连续 block 复用。
pub struct ModuleCacheManager<K, D, V, E> {
    /// 记录上一批已执行交易的元数据。下一批交易开始前会用它检查执行历史是否连续，避免把
    /// 非线性的状态切片复用到同一个 hot cache 生命周期中。
    transaction_slice_metadata: TransactionSliceMetadata,

    /// 当前执行环境，初始为 [None]。只要链上配置和 verifier 环境不变，就可以跨多个 block
    /// 复用。
    environment: Option<AptosEnvironment>,
    /// 并行 block 执行可使用的模块 hot cache，初始为空。manager 负责保证它与执行环境和状态
    /// 切片保持同步。
    module_cache: GlobalModuleCache<K, D, V, E>,
}

impl<K, D, V, E> ModuleCacheManager<K, D, V, E>
where
    K: Hash + Eq + Clone,
    V: Deref<Target = Arc<D>>,
    E: WithSize,
{
    /// 返回一个处于空 cache、未知元数据状态的新 manager。
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            transaction_slice_metadata: TransactionSliceMetadata::unknown(),
            environment: None,
            module_cache: GlobalModuleCache::empty(),
        }
    }

    /// 检查 manager 是否可用于即将执行的交易切片。
    ///
    /// 处理顺序：
    /// 1. 如果上一批交易元数据不是当前切片的直接前驱，清空模块 cache 和执行环境。
    /// 2. 记录新的切片元数据。
    /// 3. 检查执行环境是否已设置且仍一致；发生变化时重建环境并清空模块 cache。
    /// 4. 检查 type/module/layout 等 cache 大小，超过本地配置上限时清空对应 cache。
    fn check_ready(
        &mut self,
        storage_environment: AptosEnvironment,
        config: &BlockExecutorModuleCacheLocalConfig,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<(), VMStatus> {
        // 非连续交易切片不能共享 hot cache，否则可能把旧状态版本的模块带入新执行。
        if !transaction_slice_metadata.is_immediately_after(&self.transaction_slice_metadata) {
            self.module_cache.flush_all_caches();
            self.environment = None;
        }
        // 记录当前交易切片元数据，供下一次 check_ready 判断连续性。
        self.transaction_slice_metadata = transaction_slice_metadata;

        // 然后检查执行环境。未设置或与存储读出的环境不一致时，重置环境并清空模块 cache。
        let environment_requires_update = self.environment.as_ref() != Some(&storage_environment);
        if environment_requires_update {
            if storage_environment.gas_feature_version() >= RELEASE_V1_34 {
                let flush_verifier_cache = self.environment.as_ref().is_none_or(|e| {
                    e.verifier_config_hash() != storage_environment.verifier_config_hash()
                });
                if flush_verifier_cache {
                    // verifier 配置变化时，Move VM 静态 verifier cache 也必须一起清空。
                    RuntimeEnvironment::flush_verified_module_cache();
                }
            }

            self.environment = Some(storage_environment);
            self.module_cache.flush_all_caches();
        }

        let environment = self.environment.as_ref().expect("Environment must be set");
        let runtime_environment = environment.runtime_environment();
        RuntimeEnvironment::log_verified_cache_size();

        let num_interned_struct_names = runtime_environment
            .struct_name_index_map_size()
            .map_err(|err| err.finish(Location::Undefined).into_vm_status())?;
        STRUCT_NAME_INDEX_MAP_NUM_ENTRIES.set(num_interned_struct_names as i64);
        let num_interned_tys = runtime_environment.ty_pool().num_interned_tys();
        NUM_INTERNED_TYPES.set(num_interned_tys as i64);
        let num_interned_ty_vecs = runtime_environment.ty_pool().num_interned_ty_vecs();
        NUM_INTERNED_TYPE_VECS.set(num_interned_ty_vecs as i64);
        let num_interned_module_ids = runtime_environment.module_id_pool().len();
        NUM_INTERNED_MODULE_IDS.set(num_interned_module_ids as i64);

        if num_interned_module_ids > config.max_interned_module_ids
            || num_interned_struct_names > config.max_struct_name_index_map_num_entries
            || num_interned_tys > config.max_interned_tys
            || num_interned_ty_vecs > config.max_interned_ty_vecs
        {
            // 任一 intern cache 过大时清空全部 runtime/cache 状态。某些 cache 会保存来自其他
            // intern pool 的数据引用，局部清空会留下跨 pool 的陈旧派生结果。
            runtime_environment.flush_all_caches();
            self.module_cache.flush_all_caches();
        }

        let module_cache_size_in_bytes = self.module_cache.size_in_bytes();
        GLOBAL_MODULE_CACHE_SIZE_IN_BYTES.set(module_cache_size_in_bytes as i64);
        GLOBAL_MODULE_CACHE_NUM_MODULES.set(self.module_cache.num_modules() as i64);

        // 模块 hot cache 超出大小上限时，连同 layout 一起清空。
        if module_cache_size_in_bytes > config.max_module_cache_size_in_bytes {
            self.module_cache.flush_all_caches();
        }

        // layout 条目过多时只清空 layout cache，保留 verified module hot cache。
        let num_layout_entries = self.module_cache.num_cached_layouts();
        GLOBAL_LAYOUT_CACHE_NUM_ENTRIES.set(num_layout_entries as i64);
        if num_layout_entries > config.max_layout_cache_size {
            self.module_cache.flush_layout_cache();
        }

        Ok(())
    }
}

/// Aptos block executor 使用的模块 cache manager。
///
/// 外层 `Mutex` 保证同一时间只有一个执行入口能独占更新环境和全局模块 cache；拿不到锁的执行
/// 会退回线程本地空 cache，不阻塞其他 block 执行。
pub struct AptosModuleCacheManager {
    inner: Mutex<ModuleCacheManager<ModuleId, CompiledModule, Module, AptosModuleExtension>>,
}

impl AptosModuleCacheManager {
    /// 返回默认空状态的 manager。
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: Mutex::new(ModuleCacheManager::new()),
        }
    }

    /// 尝试锁住 manager。
    ///
    /// 成功后会检查并刷新 cache/环境状态；失败时返回带空模块 cache 的
    /// [AptosModuleCacheManagerGuard::None]，让执行继续走无共享 hot cache 的路径。
    fn try_lock_inner(
        &self,
        state_view: &impl StateView,
        config: &BlockExecutorModuleCacheLocalConfig,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<AptosModuleCacheManagerGuard<'_>, VMStatus> {
        // 从 storage view 读取当前执行环境。
        let storage_environment =
            AptosEnvironment::new_with_delayed_field_optimization_enabled(&state_view);

        Ok(match self.inner.try_lock() {
            Some(mut guard) => {
                guard.check_ready(storage_environment, config, transaction_slice_metadata)?;
                AptosModuleCacheManagerGuard::Guard { guard }
            },
            None => {
                alert_or_println!("Locking module cache manager failed, fallback to empty caches");

                // 获取锁失败时使用当前 storage environment 和空的线程本地模块 cache。
                AptosModuleCacheManagerGuard::None {
                    environment: storage_environment,
                    module_cache: GlobalModuleCache::empty(),
                }
            },
        })
    }

    /// 通过 [AptosModuleCacheManager::try_lock_inner] 获取 guard。
    ///
    /// 如果模块 cache 为空且配置开启预取，会把 Aptos framework 预加载进 hot cache，降低冷启动
    /// 成本。
    pub fn try_lock(
        &self,
        state_view: &impl StateView,
        config: &BlockExecutorModuleCacheLocalConfig,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<AptosModuleCacheManagerGuard<'_>, VMStatus> {
        let mut guard = self.try_lock_inner(state_view, config, transaction_slice_metadata)?;

        // 为避免冷启动，预取 framework code。只要配置开启预取，block 执行就不会以 0 模块
        // hot cache 开始。
        if guard.module_cache().num_modules() == 0 && config.prefetch_framework_code {
            prefetch_aptos_framework(state_view, &mut guard).map_err(|err| {
                alert_or_println!("Failed to load Aptos framework to module cache: {:?}", err);
                VMError::from(err).into_vm_status()
            })?;
        }

        Ok(guard)
    }
}

/// 从 [AptosModuleCacheManager] 获取的 guard。
///
/// 两个变体分别表示成功持有共享 manager 锁，以及获取失败后使用临时空 cache 的 fallback。
pub enum AptosModuleCacheManagerGuard<'a> {
    /// 持有 [AptosModuleCacheManager] 的锁，对共享环境和模块 cache 具有独占访问权。
    Guard {
        guard: MutexGuard<
            'a,
            ModuleCacheManager<ModuleId, CompiledModule, Module, AptosModuleExtension>,
        >,
    },
    /// 没有可用 manager，或获取锁失败；此时环境和模块 cache 只属于当前执行。
    None {
        environment: AptosEnvironment,
        module_cache: GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>,
    },
}

impl AptosModuleCacheManagerGuard<'_> {
    /// 返回执行环境引用。`Guard` 变体要求环境已经设置，否则说明 manager 状态不变量被破坏。
    pub fn environment(&self) -> &AptosEnvironment {
        use AptosModuleCacheManagerGuard::*;
        match self {
            Guard { guard } => guard
                .environment
                .as_ref()
                .expect("Guard always has environment set"),
            None { environment, .. } => environment,
        }
    }

    /// 返回模块 cache 引用。
    pub fn module_cache(
        &self,
    ) -> &GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension> {
        use AptosModuleCacheManagerGuard::*;
        match self {
            Guard { guard } => &guard.module_cache,
            None { module_cache, .. } => module_cache,
        }
    }

    /// 返回模块 cache 的可变引用；只有持有 guard 或临时 fallback cache 时才允许修改。
    pub fn module_cache_mut(
        &mut self,
    ) -> &mut GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension> {
        use AptosModuleCacheManagerGuard::*;
        match self {
            Guard { guard } => &mut guard.module_cache,
            None { module_cache, .. } => module_cache,
        }
    }

    /// 构造带空模块 cache 和默认环境的 [AptosModuleCacheManagerGuard::None]，仅供测试使用。
    #[cfg(test)]
    pub(crate) fn none() -> Self {
        use aptos_types::state_store::MockStateView;
        Self::none_for_state_view(&MockStateView::empty())
    }

    /// 构造带空模块 cache、且环境来自指定 state view 的 `None` guard，仅供测试使用。
    #[cfg(test)]
    pub(crate) fn none_for_state_view(state_view: &impl StateView) -> Self {
        AptosModuleCacheManagerGuard::None {
            environment: AptosEnvironment::new(state_view),
            module_cache: GlobalModuleCache::empty(),
        }
    }

    /// 对当前全局模块 hot cache 做浅快照，仅 fuzzing 可用。快照与原 cache 共享底层 `Arc`
    /// 模块 code。
    #[cfg(fuzzing)]
    pub fn snapshot_hot_cache(&self) -> ModuleHotCacheSnapshot {
        self.module_cache().clone_for_fuzzing()
    }

    /// 将全局模块 hot cache 回滚到先前捕获的快照，仅 fuzzing 可用。
    #[cfg(fuzzing)]
    pub fn rollback_hot_cache(&mut self, snapshot: ModuleHotCacheSnapshot) {
        *self.module_cache_mut() = snapshot;
    }
}

/// 如果 Aptos framework 存在，则从 storage 加载 `transaction_validation.move` 及其传递依赖，
/// 并写入给定模块 cache。任何加载失败都会返回 panic error。
fn prefetch_aptos_framework(
    state_view: &impl StateView,
    guard: &mut AptosModuleCacheManagerGuard,
) -> Result<(), PanicError> {
    let code_storage = state_view.as_aptos_code_storage(guard.environment());

    // 不变量：如果 storage 中存在 framework code，会验证并缓存其传递闭包以避免冷启动。
    // 从 metering 角度看，这些模块都位于特殊地址，因此这里不需要计费。
    cfg_if! {
        if #[cfg(fuzzing)] {
            let maybe_loaded = code_storage
                .unmetered_get_module_skip_verification(&AccountAddress::ONE, ident_str!("transaction_validation"))
                .map_err(|err| {
                    PanicError::CodeInvariantError(format!("Unable to fetch Aptos framework: {:?}", err))
                })?;
        } else {
            let maybe_loaded = code_storage
                .unmetered_get_eagerly_verified_module(&AccountAddress::ONE, ident_str!("transaction_validation"))
                .map_err(|err| {
                    PanicError::CodeInvariantError(format!("Unable to fetch Aptos framework: {:?}", err))
                })?;
        }
    }

    if maybe_loaded.is_some() {
        // framework 已经加载；把 code storage 本地 cache 中的 verified modules 转存到全局 cache。
        let verified_module_code_iter = code_storage.into_verified_module_code_iter()?;
        guard
            .module_cache_mut()
            .insert_verified(verified_module_code_iter)?;
    }
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_transaction_simulation::InMemoryStateStore;
    use aptos_types::{
        on_chain_config::{FeatureFlag, Features, OnChainConfig},
        state_store::{state_key::StateKey, state_value::StateValue, MockStateView},
    };
    use claims::assert_ok;
    use move_core_types::{ability::AbilitySet, identifier::Identifier};
    use move_vm_types::{
        code::{mock_verified_code, MockDeserializedCode, MockExtension, MockVerifiedCode},
        loaded_data::{
            runtime_types::{AbilityInfo, StructIdentifier, Type},
            struct_name_indexing::StructNameIndex,
        },
    };
    use std::{
        collections::HashMap,
        sync::atomic::{AtomicU64, Ordering},
    };

    #[test]
    fn test_prefetch_existing_aptos_framework() {
        let state_view = InMemoryStateStore::from_head_genesis();

        let mut guard = AptosModuleCacheManagerGuard::none_for_state_view(&state_view);
        assert_eq!(guard.module_cache().num_modules(), 0);

        let result = prefetch_aptos_framework(&state_view, &mut guard);
        assert!(result.is_ok());
        assert!(guard.module_cache().num_modules() > 0);
    }

    #[test]
    fn test_prefetch_non_existing_aptos_framework() {
        let state_view = MockStateView::empty();

        let mut guard = AptosModuleCacheManagerGuard::none_for_state_view(&state_view);
        assert_eq!(guard.module_cache().num_modules(), 0);

        let result = prefetch_aptos_framework(&state_view, &mut guard);
        assert!(result.is_ok());
        assert_eq!(guard.module_cache().num_modules(), 0);
    }

    fn add_struct_identifier<K, D, V, E>(
        manager: &mut ModuleCacheManager<K, D, V, E>,
        name: &str,
    ) -> StructNameIndex
    where
        K: Hash + Eq + Clone,
        V: Deref<Target = Arc<D>>,
        E: WithSize,
    {
        let runtime_environment = manager.environment.as_mut().unwrap().runtime_environment();

        let module_id = ModuleId::new(AccountAddress::ZERO, Identifier::new("m").unwrap());

        assert_ok!(
            runtime_environment.struct_name_to_idx_for_test(StructIdentifier::new(
                runtime_environment.module_id_pool(),
                module_id,
                Identifier::new(name).unwrap()
            ))
        )
    }

    fn add_module_identifier<K, D, V, E>(manager: &mut ModuleCacheManager<K, D, V, E>, name: &str)
    where
        K: Hash + Eq + Clone,
        V: Deref<Target = Arc<D>>,
        E: WithSize,
    {
        let runtime_environment = manager.environment.as_mut().unwrap().runtime_environment();
        let module_id = ModuleId::new(AccountAddress::ZERO, Identifier::new(name).unwrap());
        runtime_environment.module_id_pool().intern(module_id);
    }

    fn add_struct_tags<K, D, V, E>(
        manager: &mut ModuleCacheManager<K, D, V, E>,
        idx: StructNameIndex,
    ) where
        K: Hash + Eq + Clone,
        V: Deref<Target = Arc<D>>,
        E: WithSize,
    {
        let ty = Type::Struct {
            idx,
            ability: AbilityInfo::struct_(AbilitySet::EMPTY),
        };
        let runtime_environment = manager.environment.as_mut().unwrap().runtime_environment();
        runtime_environment
            .ty_to_ty_tag(&ty)
            .expect("Conversion to type tag should succeed");
    }

    fn assert_struct_name_index_map_size_eq<K, D, V, E>(
        manager: &ModuleCacheManager<K, D, V, E>,
        expected: usize,
    ) where
        K: Hash + Eq + Clone,
        V: Deref<Target = Arc<D>>,
        E: WithSize,
    {
        let actual = assert_ok!(manager
            .environment
            .as_ref()
            .unwrap()
            .runtime_environment()
            .struct_name_index_map_size());
        assert_eq!(actual, expected);
    }

    fn assert_caches_empty<K, D, V, E>(
        manager: &ModuleCacheManager<K, D, V, E>,
        expected_num_interned_tys: usize,
        expected_num_interned_ty_vecs: usize,
    ) where
        K: Hash + Eq + Clone,
        V: Deref<Target = Arc<D>>,
        E: WithSize,
    {
        assert_eq!(manager.module_cache.num_modules(), 0);
        let runtime_environment = manager.environment.as_ref().unwrap().runtime_environment();
        assert_eq!(runtime_environment.module_id_pool().len(), 0);
        assert_eq!(runtime_environment.struct_name_index_map_size().unwrap(), 0);
        assert_eq!(
            runtime_environment.ty_pool().num_interned_tys(),
            expected_num_interned_tys
        );
        assert_eq!(
            runtime_environment.ty_pool().num_interned_ty_vecs(),
            expected_num_interned_ty_vecs
        );
        assert_eq!(runtime_environment.ty_tag_cache().len(), 0);
    }

    fn state_view_with_changed_feature_flag(feature_flag: FeatureFlag) -> MockStateView<StateKey> {
        // 调整 feature flag，强制构造一个不同的执行环境配置。
        let mut features = Features::default();

        if features.is_enabled(feature_flag) {
            features.disable(feature_flag);
        } else {
            features.enable(feature_flag);
        }

        MockStateView::new(HashMap::from([(
            StateKey::resource(Features::address(), &Features::struct_tag()).unwrap(),
            StateValue::new_legacy(bcs::to_bytes(&features).unwrap().into()),
        )]))
    }

    #[test]
    fn test_check_ready() {
        let mut manager = ModuleCacheManager::new();
        assert_eq!(
            manager.transaction_slice_metadata,
            TransactionSliceMetadata::Unknown
        );
        assert_eq!(manager.module_cache.num_modules(), 0);

        let state_view = MockStateView::empty();
        let config = BlockExecutorModuleCacheLocalConfig {
            prefetch_framework_code: false,
            max_module_cache_size_in_bytes: 32,
            max_struct_name_index_map_num_entries: 2,
            max_interned_tys: 100,
            max_interned_ty_vecs: 100,
            max_layout_cache_size: 10,
            max_interned_module_ids: 100,
        };

        // 填充 cache，供后续刷新场景验证。
        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        manager
            .module_cache
            .insert(2, mock_verified_code(2, MockExtension::new(8)));

        // 场景 1：首次设置时旧模块不能保留，但元数据和环境会被设置。
        let metadata_1 = TransactionSliceMetadata::block_from_u64(0, 1);
        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_1));
        assert_eq!(manager.transaction_slice_metadata, metadata_1);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 0);

        add_struct_identifier(&mut manager, "foo");
        assert_struct_name_index_map_size_eq(&manager, 1);
        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 2);

        // 场景 2：元数据不连续会清空 cache；这里传入的是等价环境的深拷贝。
        let metadata_2 = TransactionSliceMetadata::block_from_u64(2, 3);
        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_2));
        assert_eq!(manager.transaction_slice_metadata, metadata_2);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 0);
        assert_struct_name_index_map_size_eq(&manager, 0);

        add_struct_identifier(&mut manager, "foo");
        add_struct_identifier(&mut manager, "bar");
        assert_struct_name_index_map_size_eq(&manager, 2);
        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        manager
            .module_cache
            .insert(2, mock_verified_code(2, MockExtension::new(8)));
        manager
            .module_cache
            .insert(3, mock_verified_code(3, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 4);

        // 场景 3：元数据连续且环境一致，cache 不应被清空。
        let metadata_3 = TransactionSliceMetadata::block_from_u64(3, 4);
        assert!(metadata_3.is_immediately_after(&metadata_2));

        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_3));
        assert_eq!(manager.transaction_slice_metadata, metadata_3);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 4);
        assert_eq!(manager.module_cache.size_in_bytes(), 32);
        assert_struct_name_index_map_size_eq(&manager, 2);

        manager
            .module_cache
            .insert(4, mock_verified_code(4, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 5);
        assert_eq!(manager.module_cache.size_in_bytes(), 40);

        // 场景 4：模块 hot cache 超过大小上限。
        let metadata_4 = TransactionSliceMetadata::block_from_u64(4, 5);
        assert!(metadata_4.is_immediately_after(&metadata_3));

        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_4));
        assert_eq!(manager.transaction_slice_metadata, metadata_4);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 0);
        assert_struct_name_index_map_size_eq(&manager, 2);

        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 2);

        // 场景 5：执行环境发生变化。
        let metadata_5 = TransactionSliceMetadata::block_from_u64(5, 6);
        assert!(metadata_5.is_immediately_after(&metadata_4));

        let state_view = state_view_with_changed_feature_flag(FeatureFlag::EMIT_FEE_STATEMENT);

        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_5));
        assert_eq!(manager.transaction_slice_metadata, metadata_5);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 0);
        assert_struct_name_index_map_size_eq(&manager, 0);

        add_struct_identifier(&mut manager, "foo");
        add_struct_identifier(&mut manager, "bar");
        add_struct_identifier(&mut manager, "baz");
        assert_struct_name_index_map_size_eq(&manager, 3);
        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 2);
        assert_eq!(manager.module_cache.size_in_bytes(), 16);

        // 场景 6：type cache 超过大小上限。
        let metadata_6 = TransactionSliceMetadata::block_from_u64(6, 5);
        assert!(metadata_6.is_immediately_after(&metadata_5));

        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_6));
        assert_eq!(manager.transaction_slice_metadata, metadata_6);
        assert!(manager.environment.is_some());
        assert_eq!(manager.module_cache.num_modules(), 0);
        assert_struct_name_index_map_size_eq(&manager, 0);
    }

    fn cache_manager_for_test() -> (
        usize,
        usize,
        ModuleCacheManager<i32, MockDeserializedCode, MockVerifiedCode, MockExtension>,
    ) {
        let mut manager = ModuleCacheManager::new();
        let state_view = MockStateView::empty();
        let config = BlockExecutorModuleCacheLocalConfig {
            prefetch_framework_code: false,
            ..Default::default()
        };
        let metadata_1 = TransactionSliceMetadata::block_from_u64(0, 1);
        assert_ok!(manager.check_ready(AptosEnvironment::new(&state_view), &config, metadata_1));

        // 用 3 个模块填充模块 cache。
        manager
            .module_cache
            .insert(0, mock_verified_code(0, MockExtension::new(8)));
        manager
            .module_cache
            .insert(1, mock_verified_code(1, MockExtension::new(8)));
        manager
            .module_cache
            .insert(2, mock_verified_code(2, MockExtension::new(8)));
        assert_eq!(manager.module_cache.num_modules(), 3);

        // 准备 3 个模块标识和 3 个 struct 标识。
        add_module_identifier(&mut manager, "foo");
        add_module_identifier(&mut manager, "bar");
        let idx = add_struct_identifier(&mut manager, "A");
        add_struct_tags(&mut manager, idx);
        let idx = add_struct_identifier(&mut manager, "B");
        add_struct_tags(&mut manager, idx);
        let idx = add_struct_identifier(&mut manager, "C");
        add_struct_tags(&mut manager, idx);

        let runtime_environment = manager.environment.as_mut().unwrap().runtime_environment();
        let num_interned_tys_before = runtime_environment.ty_pool().num_interned_tys();
        let num_interned_ty_vecs_before = runtime_environment.ty_pool().num_interned_ty_vecs();

        // 额外加入 3 个 type 和 3 个 type vector。
        runtime_environment
            .ty_pool()
            .intern_ty_args(&[Type::Vector(triomphe::Arc::new(Type::Signer)), Type::U8]);
        runtime_environment
            .ty_pool()
            .intern_ty_args(&[Type::U8, Type::Vector(triomphe::Arc::new(Type::Address))]);
        runtime_environment.ty_pool().intern_ty_args(&[
            Type::Signer,
            Type::Vector(triomphe::Arc::new(Type::Vector(triomphe::Arc::new(
                Type::Address,
            )))),
        ]);

        assert_eq!(runtime_environment.module_id_pool().len(), 3);
        assert_eq!(runtime_environment.struct_name_index_map_size().unwrap(), 3);
        assert_eq!(
            runtime_environment.ty_pool().num_interned_tys(),
            num_interned_tys_before + 3
        );
        assert_eq!(
            runtime_environment.ty_pool().num_interned_ty_vecs(),
            num_interned_ty_vecs_before + 3
        );
        assert_eq!(runtime_environment.ty_tag_cache().len(), 3);

        (
            num_interned_tys_before,
            num_interned_ty_vecs_before,
            manager,
        )
    }

    #[test]
    fn test_too_many_module_ids_flushes_cache() {
        let (num_interned_tys_before, num_interned_ty_vecs_before, mut manager) =
            cache_manager_for_test();
        let state_view = MockStateView::empty();
        let metadata_2 = TransactionSliceMetadata::block_from_u64(1, 2);

        assert_ok!(manager.check_ready(
            AptosEnvironment::new(&state_view),
            &BlockExecutorModuleCacheLocalConfig {
                prefetch_framework_code: false,
                max_interned_module_ids: 2,
                ..Default::default()
            },
            metadata_2
        ));
        assert_caches_empty(
            &manager,
            num_interned_tys_before,
            num_interned_ty_vecs_before,
        );
    }

    #[test]
    fn test_too_many_struct_names_flushes_cache() {
        let (num_interned_tys_before, num_interned_ty_vecs_before, mut manager) =
            cache_manager_for_test();
        let state_view = MockStateView::empty();
        let metadata_2 = TransactionSliceMetadata::block_from_u64(1, 2);

        assert_ok!(manager.check_ready(
            AptosEnvironment::new(&state_view),
            &BlockExecutorModuleCacheLocalConfig {
                prefetch_framework_code: false,
                max_struct_name_index_map_num_entries: 2,
                ..Default::default()
            },
            metadata_2
        ));
        assert_caches_empty(
            &manager,
            num_interned_tys_before,
            num_interned_ty_vecs_before,
        );
    }

    #[test]
    fn test_too_many_interned_tys_flushes_cache() {
        let (num_interned_tys_before, num_interned_ty_vecs_before, mut manager) =
            cache_manager_for_test();
        let state_view = MockStateView::empty();
        let metadata_2 = TransactionSliceMetadata::block_from_u64(1, 2);

        assert_ok!(manager.check_ready(
            AptosEnvironment::new(&state_view),
            &BlockExecutorModuleCacheLocalConfig {
                prefetch_framework_code: false,
                max_interned_tys: 2,
                ..Default::default()
            },
            metadata_2
        ));
        assert_caches_empty(
            &manager,
            num_interned_tys_before,
            num_interned_ty_vecs_before,
        );
    }

    #[test]
    fn test_too_many_interned_ty_vecs_flushes_cache() {
        let (num_interned_tys_before, num_interned_ty_vecs_before, mut manager) =
            cache_manager_for_test();
        let state_view = MockStateView::empty();
        let metadata_2 = TransactionSliceMetadata::block_from_u64(1, 2);

        assert_ok!(manager.check_ready(
            AptosEnvironment::new(&state_view),
            &BlockExecutorModuleCacheLocalConfig {
                prefetch_framework_code: false,
                max_interned_ty_vecs: 2,
                ..Default::default()
            },
            metadata_2
        ));
        assert_caches_empty(
            &manager,
            num_interned_tys_before,
            num_interned_ty_vecs_before,
        );
    }

    #[test]
    fn test_try_lock_inner_single_thread() {
        let manager = AptosModuleCacheManager::new();

        let state_view = MockStateView::empty();
        let config = BlockExecutorModuleCacheLocalConfig::default();
        let metadata = TransactionSliceMetadata::block_from_u64(0, 1);

        let guard = assert_ok!(manager.try_lock(&state_view, &config, metadata));
        assert!(matches!(guard, AptosModuleCacheManagerGuard::Guard { .. }));
    }

    #[test]
    fn test_try_lock_inner_multiple_threads() {
        let manager = Arc::new(AptosModuleCacheManager::new());

        let state_view = Arc::new(MockStateView::empty());
        let config = Arc::new(BlockExecutorModuleCacheLocalConfig::default());
        let metadata = TransactionSliceMetadata::block_from_u64(0, 1);

        let counter = Arc::new(AtomicU64::new(0));
        let num_threads = 8;
        let mut handles = Vec::with_capacity(num_threads);

        for _ in 0..num_threads {
            let handle = std::thread::spawn({
                let manager = manager.clone();
                let state_view = state_view.clone();
                let config = config.clone();
                let counter = counter.clone();

                move || {
                    let guard = assert_ok!(manager.try_lock_inner(&state_view, &config, metadata));

                    // 等所有线程都完成 try_lock_inner，再统计成功持有共享锁的数量。
                    counter.fetch_add(1, Ordering::SeqCst);
                    loop {
                        if counter.load(Ordering::SeqCst) == num_threads as u64 {
                            break;
                        }
                    }
                    if matches!(guard, AptosModuleCacheManagerGuard::Guard { .. }) {
                        1
                    } else {
                        0
                    }
                }
            });
            handles.push(handle);
        }
        let sum = handles.into_iter().map(|h| h.join().unwrap()).sum::<i32>();
        assert_eq!(sum, 1);
    }

    #[cfg(fuzzing)]
    #[test]
    fn test_snapshot_and_rollback_hot_cache() {
        use std::sync::Arc;
        // 使用包含 framework 的真实状态，确保 hot cache 能填入 verified modules。
        let state_view = InMemoryStateStore::from_head_genesis();
        let mut guard = AptosModuleCacheManagerGuard::none_for_state_view(&state_view);

        // 将 Aptos framework 预取到 hot cache。
        assert!(prefetch_aptos_framework(&state_view, &mut guard).is_ok());
        assert!(guard.module_cache().num_modules() > 0);

        let snapshot = guard.snapshot_hot_cache();
        let size_before = guard.module_cache().size_in_bytes();
        let count_before = guard.module_cache().num_modules();

        // 变更 cache：清空一个已知 framework 模块所在的 hot cache。
        let tx_val_id = ModuleId::new(
            AccountAddress::ONE,
            Identifier::new("transaction_validation").unwrap(),
        );
        // 变更前确认目标模块存在。
        let module = guard
            .module_cache()
            .get(&tx_val_id)
            .expect("module present");
        guard.module_cache_mut().flush_all_caches();
        assert!(guard.module_cache().get(&tx_val_id).is_none());

        assert_ne!(guard.module_cache().size_in_bytes(), size_before);
        assert_ne!(guard.module_cache().num_modules(), count_before);

        // 回滚并验证 cache 状态已恢复。
        guard.rollback_hot_cache(snapshot);

        assert_eq!(guard.module_cache().size_in_bytes(), size_before);
        assert_eq!(guard.module_cache().num_modules(), count_before);
        let got = guard
            .module_cache()
            .get(&tx_val_id)
            .expect("module present");
        assert!(Arc::ptr_eq(&got, &module));
    }
}
