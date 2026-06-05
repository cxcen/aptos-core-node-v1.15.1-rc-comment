// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::counters::GLOBAL_LAYOUT_CACHE_MISSES;
use aptos_mvhashmap::types::TxnIndex;
use aptos_types::{
    error::PanicError, transaction::BlockExecutableTransaction, vm::modules::AptosModuleExtension,
    write_set::TransactionWrite,
};
use aptos_vm_types::module_write_set::ModuleWrite;
use dashmap::DashMap;
use hashbrown::{Equivalent, HashMap};
use move_binary_format::{errors::PartialVMResult, CompiledModule};
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::{LayoutCacheEntry, Module, RuntimeEnvironment, StructKey};
use move_vm_types::code::{ModuleCache, ModuleCode, WithSize};
use std::{
    hash::Hash,
    ops::Deref,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// 存放在 [GlobalModuleCache] 中的条目，可被同一 block 内的模块发布标记为覆盖。
struct Entry<Deserialized, Verified, Extension> {
    /// `false` 表示该 code 在当前 block 执行上下文中仍有效，即尚未出现对同一模块的重新发布。
    /// 变为 `true` 后，后续读取必须绕过全局 cache，改从 per-block module cache 读取当前版本。
    overridden: AtomicBool,
    /// 已验证模块的缓存结果；构造入口会拒绝未 verified 的模块。
    module: Arc<ModuleCode<Deserialized, Verified, Extension>>,
}

impl<Deserialized, Verified, Extension> Entry<Deserialized, Verified, Extension>
where
    Verified: Deref<Target = Arc<Deserialized>>,
    Extension: WithSize,
{
    /// 构造新的有效缓存条目；如果模块尚未 verified，则返回 panic error。
    fn new(module: Arc<ModuleCode<Deserialized, Verified, Extension>>) -> Result<Self, PanicError> {
        if !module.code().is_verified() {
            return Err(PanicError::CodeInvariantError(
                "Module code is not verified".to_string(),
            ));
        }

        Ok(Self {
            overridden: AtomicBool::new(false),
            module,
        })
    }

    /// 将模块标记为已被当前 block 覆盖。
    ///
    /// 使用 `Release` 发布覆盖状态，和读取端的 `Acquire` 配对，确保其他线程看到覆盖标记后不再
    /// 依赖这个全局条目的模块版本。
    fn mark_overridden(&self) {
        self.overridden.store(true, Ordering::Release)
    }

    /// 返回模块是否仍未被覆盖。
    ///
    /// `Acquire` 与写入端 `Release` 配对；这里的原子位只保护“是否可从全局 cache 读取”的决策，
    /// 模块对象本身通过 `Arc` 保证只读共享。
    fn is_not_overridden(&self) -> bool {
        !self.overridden.load(Ordering::Acquire)
    }

    /// 返回该条目持有的模块 code。
    fn module_code(&self) -> &Arc<ModuleCode<Deserialized, Verified, Extension>> {
        &self.module
    }
}

#[cfg(fuzzing)]
impl<Deserialized, Verified, Extension> Entry<Deserialized, Verified, Extension>
where
    Verified: Deref<Target = Arc<Deserialized>>,
    Extension: WithSize,
{
    pub fn clone_for_fuzzing(&self) -> Self {
        let overridden = self.overridden.load(Ordering::Relaxed);
        Self {
            overridden: AtomicBool::new(overridden),
            module: Arc::clone(&self.module),
        }
    }
}

/// 全局 verified code 与派生信息（例如 layout）的 hot cache。
///
/// Block 执行期间多个 worker 可以并发读取模块 cache；模块集合本身只在 block 边界由 manager
/// 独占更新，执行中只允许通过 `overridden` 原子位让某个全局条目失效。layout cache 使用
/// `DashMap`，可以在执行期间按需并发填充，并在模块发布或内存上限触发时整体清空。
pub struct GlobalModuleCache<K, D, V, E> {
    /// 保存 verified code 的模块 cache。
    module_cache: HashMap<K, Entry<D, V, E>>,
    /// 所有已缓存模块序列化大小之和，单位为 byte。
    size: usize,
    /// struct/enum layout 的缓存。这里仅缓存根 layout；模块发布会让 layout 语义失效，因此需要
    /// 清空或删除相关条目。
    struct_layouts: DashMap<StructKey, LayoutCacheEntry>,
}

impl<K, D, V, E> GlobalModuleCache<K, D, V, E>
where
    K: Hash + Eq + Clone,
    V: Deref<Target = Arc<D>>,
    E: WithSize,
{
    /// 返回空的全局模块 cache。
    pub fn empty() -> Self {
        Self {
            module_cache: HashMap::new(),
            size: 0,
            struct_layouts: DashMap::new(),
        }
    }

    /// 如果 key 存在且对应模块未被当前 block 覆盖，则返回 true。
    pub fn contains_not_overridden(&self, key: &K) -> bool {
        self.module_cache
            .get(key)
            .is_some_and(|entry| entry.is_not_overridden())
    }

    /// 将已缓存模块标记为被覆盖。
    ///
    /// 标记后，同一 key 的后续 `get` 会表现为 cache miss，调用方必须去 per-block cache 读取模块
    /// 发布后的版本。条目不存在时不做任何事。
    pub fn mark_overridden(&self, key: &K) {
        if let Some(entry) = self.module_cache.get(key) {
            entry.mark_overridden();
        }
    }

    /// 返回缓存中的模块。未缓存或已被覆盖时返回 [None]。
    pub fn get<Q>(&self, key: &Q) -> Option<Arc<ModuleCode<D, V, E>>>
    where
        Q: Hash + Equivalent<K>,
    {
        self.module_cache.get(key).and_then(|entry| {
            entry
                .is_not_overridden()
                .then(|| Arc::clone(entry.module_code()))
        })
    }

    /// 返回模块 cache 中的条目数，包含已被覆盖但尚未替换的条目。
    pub fn num_modules(&self) -> usize {
        self.module_cache.len()
    }

    /// 返回 layout cache 中的条目数。
    pub fn num_cached_layouts(&self) -> usize {
        self.struct_layouts.len()
    }

    /// 返回模块 cache 中模块序列化大小之和。
    pub fn size_in_bytes(&self) -> usize {
        self.size
    }

    /// 清空模块 cache 和 layout cache。
    pub fn flush_all_caches(&mut self) {
        self.module_cache.clear();
        self.size = 0;
        self.struct_layouts.clear();
    }

    /// 只清空 layout cache。该操作只用于内存管理，例如 layout 条目过多时释放空间。
    pub fn flush_layout_cache(&self) {
        self.struct_layouts.clear();
    }

    /// 如果全局 layout cache 中存在对应条目，则返回它；未命中会记录指标。
    pub(crate) fn get_struct_layout_entry(&self, key: &StructKey) -> Option<LayoutCacheEntry> {
        match self.struct_layouts.get(key) {
            None => {
                GLOBAL_LAYOUT_CACHE_MISSES.inc();
                None
            },
            Some(e) => Some(e.deref().clone()),
        }
    }

    pub(crate) fn store_struct_layout_entry(
        &self,
        key: &StructKey,
        entry: LayoutCacheEntry,
    ) -> PartialVMResult<()> {
        if let dashmap::Entry::Vacant(e) = self.struct_layouts.entry(*key) {
            e.insert(entry);
        }
        Ok(())
    }

    pub(crate) fn remove_struct_layout_entry(&self, key: &StructKey) {
        self.struct_layouts.remove(key);
    }

    /// 将一批模块写入全局 cache。
    ///
    /// 约束：
    /// 1. 只有 verified module 会被插入。
    /// 2. 未被覆盖的模块不能被替换；新模块必须由该 cache 独占接收。如果违反这些约束，会返回
    ///    panic error，避免全局 hot cache 与 per-block 发布结果混淆。
    pub fn insert_verified(
        &mut self,
        modules: impl Iterator<Item = (K, Arc<ModuleCode<D, V, E>>)>,
    ) -> Result<(), PanicError> {
        use hashbrown::hash_map::Entry::*;

        for (key, module) in modules {
            if let Occupied(entry) = self.module_cache.entry(key.clone()) {
                if entry.get().is_not_overridden() {
                    return Err(PanicError::CodeInvariantError(
                        "Should never replace a non-overridden module".to_string(),
                    ));
                } else {
                    self.size -= entry.get().module_code().extension().size_in_bytes();
                    entry.remove();
                }
            }

            if module.code().is_verified() {
                self.size += module.extension().size_in_bytes();
                let entry =
                    Entry::new(module).expect("Module has been checked and must be verified");
                let prev = self.module_cache.insert(key.clone(), entry);

                // 走到这里时旧条目要么已经被移除，要么之前已经返回 panic error。
                assert!(prev.is_none())
            }
        }
        Ok(())
    }

    /// 直接插入模块到 cache，仅供测试使用。
    #[cfg(any(test, feature = "testing"))]
    pub fn insert(&mut self, key: K, module: Arc<ModuleCode<D, V, E>>) {
        self.size += module.extension().size_in_bytes();
        self.module_cache.insert(
            key,
            Entry::new(module).expect("Module code should be verified"),
        );
    }

    /// 从 cache 中移除模块并返回是否存在对应 key，仅供测试使用。
    #[cfg(any(test, feature = "testing"))]
    pub fn remove(&mut self, key: &K) -> bool {
        if let Some(entry) = self.module_cache.remove(key) {
            self.size -= entry.module_code().extension().size_in_bytes();
            true
        } else {
            false
        }
    }
}

#[cfg(fuzzing)]
impl<K, D, V, E> GlobalModuleCache<K, D, V, E>
where
    K: Hash + Eq + Clone,
    V: Deref<Target = Arc<D>>,
    E: WithSize,
{
    pub fn clone_for_fuzzing(&self) -> Self {
        let mut module_cache: HashMap<K, Entry<D, V, E>> = HashMap::new();
        for (k, v) in self.module_cache.iter() {
            module_cache.insert(k.clone(), v.clone_for_fuzzing());
        }
        Self {
            module_cache,
            size: self.size,
            struct_layouts: self.struct_layouts.clone(),
        }
    }
}

/// 将模块写入转换成缓存模块表示，并加入 per-block module cache。
///
/// 成功插入后会把全局 cache 中的同名模块标记为 overridden，保证当前 block 内后续读取不会再拿到
/// 发布前的 verified code。
pub(crate) fn add_module_write_to_module_cache<T: BlockExecutableTransaction>(
    write: &ModuleWrite<T::Value>,
    txn_idx: TxnIndex,
    runtime_environment: &RuntimeEnvironment,
    global_module_cache: &GlobalModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension>,
    per_block_module_cache: &impl ModuleCache<
        Key = ModuleId,
        Deserialized = CompiledModule,
        Verified = Module,
        Extension = AptosModuleExtension,
        Version = Option<TxnIndex>,
    >,
) -> Result<(), PanicError> {
    let state_value = write
        .write_op()
        .as_state_value()
        .ok_or_else(|| PanicError::CodeInvariantError("Modules cannot be deleted".to_string()))?;

    // 该模块已经在转换为 transaction write 时成功序列化，正常情况下这里反序列化不应失败。
    let compiled_module = runtime_environment
        .deserialize_into_compiled_module(state_value.bytes())
        .map_err(|err| {
            let msg = format!("Failed to construct the module from state value: {:?}", err);
            PanicError::CodeInvariantError(msg)
        })?;
    let extension = Arc::new(AptosModuleExtension::new(state_value));

    per_block_module_cache
        .insert_deserialized_module(
            write.module_id().clone(),
            compiled_module,
            extension,
            Some(txn_idx),
        )
        .map_err(|err| {
            let msg = format!(
                "Failed to insert code for module {}::{} at version {} to module cache: {:?}",
                write.module_address(),
                write.module_name(),
                txn_idx,
                err
            );
            PanicError::CodeInvariantError(msg)
        })?;
    global_module_cache.mark_overridden(write.module_id());
    Ok(())
}

#[cfg(test)]
mod test {
    use super::*;
    use claims::{assert_err, assert_ok};
    use move_vm_types::code::{mock_deserialized_code, mock_verified_code, MockExtension};

    #[test]
    fn test_entry_new() {
        assert!(Entry::new(mock_deserialized_code(0, MockExtension::new(8))).is_err());
        assert!(Entry::new(mock_verified_code(0, MockExtension::new(8))).is_ok());
    }

    #[test]
    fn test_entry_mark_overridden() {
        let entry = assert_ok!(Entry::new(mock_verified_code(0, MockExtension::new(8))));
        assert!(entry.is_not_overridden());

        entry.mark_overridden();
        assert!(!entry.is_not_overridden());
    }

    #[test]
    fn test_cache_is_not_overridden_and_get() {
        let mut cache = GlobalModuleCache::empty();

        // 准备包含一个有效模块和一个被覆盖模块的初始状态。
        cache.insert(0, mock_verified_code(0, MockExtension::new(8)));
        cache.insert(1, mock_verified_code(1, MockExtension::new(8)));
        cache.mark_overridden(&1);

        assert_eq!(cache.num_modules(), 2);

        assert!(cache.contains_not_overridden(&0));
        assert!(!cache.contains_not_overridden(&1));
        assert!(!cache.contains_not_overridden(&3));

        assert!(cache.get(&0).is_some());
        assert!(cache.get(&1).is_none());
        assert!(cache.get(&3).is_none());
    }

    #[test]
    fn test_cache_sizes_and_flush() {
        let mut cache = GlobalModuleCache::empty();
        assert_eq!(cache.num_modules(), 0);
        assert_eq!(cache.size_in_bytes(), 0);

        cache.insert(0, mock_verified_code(0, MockExtension::new(8)));
        cache.insert(1, mock_verified_code(1, MockExtension::new(16)));
        cache.insert(2, mock_verified_code(2, MockExtension::new(8)));
        assert_eq!(cache.num_modules(), 3);
        assert_eq!(cache.size_in_bytes(), 32);

        assert!(cache.remove(&2));
        assert_eq!(cache.num_modules(), 2);
        assert_eq!(cache.size_in_bytes(), 24);

        cache.flush_all_caches();
        assert_eq!(cache.num_modules(), 0);
        assert_eq!(cache.size_in_bytes(), 0);
    }

    #[test]
    fn test_cache_insert_verified() {
        let mut cache = GlobalModuleCache::empty();

        let mut new_modules = vec![];
        for i in 0..10 {
            new_modules.push((i, mock_verified_code(i, MockExtension::new(8))));
        }
        assert_ok!(cache.insert_verified(new_modules.into_iter()));

        assert_eq!(cache.num_modules(), 10);
        assert_eq!(cache.size_in_bytes(), 80);
    }

    #[test]
    fn test_cache_insert_verified_unchecked_does_not_add_deserialized_code() {
        let mut cache = GlobalModuleCache::empty();

        let deserialized_modules = vec![(0, mock_deserialized_code(0, MockExtension::new(8)))];
        assert_ok!(cache.insert_verified(deserialized_modules.into_iter()));

        assert_eq!(cache.num_modules(), 0);
        assert_eq!(cache.size_in_bytes(), 0);
    }

    #[test]
    fn test_cache_insert_verified_does_not_override_valid_modules() {
        let mut cache = GlobalModuleCache::empty();

        cache.insert(0, mock_verified_code(0, MockExtension::new(8)));
        assert_eq!(cache.num_modules(), 1);
        assert_eq!(cache.size_in_bytes(), 8);

        let new_modules = vec![(0, mock_verified_code(100, MockExtension::new(32)))];
        assert_err!(cache.insert_verified(new_modules.into_iter()));
    }

    #[test]
    fn test_cache_insert_verified_inserts_overridden_modules() {
        let mut cache = GlobalModuleCache::empty();

        cache.insert(0, mock_verified_code(0, MockExtension::new(8)));
        cache.mark_overridden(&0);
        assert_eq!(cache.num_modules(), 1);
        assert_eq!(cache.size_in_bytes(), 8);

        let new_modules = vec![(0, mock_verified_code(100, MockExtension::new(32)))];
        assert_ok!(cache.insert_verified(new_modules.into_iter()));

        assert_eq!(cache.num_modules(), 1);
        assert_eq!(cache.size_in_bytes(), 32);
    }
}
