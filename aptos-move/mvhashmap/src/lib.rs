// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Block-STM 使用的多版本状态容器。
//!
//! `MVHashMap` 把普通资源、资源组成员、delayed fields 以及模块/脚本缓存组合在一起，
//! 供并行执行 worker 以交易 index 和 incarnation 为版本读取或写入。它不决定交易调度顺序；
//! 调度器负责 abort、重执行和提交，`MVHashMap` 只维护“某个 key 在某个版本可见什么值”的索引。
//!
//! 并发安全依赖底层 `DashMap` 分桶锁和每个 entry 内的版本链不变量：同一 key 的 `BTreeMap`
//! 访问在持有独占 guard 时完成；跨 key 不提供原子事务语义，Block-STM 通过读集校验恢复串行一致性。

use crate::{
    types::TxnIndex, versioned_data::VersionedData,
    versioned_delayed_fields::VersionedDelayedFields, versioned_group_data::VersionedGroupData,
};
use aptos_types::{
    executable::ModulePath, vm::modules::AptosModuleExtension, write_set::TransactionWrite,
};
use move_binary_format::{file_format::CompiledScript, CompiledModule};
use move_core_types::language_storage::ModuleId;
use move_vm_runtime::{Module, Script};
use move_vm_types::code::{ModuleCache, ModuleCode, SyncModuleCache, SyncScriptCache};
use serde::Serialize;
use std::{fmt::Debug, hash::Hash, sync::Arc};

mod registered_dependencies;
pub mod types;
pub mod unsync_map;
pub mod versioned_data;
pub mod versioned_delayed_fields;
pub mod versioned_group_data;

#[cfg(test)]
mod unit_tests;

/// 并行块执行期间供 worker 读写的主多版本状态结构。
///
/// 并发访问由 `DashMap` 管理：方法访问某个 key 下的 `BTreeMap` 时已经持有该分片 entry 的独占访问权，
/// 因而同一 key 的版本链无需额外同步。不同 key 之间仍可并行修改，正确性由 Block-STM 的捕获读集
/// 校验保证。
///
/// TODO(BlockSTMv2)：考虑在构造时提供读取 baseline 的闭包，把 baseline 获取移入 `MVHashMap`。
/// 这样可简化调用方初始化逻辑，并统一资源组横跨 data/group 两个多版本结构时的初始化流程；
/// 也能在初始化时只检查一次 path 是普通资源还是资源组，之后用不变量验证调用是否走对结构。
pub struct MVHashMap<K, T, V: TransactionWrite, I: Clone> {
    data: VersionedData<K, V>,
    group_data: VersionedGroupData<K, T, V>,
    delayed_fields: VersionedDelayedFields<I>,

    module_cache:
        SyncModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension, Option<TxnIndex>>,
    script_cache: SyncScriptCache<[u8; 32], CompiledScript, Script>,
}

impl<K, T, V, I> MVHashMap<K, T, V, I>
where
    K: ModulePath + Hash + Clone + Eq + Debug,
    T: Hash + Clone + Eq + Debug + Serialize,
    V: TransactionWrite + PartialEq,
    I: Copy + Clone + Eq + Hash + Debug,
{
    #[allow(clippy::new_without_default)]
    pub fn new() -> MVHashMap<K, T, V, I> {
        #[allow(deprecated)]
        MVHashMap {
            data: VersionedData::empty(),
            group_data: VersionedGroupData::empty(),
            delayed_fields: VersionedDelayedFields::empty(),

            module_cache: SyncModuleCache::empty(),
            script_cache: SyncScriptCache::empty(),
        }
    }

    pub fn stats(&self) -> BlockStateStats {
        BlockStateStats {
            num_resources: self.data.num_keys(),
            num_resource_groups: self.group_data.num_keys(),
            num_delayed_fields: self.delayed_fields.num_keys(),
            num_modules: self.module_cache.num_modules(),
            base_resources_size: self.data.total_base_value_size(),
            base_delayed_fields_size: self.delayed_fields.total_base_value_size(),
        }
    }

    /// 普通资源的多版本数据，不包含资源组成员。
    pub fn data(&self) -> &VersionedData<K, V> {
        &self.data
    }

    /// 资源组成员的多版本数据。
    ///
    /// 同一个 group key 下可以包含多个 tag，每个 tag 映射到独立成员值；group metadata 仍由 data map 表示。
    pub fn group_data(&self) -> &VersionedGroupData<K, T, V> {
        &self.group_data
    }

    pub fn delayed_fields(&self) -> &VersionedDelayedFields<I> {
        &self.delayed_fields
    }

    /// 返回模块缓存。
    ///
    /// 缓存中的模块带有版本信息，但块执行任意时刻只应包含区块前状态中的模块，或已经顺序提交的模块。
    /// 推测发布模块不会直接污染对其他交易可见的已提交模块集合。
    pub fn module_cache(
        &self,
    ) -> &SyncModuleCache<ModuleId, CompiledModule, Module, AptosModuleExtension, Option<TxnIndex>>
    {
        &self.module_cache
    }

    /// 从模块缓存中取走模块，并返回 `(ModuleId, ModuleCode)` 迭代器。
    ///
    /// 调用方取得所有权后，缓存不再持有这些模块条目。
    pub fn take_modules_iter(
        &mut self,
    ) -> impl Iterator<
        Item = (
            ModuleId,
            Arc<ModuleCode<CompiledModule, Module, AptosModuleExtension>>,
        ),
    > + use<K, T, V, I> {
        self.module_cache.take_modules_iter()
    }

    /// 返回脚本缓存。
    pub fn script_cache(&self) -> &SyncScriptCache<[u8; 32], CompiledScript, Script> {
        &self.script_cache
    }
}

pub struct BlockStateStats {
    pub num_resources: usize,
    pub num_resource_groups: usize,
    pub num_delayed_fields: usize,
    pub num_modules: usize,

    pub base_resources_size: u64,
    pub base_delayed_fields_size: u64,
}
