// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_aggregator::resolver::{AggregatorV1Resolver, DelayedFieldResolver};
use aptos_table_natives::TableResolver;
use aptos_types::{on_chain_config::ConfigStorage, state_store::state_key::StateKey};
use aptos_vm_types::resolver::{
    ExecutorView, ResourceGroupSize, ResourceGroupView, StateStorageView,
};
use bytes::Bytes;
use move_binary_format::errors::PartialVMResult;
use move_core_types::language_storage::StructTag;
use move_vm_types::resolver::ResourceResolver;
use std::collections::{BTreeMap, HashMap};

/// AptosVM 使用的通用 resolver 组合接口。
///
/// 该 trait 把资源、表、配置、aggregator、delayed field、资源组和底层状态视图读取能力合并
/// 到一个边界中。VM/session 通过它读取链上状态和执行器提供的推测状态；写入不会经过 resolver
/// 直接落盘，而是在 session finish 后转换成 change set 交给执行器。
pub trait AptosMoveResolver:
    AggregatorV1Resolver
    + ConfigStorage
    + DelayedFieldResolver
    + ResourceResolver
    + ResourceGroupResolver
    + StateStorageView<Key = StateKey>
    + TableResolver
    + AsExecutorView
    + AsResourceGroupView
{
}

pub trait ResourceGroupResolver {
    /// 释放资源组缓存。
    ///
    /// V0 资源组写集需要把组内资源重新合并成整组 blob；V1 路径则保持组内资源粒度。
    /// 返回 `None` 表示当前 resolver 支持拆分资源组 change set。
    fn release_resource_group_cache(&self)
        -> Option<HashMap<StateKey, BTreeMap<StructTag, Bytes>>>;

    /// 读取资源组总大小，用于 gas 和资源组写操作大小不变量校验。
    fn resource_group_size(&self, group_key: &StateKey) -> PartialVMResult<ResourceGroupSize>;

    /// 读取资源组内单个 tagged resource 的大小。
    fn resource_size_in_group(
        &self,
        group_key: &StateKey,
        resource_tag: &StructTag,
    ) -> PartialVMResult<usize>;

    /// 判断资源组内单个 tagged resource 是否存在。
    fn resource_exists_in_group(
        &self,
        group_key: &StateKey,
        resource_tag: &StructTag,
    ) -> PartialVMResult<bool>;
}

pub trait AsExecutorView {
    /// 暴露底层 executor view，使 write op 转换能查询 metadata 和登记 read-before-write。
    fn as_executor_view(&self) -> &dyn ExecutorView;
}

pub trait AsResourceGroupView {
    /// 暴露资源组视图，使 respawned session 和 change set overlay 能复用资源组读取语义。
    fn as_resource_group_view(&self) -> &dyn ResourceGroupView;
}
