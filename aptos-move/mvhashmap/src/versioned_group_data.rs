// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    registered_dependencies::{take_dependencies, RegisteredReadDependencies},
    types::{
        Incarnation, MVDataError, MVDataOutput, MVGroupError, ShiftedTxnIndex, TxnIndex,
        ValueWithLayout, Version,
    },
    versioned_data::Entry as SizeEntry,
    VersionedData,
};
use anyhow::anyhow;
use aptos_aggregator::types::ReadPosition;
use aptos_infallible::Mutex;
use aptos_types::{
    error::{code_invariant_error, PanicError},
    write_set::{TransactionWrite, WriteOpKind},
};
use aptos_vm_types::{resolver::ResourceGroupSize, resource_group_adapter::group_size_as_sum};
use claims::{assert_ok, assert_some};
use dashmap::DashMap;
use equivalent::Equivalent;
use move_core_types::value::MoveTypeLayout;
use serde::Serialize;
use std::{
    collections::{
        btree_map::{BTreeMap, Entry::Vacant},
        HashSet,
    },
    fmt::Debug,
    hash::Hash,
};
use triomphe::Arc;

struct SizeAndDependencies {
    size: ResourceGroupSize,
    dependencies: Mutex<RegisteredReadDependencies>,
}

impl SizeAndDependencies {
    fn from_size(size: ResourceGroupSize) -> Self {
        Self {
            size,
            dependencies: Mutex::new(RegisteredReadDependencies::new()),
        }
    }

    fn from_size_and_dependencies(
        size: ResourceGroupSize,
        dependencies: BTreeMap<TxnIndex, Incarnation>,
    ) -> Self {
        Self {
            size,
            dependencies: Mutex::new(RegisteredReadDependencies::from_dependencies(dependencies)),
        }
    }
}

// TODO(BlockSTMv2): 重构普通数据与资源组的多版本映射逻辑，使资源组大小依赖
// 与普通 value 依赖共用同一套登记、迁移和失效路径。
#[derive(Default)]
struct VersionedGroupSize {
    size_entries: BTreeMap<ShiftedTxnIndex, SizeEntry<SizeAndDependencies>>,
    // 记录资源组大小在同一交易的不同 incarnation 或不同写入之间是否已经出现过可观测变化。
    // BlockSTMv1 读取 size 时允许穿过 `ESTIMATE`，但只有在这个标志仍为 `false` 时才安全：
    // 这表示即使估计项被下一次执行替换，当前读者看到的 size 仍与真实版本一致。
    // 一旦发现 size 变化就保持为 `true`，避免后续读者继续依赖估计值而漏掉重执行依赖。
    // TODO: 将 remove 的影响纳入同一启发式；理想情况下还应按交易索引区分影响范围，
    // 使区块早期的 size 变化不会无条件阻塞远晚于它的读者。
    size_has_changed: bool,
}

/// 维护资源组 `group_key` 到多版本 tagged value 与多版本 group size 的映射。
///
/// 这个结构由 Block-STM 执行器在并发执行、校验和提交物化阶段调用。普通资源值按
/// `(group_key, tag)` 存在 `values` 中，资源组整体大小单独存在 `group_sizes` 中；
/// 二者不是一次原子更新，因此读路径必须先判断 group 是否已初始化，再读取 tag value。
///
/// # 不变量
/// - 调用方必须先通过读取或 `set_raw_base_values` 建立 group 的 size 与 tag 集合，之后
///   才能写入同一 group；违反该 read-before-write 约定会触发代码不变量错误。
/// - `group_tags` 是提交物化用的 tag 超集，不要求确定性顺序；`finalize_group` 会再次按
///   最新版本过滤不存在或已删除的 tag。
/// - `values` 中的版本和 `group_sizes` 中的版本必须对应同一个已执行 incarnation，否则
///   size 依赖迁移和 tag 依赖失效会错误地保留已失效读者。
pub struct VersionedGroupData<K, T, V> {
    // TODO: 优化 key 表示，避免在只需要借用 key 的 API 中克隆并拼接 `(K, T)`。
    values: VersionedData<(K, T), V>,
    // TODO: AggregatorV1 下线且不再需要 `V: TransactionWrite` 约束后，切换为
    // `VersionedData<K, ResourceGroupSize>`，让 size 也复用普通多版本依赖逻辑。
    // `DashMap` 中存在某个 group key 的条目即表示该 group 已完成初始化；即使当前 tag
    // 集合为空，也允许后续写入基于这个占位 size entry 做版本比较。
    group_sizes: DashMap<K, VersionedGroupSize>,

    // 保存每个资源组曾经在 group API 中出现过的 tag 超集。当前实现将它与 group size
    // 初始化时机同步，但单独存储是为了让提交物化路径无需扫描 `values` 的所有复合 key。
    //
    // 这里的集合内容可能因并发执行顺序而不同；安全性来自 `finalize_group` 的二次过滤：
    // 只有在提交索引处仍有最新非删除值的 tag 才会进入最终 group。换句话说，
    // `group_tags` 只负责发现候选 tag，确定性与正确性由 Block-STM 校验阶段保证。
    group_tags: DashMap<K, HashSet<T>>,
}

// 以借用形式表示 `(group_key, tag)`，用于在 `DashMap<(K, T), _>` 中查找时避免克隆
// group key 和 tag。其 `Hash` 与 `Equivalent` 实现必须和真实 tuple key 完全一致。
#[derive(Clone)]
struct GroupKeyRef<'a, K, T> {
    group_key: &'a K,
    tag: &'a T,
}

// 允许 `GroupKeyRef` 作为借用 key 查询 `(K, T)`，相等关系必须逐字段匹配 tuple。
impl<'a, K, T> Equivalent<(K, T)> for GroupKeyRef<'a, K, T>
where
    K: Eq,
    T: Eq,
{
    fn equivalent(&self, key: &(K, T)) -> bool {
        self.group_key == &key.0 && self.tag == &key.1
    }
}

// 使用与 `(K, T)` 相同的字段顺序写入哈希状态，否则 `DashMap` 会在不同桶里查找。
impl<'a, K: Hash, T: Hash> std::hash::Hash for GroupKeyRef<'a, K, T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        // 与 tuple key 的 `Hash` 实现保持同样的组合方式。
        self.group_key.hash(state);
        self.tag.hash(state);
    }
}

// 错误路径中打印借用 key 时显式展示 group 与 tag，便于定位哪个资源组违反不变量。
impl<'a, K: Debug, T: Debug> Debug for GroupKeyRef<'a, K, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GroupKeyRef")
            .field("group_key", &self.group_key)
            .field("tag", &self.tag)
            .finish()
    }
}

impl<
        K: Hash + Clone + Debug + Eq,
        T: Hash + Clone + Debug + Eq + Serialize,
        V: TransactionWrite + PartialEq,
    > VersionedGroupData<K, T, V>
{
    pub(crate) fn empty() -> Self {
        Self {
            values: VersionedData::empty(),
            group_sizes: DashMap::new(),
            group_tags: DashMap::new(),
        }
    }

    pub(crate) fn num_keys(&self) -> usize {
        self.group_sizes.len()
    }

    pub fn set_raw_base_values(
        &self,
        group_key: K,
        base_values: Vec<(T, V)>,
    ) -> anyhow::Result<()> {
        let mut group_sizes = self.group_sizes.entry(group_key.clone()).or_default();

        // 当前初始化路径在持有 size 条目的可变访问权期间同时写入 size 与 value，
        // 确保 base value 与 base size 一起对后续读者可见。
        if let Vacant(entry) = group_sizes.size_entries.entry(ShiftedTxnIndex::zero_idx()) {
            // 仅在 base 尚未存在时计算 group size，避免重复初始化覆盖已有 storage 视图。
            let group_size = group_size_as_sum::<T>(
                base_values
                    .iter()
                    .flat_map(|(tag, value)| value.bytes().map(|b| (tag.clone(), b.len()))),
            )
            .map_err(|e| {
                anyhow!(
                    "Tag serialization error in resource group at {:?}: {:?}",
                    group_key.clone(),
                    e
                )
            })?;

            entry.insert(SizeEntry::new(SizeAndDependencies::from_size(group_size)));

            let mut superset_tags = self.group_tags.entry(group_key.clone()).or_default();
            for (tag, value) in base_values.into_iter() {
                superset_tags.insert(tag.clone());
                self.values.set_base_value(
                    (group_key.clone(), tag),
                    ValueWithLayout::RawFromStorage(Arc::new(value)),
                );
            }
        }

        Ok(())
    }

    pub fn update_tagged_base_value_with_layout(
        &self,
        group_key: K,
        tag: T,
        value: V,
        layout: Option<Arc<MoveTypeLayout>>,
    ) {
        self.values.set_base_value(
            (group_key, tag),
            ValueWithLayout::Exchanged(Arc::new(value), layout.clone()),
        );
    }

    /// 写入某个资源组在指定交易版本上的 tag value 与 group size。
    ///
    /// 返回值表示这次写入是否改变了 BlockSTMv1 需要重新校验的可观测行为：
    /// - 当前 incarnation 写入了上一 incarnation 没有写过的新 tag；
    /// - 或者该交易写入生效后，读者会看到与写入前不同的 group size。
    ///
    /// `prev_tags` 由调用方传入，用来描述上一 incarnation 的写集合；本函数不会拥有旧集合，
    /// 只通过差集判断行为是否扩大。调用前 group 必须已经初始化，否则 size 与 tag 超集都没有
    /// 可挂载的版本根。
    pub fn write(
        &self,
        group_key: K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        values: impl IntoIterator<Item = (T, (V, Option<Arc<MoveTypeLayout>>))>,
        size: ResourceGroupSize,
        prev_tags: HashSet<T>,
    ) -> Result<bool, PanicError> {
        let mut group_sizes = self.group_sizes.get_mut(&group_key).ok_or_else(|| {
            // 写入前必须已通过读取或 base 初始化建立 size entry。
            code_invariant_error("Group (sizes) must be initialized to write to")
        })?;
        let (mut ret, _) = self.data_write_impl::<false>(
            &group_key,
            txn_idx,
            incarnation,
            values,
            prev_tags.iter().collect(),
        )?;

        if !(group_sizes.size_has_changed && ret) {
            let (size_changed, update_flag) = Self::get_latest_entry(
                &group_sizes.size_entries,
                txn_idx,
                ReadPosition::AfterCurrentTxn,
            )
            .ok_or_else(|| {
                code_invariant_error("Initialized group sizes must contain storage version")
            })
            .map(|(idx, prev_size)| {
                (
                    prev_size.value.size != size,
                    // 只有当变化来自非 storage 版本，或同一交易已经进入后续 incarnation，
                    // 才把 `size_has_changed` 置为永久保守状态。incarnation 0 的首次写入
                    // 只是建立交易版本，不应让估计读无条件失败。
                    *idx != ShiftedTxnIndex::zero_idx() || incarnation > 0,
                )
            })?;

            if size_changed {
                ret = true;
                if update_flag {
                    group_sizes.size_has_changed = true;
                }
            }
        }

        group_sizes.size_entries.insert(
            ShiftedTxnIndex::new(txn_idx),
            SizeEntry::new(SizeAndDependencies::from_size(size)),
        );

        Ok(ret)
    }

    pub fn write_v2(
        &self,
        group_key: K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        values: impl IntoIterator<Item = (T, (V, Option<Arc<MoveTypeLayout>>))>,
        size: ResourceGroupSize,
        prev_tags: HashSet<&T>,
    ) -> Result<BTreeMap<TxnIndex, Incarnation>, PanicError> {
        let (_, mut invalidated_dependencies) =
            self.data_write_impl::<true>(&group_key, txn_idx, incarnation, values, prev_tags)?;

        // V2 先写 tag value，再在持有 size entry 可变访问权时写 group size。这样读者一旦
        // 看到新的 size 版本，就能假定同一交易的 value 版本已经发布。
        let mut group_sizes = self.group_sizes.get_mut(&group_key).ok_or_else(|| {
            // 这里依赖 read-before-write：读取阶段会初始化 `group_sizes` 和 `group_tags`。
            // 写路径需要这些结构承载 size 依赖与 tag 超集，因此缺失时属于调用方破坏内部不变量。
            // 读 API 返回 `Uninitialized` / `TagNotFound` 是正常初始化流程的一部分。
            // TODO(BlockSTMv2): 重构 MVHashMap 与 group 初始化逻辑时，一并消除或显式化
            // read-before-write 约束。
            code_invariant_error("Group (sizes) must be initialized to write to")
        })?;

        // `store_deps` 保存可以从旧 size entry 迁移到新 size entry 的读依赖：这些交易索引
        // 在插入 `txn_idx` 之后会改为读取新 entry，但如果 size 数值相同，它们的读取结果仍然有效。
        // 一旦 size 发生变化，依赖不能迁移，必须加入 `invalidated_dependencies` 触发重执行。
        let store_deps: BTreeMap<TxnIndex, Incarnation> = Self::get_latest_entry(
            &group_sizes.size_entries,
            txn_idx,
            ReadPosition::AfterCurrentTxn,
        )
        .map_or_else(BTreeMap::new, |(_, size_entry)| {
            let new_deps = size_entry.value.dependencies.lock().split_off(txn_idx + 1);

            if size_entry.value.size == size {
                // size 未变化，旧读依赖可以迁移到新 entry。
                new_deps
            } else {
                invalidated_dependencies.extend(new_deps);
                BTreeMap::new()
            }
        });

        group_sizes.size_entries.insert(
            ShiftedTxnIndex::new(txn_idx),
            SizeEntry::new(SizeAndDependencies::from_size_and_dependencies(
                size, store_deps,
            )),
        );

        Ok(invalidated_dependencies.take())
    }

    /// 将某个交易在资源组上的所有相关版本标记为估计值。
    ///
    /// abort 后等待下一 incarnation 重执行时调用。被标记的 tag value 与 group size 必须已经存在；
    /// 缺失表示调度器在没有记录写输出的情况下尝试撤销该交易，因此直接 panic 暴露不变量破坏。
    pub fn mark_estimate(&self, group_key: &K, txn_idx: TxnIndex, tags: HashSet<&T>) {
        for tag in tags {
            // 使用借用 key 避免在 abort 快路径上克隆 group key。
            let key_ref = GroupKeyRef { group_key, tag };
            self.values.mark_estimate(&key_ref, txn_idx);
        }

        self.group_sizes
            .get(group_key)
            .expect("Path must exist")
            .size_entries
            .get(&ShiftedTxnIndex::new(txn_idx))
            .expect("Entry by the txn must exist to mark estimate")
            .mark_estimate();
    }

    /// 删除某个交易在资源组上的所有 speculative entry。
    ///
    /// BlockSTMv1 在 estimate 标记后调用此函数清理旧 incarnation 的输出。删除 value 后再删除
    /// size entry，确保后续读者不会看到孤立的 size 版本。
    pub fn remove(&self, group_key: &K, txn_idx: TxnIndex, tags: HashSet<T>) {
        self.remove_impl::<false>(
            group_key,
            txn_idx,
            tags.iter().collect(),
            &mut RegisteredReadDependencies::new(),
        )
        .expect("remove_impl with V1 never fails");

        // TODO: 如果删除后可观测 size 与删除前不同，也应考虑设置 `size_has_changed`。
        assert_some!(
            self.group_sizes
                .get_mut(group_key)
                .expect("Path must exist")
                .size_entries
                .remove(&ShiftedTxnIndex::new(txn_idx)),
            "Entry for the txn must exist to be deleted"
        );
    }

    pub fn remove_v2(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
        tags: HashSet<&T>,
    ) -> Result<BTreeMap<TxnIndex, Incarnation>, PanicError> {
        let mut invalidated_dependencies = RegisteredReadDependencies::new();
        self.remove_impl::<true>(group_key, txn_idx, tags, &mut invalidated_dependencies)?;

        let mut group_sizes = self.group_sizes.get_mut(group_key).ok_or_else(|| {
            code_invariant_error(format!(
                "Group sizes at key {:?} must exist for remove_v2",
                group_key
            ))
        })?;
        let removed_size_entry = group_sizes
            .size_entries
            .remove(&ShiftedTxnIndex::new(txn_idx))
            .ok_or_else(|| {
                code_invariant_error(format!(
                    "Group size entry at key {:?} for the txn {} must exist for remove_v2",
                    group_key, txn_idx
                ))
            })?;

        // 处理挂在被删除 size entry 上的读依赖：如果删除后读者会落到相同 size 的前序 entry，
        // 可以迁移依赖；否则必须失效这些读者。
        let mut removed_size_deps = take_dependencies(&removed_size_entry.value.dependencies);
        if let Some((_, next_lower_entry)) = Self::get_latest_entry(
            &group_sizes.size_entries,
            txn_idx,
            ReadPosition::BeforeCurrentTxn,
        ) {
            // 删除后读者会命中的前序 entry 若 size 相同，则读取结果未变，可以把依赖移动过去；
            // `extend_with_higher_dependencies` 会保留索引更高的读者并检查顺序不变量。
            if next_lower_entry.value.size == removed_size_entry.value.size {
                next_lower_entry
                    .value
                    .dependencies
                    .lock()
                    .extend_with_higher_dependencies(std::mem::take(&mut removed_size_deps))?;
            }
        }

        // 没有被迁移的依赖说明读取结果可能变化，需要交还调度器触发对应交易重执行。
        invalidated_dependencies.extend(removed_size_deps);
        Ok(invalidated_dependencies.take())
    }

    /// 读取指定资源组 tag 在 `txn_idx` 之前可见的最新值，不登记读依赖。
    ///
    /// 返回的 `Version` 标明值来自 storage/pre-block 版本还是区块内交易版本。此接口用于
    /// BlockSTMv1 的读取与提交物化路径，因此不会把当前交易登记到依赖集合中。
    pub fn fetch_tagged_data_no_record(
        &self,
        group_key: &K,
        tag: &T,
        txn_idx: TxnIndex,
    ) -> Result<(Version, ValueWithLayout<V>), MVGroupError> {
        let key_ref = GroupKeyRef { group_key, tag };

        // `group_sizes` 与 `values` 不是原子快照，读取顺序会影响错误语义。必须先判断初始化状态，
        // 再读取 tag value；否则可能先没读到 value，随后并发初始化插入 size，最终把尚未初始化
        // 误报成 `TagNotFound`。写路径总是先写 value 后写 size，因此观察到未初始化但读到 value
        // 是安全的，`convert_tagged_data` 会按未初始化语义处理。
        let initialized = self.group_sizes.contains_key(group_key);

        let data_value = self.values.fetch_data_no_record(&key_ref, txn_idx);
        self.convert_tagged_data(data_value, initialized)
    }

    // BlockSTMv2 的读取接口；返回 value 的同时把 `(txn_idx, incarnation)` 登记到命中的版本上。
    pub fn fetch_tagged_data_and_record_dependency(
        &self,
        group_key: &K,
        tag: &T,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<(Version, ValueWithLayout<V>), MVGroupError> {
        let key_ref = GroupKeyRef { group_key, tag };

        // 与无记录读取相同，这里必须先取初始化状态再读 value，以免并发初始化把错误类型从
        // `Uninitialized` 扭曲为 `TagNotFound`。依赖登记只发生在实际命中的 value entry 上。
        // TODO(BlockSTMv2): 全面重做资源组初始化逻辑，消除这类跨结构顺序约束。
        let initialized = self.group_sizes.contains_key(group_key);

        let data_value =
            self.values
                .fetch_data_and_record_dependency(&key_ref, txn_idx, incarnation);
        self.convert_tagged_data(data_value, initialized)
    }

    // BlockSTMv1 使用的 size 读取接口，不登记读依赖。遇到 `ESTIMATE` 时，只有在
    // `size_has_changed == false` 的保守条件下才允许直接返回估计 size。
    pub fn get_group_size_no_record(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
    ) -> Result<ResourceGroupSize, MVGroupError> {
        match self.group_sizes.get(group_key) {
            Some(g) => {
                Self::get_latest_entry(&g.size_entries, txn_idx, ReadPosition::BeforeCurrentTxn)
                    .map_or(Err(MVGroupError::Uninitialized), |(idx, size)| {
                        if size.is_estimate() && g.size_has_changed {
                            Err(MVGroupError::Dependency(
                                idx.idx().expect("May not depend on storage version"),
                            ))
                        } else {
                            Ok(size.value.size)
                        }
                    })
            },
            None => Err(MVGroupError::Uninitialized),
        }
    }

    // BlockSTMv2 使用的 size 读取接口，会把当前交易登记到命中的 size entry 的依赖集合中。
    pub fn get_group_size_and_record_dependency(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<ResourceGroupSize, MVGroupError> {
        match self.group_sizes.get(group_key) {
            Some(g) => {
                Self::get_latest_entry(&g.size_entries, txn_idx, ReadPosition::BeforeCurrentTxn)
                    .map_or(Err(MVGroupError::Uninitialized), |(_, size)| {
                        // TODO(BlockSTMv2): 重构 MVHashMap 后将这里的断言式错误改为 `PanicError`。
                        assert_ok!(size.value.dependencies.lock().insert(txn_idx, incarnation));
                        Ok(size.value.size)
                    })
            },
            None => Err(MVGroupError::Uninitialized),
        }
    }

    pub fn validate_group_size(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
        group_size_to_validate: ResourceGroupSize,
    ) -> bool {
        self.get_group_size_no_record(group_key, txn_idx) == Ok(group_size_to_validate)
    }

    /// 物化指定提交索引处的完整资源组内容。
    ///
    /// `txn_idx` 必须对应已经提交的前缀：所有 `<= txn_idx` 的交易输出都不再被 estimate、
    /// remove 或后续 incarnation 覆盖。函数先遍历 `group_tags` 中的候选 tag，再按
    /// `txn_idx + 1` 读取最新值并过滤删除项，最终返回执行器输出仍然需要的完整 group。
    ///
    /// 这里主要移动和克隆 `Arc` 指向的值，不重新序列化整个 group；后续阶段可以在确定提交后再做
    /// 昂贵的序列化。若读取到未初始化、依赖或其他不应出现在已提交前缀中的错误，则表示 Block-STM
    /// 校验或提交顺序破坏了内部不变量。
    pub fn finalize_group(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
    ) -> Result<(Vec<(T, ValueWithLayout<V>)>, ResourceGroupSize), PanicError> {
        let superset_tags = self
            .group_tags
            .get(group_key)
            .expect("Group tags must be set")
            .clone();

        let committed_group = superset_tags
            .into_iter()
            .map(
                |tag| match self.fetch_tagged_data_no_record(group_key, &tag, txn_idx + 1) {
                    Ok((_, value)) => Ok((value.write_op_kind() != WriteOpKind::Deletion)
                        .then(|| (tag, value.clone()))),
                    Err(MVGroupError::TagNotFound) => Ok(None),
                    Err(e) => Err(code_invariant_error(format!(
                        "Unexpected error in finalize group fetching value {:?}",
                        e
                    ))),
                },
            )
            .collect::<Result<Vec<_>, PanicError>>()?
            .into_iter()
            .flatten()
            .collect();
        Ok((
            committed_group,
            self.get_group_size_no_record(group_key, txn_idx + 1)
                .map_err(|e| {
                    code_invariant_error(format!(
                        "Unexpected error in finalize group get size {:?}",
                        e
                    ))
                })?,
        ))
    }
}

// 私有辅助方法。
impl<
        K: Hash + Clone + Debug + Eq,
        T: Hash + Clone + Debug + Eq + Serialize,
        V: TransactionWrite + PartialEq,
    > VersionedGroupData<K, T, V>
{
    /// 查找给定交易索引之前最近的版本 entry。
    ///
    /// `ReadPosition` 决定当前交易自己的版本是否可见：`BeforeCurrentTxn` 排除当前交易，
    /// `AfterCurrentTxn` 包含当前交易写入。封装这一模式可以避免调用点重复手写
    /// `range(..ShiftedTxnIndex::new(...)).next_back()` 并犯 off-by-one 错误。
    fn get_latest_entry<Entry>(
        entries: &BTreeMap<ShiftedTxnIndex, Entry>,
        txn_idx: TxnIndex,
        read_position: ReadPosition,
    ) -> Option<(&ShiftedTxnIndex, &Entry)> {
        let before_idx = match read_position {
            ReadPosition::BeforeCurrentTxn => txn_idx,
            ReadPosition::AfterCurrentTxn => txn_idx + 1,
        };
        entries
            .range(..ShiftedTxnIndex::new(before_idx))
            .next_back()
    }

    // 删除 value entry，并通过传入的依赖集合原地累积需要失效的读者。
    fn remove_impl<const V2: bool>(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
        tags: HashSet<&T>,
        invalidated_deps: &mut RegisteredReadDependencies,
    ) -> Result<(), PanicError> {
        for tag in tags {
            let key_ref = GroupKeyRef { group_key, tag };
            if V2 {
                invalidated_deps.extend(self.values.remove_v2::<_, false>(&key_ref, txn_idx)?);
            } else {
                self.values.remove(&key_ref, txn_idx);
            }
        }
        Ok(())
    }

    // BlockSTMv1 与 V2 共用的 tag value 写入实现。
    //
    // 返回 pair 的两个分量分别服务不同调度器版本：
    // - V1 只关心 `bool`，它表示本次 incarnation 是否写入了上一 incarnation 没有的新 tag；
    // - V2 只关心 `RegisteredReadDependencies`，它收集因 value 覆盖或删除而失效的读者版本。
    fn data_write_impl<const V2: bool>(
        &self,
        group_key: &K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        values: impl IntoIterator<Item = (T, (V, Option<Arc<MoveTypeLayout>>))>,
        mut prev_tags: HashSet<&T>,
    ) -> Result<(bool, RegisteredReadDependencies), PanicError> {
        let mut ret_v1 = false;
        // 用包装类型累积依赖，保证 extend 时检查交易索引与 incarnation 的顺序不变量。
        let mut ret_v2 = RegisteredReadDependencies::new();
        let mut tags_to_write = vec![];

        {
            let superset_tags = self.group_tags.get(group_key).ok_or_else(|| {
                // 写入前必须已通过 read-before-write 初始化 tag 超集。
                code_invariant_error("Group (tags) must be initialized to write to")
            })?;

            for (tag, (value, layout)) in values.into_iter() {
                if !superset_tags.contains(&tag) {
                    tags_to_write.push(tag.clone());
                }

                ret_v1 |= !prev_tags.remove(&tag);

                if V2 {
                    ret_v2.extend(self.values.write_v2::<false>(
                        (group_key.clone(), tag),
                        txn_idx,
                        incarnation,
                        Arc::new(value),
                        layout,
                    )?);
                } else {
                    self.values.write(
                        (group_key.clone(), tag),
                        txn_idx,
                        incarnation,
                        Arc::new(value),
                        layout,
                    )?;
                }
            }
        }

        if !tags_to_write.is_empty() {
            // 上面只需要读访问判断 tag 是否已见过；真正扩展超集时才获取 `DashMap` 的可变 guard，
            // 减少与其他读取路径的冲突窗口。
            self.group_tags
                .get_mut(group_key)
                .expect("Group must be initialized")
                .extend(tags_to_write);
        }

        self.remove_impl::<V2>(group_key, txn_idx, prev_tags, &mut ret_v2)?;

        Ok((ret_v1, ret_v2))
    }

    fn convert_tagged_data(
        &self,
        data_value: anyhow::Result<MVDataOutput<V>, MVDataError>,
        initialized: bool,
    ) -> Result<(Version, ValueWithLayout<V>), MVGroupError> {
        match data_value {
            Ok(MVDataOutput::Versioned(version, value)) => Ok((version, value)),
            Err(MVDataError::Uninitialized) => Err(if initialized {
                MVGroupError::TagNotFound
            } else {
                MVGroupError::Uninitialized
            }),
            Err(MVDataError::Dependency(dep_idx)) => Err(MVGroupError::Dependency(dep_idx)),
            Ok(MVDataOutput::Resolved(_))
            | Err(MVDataError::Unresolved(_))
            | Err(MVDataError::DeltaApplicationFailure) => {
                unreachable!("Not using aggregatorV1")
            },
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::types::{
        test::{KeyType, TestValue},
        StorageVersion,
    };
    use claims::{
        assert_err, assert_matches, assert_none, assert_ok, assert_ok_eq, assert_some_eq,
    };
    use std::collections::HashMap;
    use test_case::test_case;

    // 覆盖 V2 接口中的依赖追踪。base entry 的 size 在写入时计算，但测试可以手动安排其他
    // 版本记录的 size，因此这里分别测试 value 依赖和 size 依赖，避免另一类依赖提前失效同一批读者。
    #[test_case(true, true, false; "value test: mid value high, mid size low")]
    #[test_case(true, false, false; "value test: mid value low, mid size low")]
    #[test_case(false, false, true; "size test: mid size high, mid value low")]
    #[test_case(false, false, false; "size test: mid size low, mid value low")]
    fn test_dependency_tracking(
        test_value_or_size: bool,
        mid_value_matches_low: bool,
        mid_size_matches_low: bool,
    ) {
        // 初始化资源组 key 与单个 tag。
        let group_key = KeyType(b"/group/test".to_vec());
        let tag: usize = 1;

        // 构造低版本、高版本以及中间写入使用的 value。
        let base_value = TestValue::creation_with_len(1);
        let high_value = TestValue::creation_with_len(2);
        let mid_value = if mid_value_matches_low {
            base_value.clone()
        } else {
            high_value.clone()
        };

        // `set_raw_base_values` 会按真实字节计算 base size；high size 则故意使用可区分的值，
        // 让测试能控制中间写入是否与低版本 size 相等。
        let one_entry_len = base_value.bytes().unwrap().len();
        let base_size = group_size_as_sum(vec![(&tag, one_entry_len)].into_iter()).unwrap();
        let high_size = ResourceGroupSize::Combined {
            num_tagged_resources: 3,
            all_tagged_resources_size: 20,
        };
        let mid_size = if mid_size_matches_low {
            base_size
        } else {
            high_size
        };

        // 固定索引：`mid_idx` 是可能插入并失效依赖的写入，`high_idx` 是先写入的高版本。
        let mid_idx: TxnIndex = 5; // 可能触发失效的中间写入索引。
        let high_idx: TxnIndex = 10; // 首个高版本写入索引。
        let inc_1: Incarnation = 1; // 简化测试的固定 incarnation。

        // 建立资源组，并准备 storage base 与高版本写入。
        let group_data = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();
        assert_ok!(
            group_data.set_raw_base_values(group_key.clone(), vec![(tag, base_value.clone())],)
        );
        assert_ok!(group_data.write_v2(
            group_key.clone(),
            high_idx,
            inc_1,
            vec![(tag, (high_value.clone(), None))],
            high_size,
            HashSet::new(),
        ));

        // 依赖索引覆盖高版本之后、中间与高版本之间，以及中间之前三段。
        let dependency_indices = [
            15, 20, // > high_idx
            6, 10, // (mid_idx, high_idx]
            2, 5, // ..=mid_idx
        ];

        let mut all_value_deps = BTreeMap::new();
        let mut all_size_deps = BTreeMap::new();
        for idx in dependency_indices {
            if test_value_or_size {
                // 通过读取 tag value 登记 value 依赖。
                let res = group_data
                    .fetch_tagged_data_and_record_dependency(&group_key, &tag, idx, inc_1)
                    .unwrap();
                assert_eq!(
                    res.0,
                    if idx > high_idx {
                        Ok((high_idx, inc_1))
                    } else {
                        Err(StorageVersion)
                    }
                );
                assert_eq!(
                    res.1,
                    if idx > high_idx {
                        ValueWithLayout::Exchanged(Arc::new(high_value.clone()), None)
                    } else {
                        ValueWithLayout::RawFromStorage(Arc::new(base_value.clone()))
                    }
                );
                all_value_deps.insert(idx, inc_1);
            } else {
                // 通过读取 group size 登记 size 依赖。
                assert_ok!(group_data.get_group_size_and_record_dependency(&group_key, idx, inc_1));
                all_size_deps.insert(idx, inc_1);
            }
        }

        // 将 base value 切成 `Exchanged` 形态，确保后续校验比较的是同一种 layout 表示。
        group_data.update_tagged_base_value_with_layout(
            group_key.clone(),
            tag,
            base_value.clone(),
            None,
        );
        assert_eq!(
            group_data
                .fetch_tagged_data_and_record_dependency(&group_key, &tag, 2, 1)
                .unwrap(),
            (
                Err(StorageVersion),
                ValueWithLayout::Exchanged(Arc::new(base_value.clone()), None)
            )
        );

        // 在中间索引写入新版本，验证只失效读取结果真正发生变化的依赖。
        let write_invalidated_deps = group_data
            .write_v2(
                group_key.clone(),
                mid_idx,
                inc_1,
                vec![(tag, (mid_value.clone(), None))],
                mid_size,
                HashSet::new(),
            )
            .unwrap();
        let expected_invalidated = all_value_deps
            .clone()
            .into_iter()
            .filter(|&(idx, _)| idx > mid_idx && idx <= high_idx && !mid_value_matches_low)
            .chain(
                all_size_deps
                    .clone()
                    .into_iter()
                    .filter(|&(idx, _)| idx > mid_idx && idx <= high_idx && !mid_size_matches_low),
            )
            .collect::<BTreeMap<_, _>>();
        assert_eq!(write_invalidated_deps, expected_invalidated);
        // 删除高版本后，验证依赖会迁移到相同结果的前序 entry，或在结果变化时被失效。
        let remove_invalidated_deps = group_data
            .remove_v2(&group_key, high_idx, HashSet::from([&tag]))
            .unwrap();
        let expected_invalidated = all_value_deps
            .into_iter()
            // 在这个测试布局中，与低版本相同就意味着与被删除的高版本不同。
            .filter(|&(idx, _)| idx > high_idx && mid_value_matches_low)
            .chain(
                all_size_deps
                    .clone()
                    .into_iter()
                    .filter(|&(idx, _)| idx > high_idx && mid_size_matches_low),
            )
            .collect::<BTreeMap<_, _>>();
        assert_eq!(remove_invalidated_deps, expected_invalidated);

        // 检查内部 size entry 上保留下来的依赖，确认迁移方向与失效集合一致。
        let group_sizes = group_data.group_sizes.get(&group_key).unwrap();
        {
            let mid_deps = &group_sizes
                .size_entries
                .get(&ShiftedTxnIndex::new(mid_idx))
                .unwrap()
                .value
                .dependencies;
            assert_eq!(
                take_dependencies(mid_deps),
                all_size_deps
                    .clone()
                    .into_iter()
                    .filter(
                        |&(idx, _)| (idx > mid_idx && idx <= high_idx && mid_size_matches_low)
                            || (idx > high_idx && !mid_size_matches_low)
                    )
                    .collect::<BTreeMap<_, _>>()
            );
        }
        {
            let base_deps = &group_sizes
                .size_entries
                .get(&ShiftedTxnIndex::zero_idx())
                .unwrap()
                .value
                .dependencies;
            assert_eq!(
                take_dependencies(base_deps),
                all_size_deps
                    .into_iter()
                    .filter(|&(idx, _)| idx <= mid_idx)
                    .collect::<BTreeMap<_, _>>()
            );
        }

        // 最后确认高索引读者能读到中间写入后的 value 与 size。
        let (_, value) = group_data
            .fetch_tagged_data_and_record_dependency(
                &group_key, &tag, 21, inc_1, // 高于测试中的所有版本索引。
            )
            .unwrap();
        assert_eq!(value, ValueWithLayout::Exchanged(Arc::new(mid_value), None));
        let size = group_data
            .get_group_size_and_record_dependency(&group_key, 21, inc_1)
            .unwrap();
        assert_eq!(size, mid_size);
    }

    // storage 读出的 entry 可能还带着未处理 layout；当它与已处理的 `Exchanged` layout
    // 例如包含 delayed field ID 的布局比较时应校验失败。另一组用例把正确 layout 记录在
    // 交易 0 的版本上，确认此时依赖不会被错误失效。
    #[test_case(true; "raw storage layout fails validation")]
    #[test_case(false; "exchanged layout passes validation")]
    fn test_raw_storage_layout_validation(raw_storage_layout: bool) {
        let group_key = KeyType(b"/group/test".to_vec());
        let tag: usize = 1;

        let group_data = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();
        let base_value = TestValue::creation_with_len(1);
        let one_entry_len = base_value.bytes().unwrap().len();
        let base_size = group_size_as_sum(vec![(&tag, one_entry_len)].into_iter()).unwrap();

        assert_ok!(
            group_data.set_raw_base_values(group_key.clone(), vec![(tag, base_value.clone())])
        );
        if !raw_storage_layout {
            assert_ok!(group_data.write_v2(
                group_key.clone(),
                0,
                1,
                vec![(tag, (base_value.clone(), None))],
                base_size,
                HashSet::new(),
            ));
        }

        let (version, value) = group_data
            .fetch_tagged_data_and_record_dependency(&group_key, &tag, 5, 2)
            .unwrap();
        assert_eq!(
            version,
            if raw_storage_layout {
                Err(StorageVersion)
            } else {
                Ok((0, 1))
            }
        );
        assert_eq!(
            value,
            if raw_storage_layout {
                ValueWithLayout::RawFromStorage(Arc::new(base_value.clone()))
            } else {
                ValueWithLayout::Exchanged(Arc::new(base_value.clone()), None)
            }
        );

        let invalidated_deps = group_data
            .write_v2(
                group_key.clone(),
                2,
                1,
                vec![(tag, (base_value.clone(), None))],
                base_size,
                HashSet::new(),
            )
            .unwrap();
        assert_eq!(
            invalidated_deps,
            if raw_storage_layout {
                BTreeMap::from([(5, 2)])
            } else {
                BTreeMap::new()
            }
        );
    }

    // 覆盖一次写入或删除后，同一资源组内部分 tag 校验通过、部分 tag 校验失败的情况。
    // 测试确保只返回真正应失效的依赖。布局如下：
    //
    //                    资源组内容：
    //                    TAG 0       TAG 1
    //
    //  txn 10             depB0      depB1
    //  txn 9                B          B
    //                       |          |
    //  txn 8              depA0      depA1
    //  txn 7   test writes (A, B) or (B, A)
    //                       |          |
    //  txn 6                A          A
    //
    //  写入 `(A, B)` 时应只失效 `depA1`，写入 `(B, A)` 时则只失效 `depA0`。
    //  随后对删除 txn 9 输出的路径做对称检查。
    //
    // 为了校验语义 `A != B`；第二个参数决定差异来自 value 本身，还是来自两边都设置 layout
    // 导致深度比较被跳过并判定校验失败。
    #[test_case(true, true; "partial: A, B, different values")]
    #[test_case(true, false; "partial: A, B, set layouts")]
    #[test_case(false, true; "partial: B, A, different values")]
    #[test_case(false, false; "partial: B, A, set layouts")]
    fn test_partial_invalidation(case_a_b: bool, different_values: bool) {
        let group_key = KeyType(b"/group/test".to_vec());
        let tag0: usize = 0;
        let tag1: usize = 1;

        let group_data = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        // 构造两个可区分的测试 value。
        let value_a = TestValue::creation_with_len(1);
        let value_b = TestValue::creation_with_len(2);
        let invariant_size = ResourceGroupSize::Combined {
            num_tagged_resources: 3,
            all_tagged_resources_size: 20,
        };

        // 根据 `different_values` 构造 pair：为 `true` 时通过 value 差异触发校验；
        // 为 `false` 时使用相同 value 但设置 layout，使校验因避免深度 layout 比较而失败。
        let pair_a = if different_values {
            (value_a.clone(), None)
        } else {
            (value_a.clone(), Some(Arc::new(MoveTypeLayout::Bool)))
        };
        let pair_b = if different_values {
            (value_b.clone(), None)
        } else {
            (value_a.clone(), Some(Arc::new(MoveTypeLayout::Bool))) // `different_values=false` 时与 `pair_a` 使用同一 value。
        };

        // 先初始化资源组；否则写路径会因缺少 size entry 认为 read-before-write 不变量被破坏。
        assert_ok!(group_data.set_raw_base_values(group_key.clone(), vec![]));

        // 初始布局：txn 6 写入 A，txn 8 对两个 tag 登记依赖。
        assert_ok!(group_data.write_v2(
            group_key.clone(),
            6,
            1,
            vec![(tag0, pair_a.clone()), (tag1, pair_a.clone())],
            invariant_size,
            HashSet::new(),
        ));
        assert_eq!(
            group_data
                .fetch_tagged_data_and_record_dependency(&group_key, &tag0, 8, 0)
                .unwrap()
                .0,
            Ok((6, 1))
        );
        assert_eq!(
            group_data
                .fetch_tagged_data_and_record_dependency(&group_key, &tag1, 8, 1)
                .unwrap()
                .0,
            Ok((6, 1))
        );

        // txn 9 写入 B，txn 10 登记依赖；incarnation 中编码 tag 便于断言返回集合。
        assert_ok!(group_data.write_v2(
            group_key.clone(),
            9,
            1,
            vec![(tag0, pair_b.clone()), (tag1, pair_b.clone())],
            invariant_size,
            HashSet::new(),
        ));
        assert_eq!(
            group_data
                .fetch_tagged_data_and_record_dependency(&group_key, &tag0, 10, 0)
                .unwrap()
                .0,
            Ok((9, 1))
        );
        assert_eq!(
            group_data
                .fetch_tagged_data_and_record_dependency(&group_key, &tag1, 10, 1)
                .unwrap()
                .0,
            Ok((9, 1))
        );

        // 根据 `case_a_b` 在 txn 7 插入混合写入，观察它对 txn 8 依赖的影响。
        let write_value = if case_a_b {
            vec![(tag0, pair_a.clone()), (tag1, pair_b.clone())]
        } else {
            vec![(tag0, pair_b.clone()), (tag1, pair_a.clone())]
        };

        let write_invalidated = group_data
            .write_v2(
                group_key.clone(),
                7,
                1,
                write_value,
                invariant_size,
                HashSet::new(),
            )
            .unwrap();
        let expected_invalidated = if different_values {
            if case_a_b {
                // 写入 `(A, B)` 时，只有 tag 1 的旧依赖应被失效。
                BTreeMap::from([(8, 1)])
            } else {
                // 写入 `(B, A)` 时，只有 tag 0 的旧依赖应被失效。
                BTreeMap::from([(8, 0)])
            }
        } else {
            // layout 形态下两个 tag 都无法通过深度校验，因此两个依赖都应失效。
            BTreeMap::from([(8, 0), (8, 1)])
        };
        assert_eq!(write_invalidated, expected_invalidated);

        // 删除 txn 9 输出后，高版本读者应回落到 txn 7 的混合写入。
        let remove_invalidated = group_data
            .remove_v2(&group_key, 9, HashSet::from([&tag0, &tag1]))
            .unwrap();
        let expected_invalidated = if different_values {
            if case_a_b {
                BTreeMap::from([(10, 0)])
            } else {
                BTreeMap::from([(10, 1)])
            }
        } else {
            // layout 形态下删除后两个 tag 都无法确认等价，因此两个高版本依赖都应失效。
            BTreeMap::from([(10, 0), (10, 1)])
        };
        assert_eq!(remove_invalidated, expected_invalidated);
    }

    #[should_panic]
    #[test_case(0)]
    #[test_case(1)]
    #[test_case(2)]
    fn group_no_path_exists(test_idx: usize) {
        let ap = KeyType(b"/foo/b".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        match test_idx {
            0 => {
                map.mark_estimate(&ap, 1, HashSet::new());
            },
            1 => {
                map.remove(&ap, 2, HashSet::new());
            },
            2 => {
                let _ = map.finalize_group(&ap, 0);
            },
            _ => unreachable!("Wrong test index"),
        }
    }

    #[test]
    fn group_write_behavior_changes() {
        let ap_0 = KeyType(b"/foo/a".to_vec());
        let ap_1 = KeyType(b"/foo/b".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();
        assert_ok!(map.set_raw_base_values(ap_0.clone(), vec![]));
        assert_ok!(map.set_raw_base_values(ap_1.clone(), vec![]));

        let test_values = vec![
            (0usize, (TestValue::creation_with_len(1), None)),
            (1usize, (TestValue::creation_with_len(1), None)),
        ];
        let test_tags: HashSet<usize> = (0..2).collect();

        // 这些 size 只需要在测试内部可区分，不要求与写入 value 的字节完全一致。
        let fake_size = ResourceGroupSize::Combined {
            num_tagged_resources: 2,
            all_tagged_resources_size: 20,
        };
        let fake_changed_size = ResourceGroupSize::Combined {
            num_tagged_resources: 3,
            all_tagged_resources_size: 20,
        };

        let check_write = |ap: &KeyType<Vec<u8>>,
                           idx,
                           incarnation,
                           size,
                           prev_tags,
                           expected_write_ret,
                           expected_size_changed| {
            assert_ok_eq!(
                map.write(
                    ap.clone(),
                    idx,
                    incarnation,
                    test_values.clone().into_iter(),
                    size,
                    prev_tags,
                ),
                expected_write_ret
            );

            assert_eq!(
                map.group_sizes.get(ap).unwrap().size_has_changed,
                expected_size_changed,
            );
            assert_eq!(
                map.group_sizes
                    .get(ap)
                    .unwrap()
                    .size_entries
                    .get(&ShiftedTxnIndex::new(idx))
                    .unwrap()
                    .value
                    .size,
                size
            );
        };

        // incarnation 0 因上一轮 tag 为空而改变写行为，但首次建立版本不应设置 `size_has_changed`。
        check_write(&ap_0, 3, 0, fake_size, HashSet::new(), true, false);
        // 如果首次可见写入来自后续 incarnation，则说明同一交易已重执行，应设置保守标志。
        check_write(&ap_1, 5, 1, fake_size, HashSet::new(), true, true);

        // incarnation 1 写回相同 size，不应改变标志。
        check_write(&ap_0, 3, 1, fake_size, test_tags.clone(), false, false);
        // 即便 incarnation 大于 0，只要可观测 size 未变也不设置标志。
        check_write(&ap_0, 4, 1, fake_size, HashSet::new(), true, false);

        // incarnation 2 改变 size，应进入保守模式。
        check_write(
            &ap_0,
            3,
            2,
            fake_changed_size,
            test_tags.clone(),
            true,
            true,
        );
        // 标志一旦置位就保持为真，后续相同 size 写入也不会清除。
        check_write(
            &ap_0,
            3,
            3,
            fake_changed_size,
            test_tags.clone(),
            false,
            true,
        );
        check_write(&ap_0, 6, 0, fake_changed_size, HashSet::new(), true, true);
    }

    #[test]
    fn group_initialize_and_write() {
        let ap = KeyType(b"/foo/a".to_vec());
        let ap_empty = KeyType(b"/foo/b".to_vec());

        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();
        assert_matches!(
            map.get_group_size_no_record(&ap, 3),
            Err(MVGroupError::Uninitialized)
        );
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &1, 3),
            Err(MVGroupError::Uninitialized)
        );

        // 这里只测试版本可见性，size 数值不必与 value 字节精确对应。
        let idx_3_size = ResourceGroupSize::Combined {
            num_tagged_resources: 2,
            all_tagged_resources_size: 20,
        };
        // 未初始化资源组不能直接写入；正常路径应先读取或设置 base，使 size 与 tag 结构存在。
        assert_err!(map.write(
            ap.clone(),
            3,
            1,
            (0..2).map(|i| (i, (TestValue::creation_with_len(1), None))),
            idx_3_size,
            HashSet::new(),
        ));
        assert_ok!(map.set_raw_base_values(ap.clone(), vec![]));
        // 初始化后写入可以成功。
        assert_ok!(map.write(
            ap.clone(),
            3,
            1,
            // 写入 tag 0 和 tag 1。
            (0..2).map(|i| (i, (TestValue::creation_with_len(1), None))),
            idx_3_size,
            HashSet::new(),
        ));

        // 检查 size 在当前交易前后看到的版本不同。
        assert_ok_eq!(map.get_group_size_no_record(&ap, 4), idx_3_size);
        assert_ok_eq!(
            map.get_group_size_no_record(&ap, 3),
            ResourceGroupSize::zero_combined()
        );

        // 检查 tag value 的可见性和缺失语义。
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &1, 3),
            Err(MVGroupError::TagNotFound)
        );
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &3, 4),
            Err(MVGroupError::TagNotFound)
        );
        // `idx = 4` 已经越过 txn 3，应能看到该交易写入的值。
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 4).unwrap(),
            (
                Ok((3, 1)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(1)), None)
            )
        );

        // 另一个从未初始化的 group 仍应报告 `Uninitialized`。
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap_empty, &1, 3),
            Err(MVGroupError::Uninitialized)
        );
        assert_matches!(
            map.get_group_size_no_record(&ap_empty, 3),
            Err(MVGroupError::Uninitialized)
        );
    }

    #[test]
    fn group_base_and_write() {
        let ap = KeyType(b"/foo/a".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        // storage base 中包含 tag 0 和 tag 1。
        let base_values = vec![
            (0usize, TestValue::creation_with_len(1)),
            (1usize, TestValue::creation_with_len(2)),
        ];
        assert_ok!(map.set_raw_base_values(ap.clone(), base_values));

        assert_ok!(map.write(
            ap.clone(),
            4,
            0,
            // 交易版本写入 tag 1 和 tag 2。
            (1..3).map(|i| (i, (TestValue::creation_with_len(4), None))),
            ResourceGroupSize::zero_combined(),
            HashSet::new(),
        ));

        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &2, 4),
            Err(MVGroupError::TagNotFound)
        );
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &3, 5),
            Err(MVGroupError::TagNotFound)
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &2, 5).unwrap(),
            (
                Ok((4, 0)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(4)), None)
            )
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 4).unwrap(),
            (
                Err(StorageVersion),
                ValueWithLayout::RawFromStorage(Arc::new(TestValue::creation_with_len(2)))
            )
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &0, 6).unwrap(),
            (
                Err(StorageVersion),
                ValueWithLayout::RawFromStorage(Arc::new(TestValue::creation_with_len(1)))
            )
        );
    }

    #[test]
    fn group_read_write_estimate() {
        use MVGroupError::*;
        let ap = KeyType(b"/foo/f".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        let idx_5_size = ResourceGroupSize::Combined {
            num_tagged_resources: 2,
            all_tagged_resources_size: 20,
        };

        assert_ok!(map.set_raw_base_values(ap.clone(), vec![]));
        assert_ok!(map.write(
            ap.clone(),
            5,
            3,
            // tag 0 和 tag 1 的值由 `[txn_idx, incarnation]` 构造，便于断言来源版本。
            (0..2).map(|i| (i, (TestValue::new(vec![5, 3]), None))),
            idx_5_size,
            HashSet::new(),
        ));
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 12).unwrap(),
            (
                Ok((5, 3)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::new(vec![5, 3])), None)
            )
        );
        assert_ok!(map.write(
            ap.clone(),
            10,
            1,
            // tag 1 和 tag 2 写入更高版本，用于测试 estimate 依赖。
            (1..3).map(|i| (i, (TestValue::new(vec![10, 1]), None))),
            ResourceGroupSize::zero_combined(),
            HashSet::new(),
        ));
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 12).unwrap(),
            (
                Ok((10, 1)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::new(vec![10, 1])), None)
            )
        );

        let tags_012: Vec<usize> = (1..3).collect();
        map.mark_estimate(&ap, 10, tags_012.iter().collect());
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &1, 12),
            Err(Dependency(10))
        );
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &2, 12),
            Err(Dependency(10))
        );
        assert_matches!(
            map.fetch_tagged_data_no_record(&ap, &3, 12),
            Err(TagNotFound)
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &0, 12).unwrap(),
            (
                Ok((5, 3)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::new(vec![5, 3])), None)
            )
        );
        assert_matches!(map.get_group_size_no_record(&ap, 12), Err(Dependency(10)));

        map.remove(&ap, 10, (1..3).collect());
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &0, 12).unwrap(),
            (
                Ok((5, 3)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::new(vec![5, 3])), None)
            )
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 12).unwrap(),
            (
                Ok((5, 3)),
                ValueWithLayout::Exchanged(Arc::new(TestValue::new(vec![5, 3])), None)
            )
        );

        // 删除 txn 10 的 value 后，对应 size 版本也必须一起移除。
        assert_ok_eq!(map.get_group_size_no_record(&ap, 12), idx_5_size);
    }

    #[test]
    fn group_size_changed_dependency() {
        let ap = KeyType(b"/foo/f".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        let tag: usize = 5;
        let one_entry_len = TestValue::creation_with_len(1).bytes().unwrap().len();
        let two_entry_len = TestValue::creation_with_len(2).bytes().unwrap().len();
        let idx_5_size = group_size_as_sum(vec![(&tag, two_entry_len); 2].into_iter().chain(vec![
            (
                &tag,
                one_entry_len
            );
            3
        ]))
        .unwrap();
        let base_size = group_size_as_sum(vec![(&tag, one_entry_len); 4].into_iter()).unwrap();
        let idx_5_size_with_ones =
            group_size_as_sum(vec![(&tag, one_entry_len); 5].into_iter()).unwrap();

        assert_ok!(map.set_raw_base_values(
            ap.clone(),
            // base 中包含 tag 1 到 tag 4。
            (1..5)
                .map(|i| (i, TestValue::creation_with_len(1)))
                .collect(),
        ));
        assert_ok!(map.write(
            ap.clone(),
            5,
            0,
            // 写入 tag 0 和 tag 1。
            (0..2).map(|i| (i, (TestValue::creation_with_len(2), None))),
            idx_5_size,
            HashSet::new(),
        ));

        // incarnation 0 的首次写入和 base 差异不应设置 `size_has_changed`。
        assert!(!map.group_sizes.get(&ap).unwrap().size_has_changed);

        assert_ok_eq!(map.get_group_size_no_record(&ap, 5), base_size);
        assert!(map.validate_group_size(&ap, 4, base_size));
        assert!(!map.validate_group_size(&ap, 5, idx_5_size));
        assert_ok_eq!(map.get_group_size_no_record(&ap, 6), idx_5_size);

        // size 未发生可观测变化时，即使 entry 被标记为 estimate 也可以直接返回。
        let tags_01: Vec<usize> = (0..2).collect();
        map.mark_estimate(&ap, 5, tags_01.iter().collect());
        assert_ok_eq!(map.get_group_size_no_record(&ap, 12), idx_5_size);
        assert!(map.validate_group_size(&ap, 12, idx_5_size));
        assert!(!map.validate_group_size(&ap, 12, ResourceGroupSize::zero_combined()));

        // 写集合变化但 size 仍相同，保守标志仍不应被设置。
        assert_ok_eq!(
            map.write(
                ap.clone(),
                5,
                1,
                (0..3).map(|i| (i, (TestValue::creation_with_len(2), None))),
                idx_5_size,
                (0..2).collect(),
            ),
            true
        );
        assert!(!map.group_sizes.get(&ap).unwrap().size_has_changed);
        map.mark_estimate(&ap, 5, tags_01.iter().collect());
        assert_ok_eq!(map.get_group_size_no_record(&ap, 12), idx_5_size);
        assert!(map.validate_group_size(&ap, 12, idx_5_size));
        assert!(!map.validate_group_size(&ap, 12, ResourceGroupSize::zero_concrete()));

        // 当前实现中 remove 不影响 `size_has_changed`。
        map.remove(&ap, 5, (0..3).collect());
        assert!(!map.group_sizes.get(&ap).unwrap().size_has_changed);
        assert_ok_eq!(map.get_group_size_no_record(&ap, 4), base_size);
        assert!(map.validate_group_size(&ap, 6, base_size));

        assert_ok!(map.write(
            ap.clone(),
            5,
            2,
            (0..3).map(|i| (i, (TestValue::creation_with_len(1), None))),
            idx_5_size_with_ones,
            (0..2).collect(),
        ));
        // 后续 speculative 写入改变 size，应触发依赖保护。
        assert!(map.group_sizes.get(&ap).unwrap().size_has_changed);
        assert_ok_eq!(map.get_group_size_no_record(&ap, 10), idx_5_size_with_ones);
        assert!(map.validate_group_size(&ap, 10, idx_5_size_with_ones));
        assert!(!map.validate_group_size(&ap, 10, idx_5_size));
        assert_ok_eq!(map.get_group_size_no_record(&ap, 3), base_size);

        let tags_012: Vec<usize> = (0..3).collect();
        map.mark_estimate(&ap, 5, tags_012.iter().collect());
        assert_matches!(
            map.get_group_size_no_record(&ap, 12),
            Err(MVGroupError::Dependency(5))
        );
        assert!(!map.validate_group_size(&ap, 12, idx_5_size_with_ones));
        assert!(!map.validate_group_size(&ap, 12, idx_5_size));
    }

    #[test]
    fn group_write_tags_change_behavior() {
        let ap = KeyType(b"/foo/1".to_vec());

        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();
        assert_ok!(map.set_raw_base_values(ap.clone(), vec![],));

        assert_ok_eq!(
            map.write(
                ap.clone(),
                5,
                0,
                // 写入 tag 0 和 tag 1。
                (0..2).map(|i| (i, (TestValue::creation_with_len(2), None))),
                ResourceGroupSize::zero_combined(),
                HashSet::new(),
            ),
            true,
        );
        // 只有新写入 tag 不属于旧 tag 集合时，写行为才因 tag 变化需要重校验；少写某个旧 tag
        // 不会触发这个布尔返回值。资源组内单个资源不通过等值比较校验，group size 与元数据另存，
        // 因此删除 tag 的语义与普通资源版本类似。
        assert_ok_eq!(
            map.write(
                ap.clone(),
                5,
                1,
                // 只写 tag 0，仍包含在旧集合 `{0, 1}` 中。
                (0..1).map(|i| (i, (TestValue::creation_with_len(2), None))),
                ResourceGroupSize::zero_combined(),
                (0..2).collect(),
            ),
            false
        );
        assert_ok_eq!(
            map.write(
                ap.clone(),
                5,
                2,
                // 写 tag 0 和 tag 1，超出了旧集合 `{0}`。
                (0..2).map(|i| (i, (TestValue::creation_with_len(2), None))),
                ResourceGroupSize::zero_combined(),
                (0..1).collect(),
            ),
            true
        );
    }

    fn finalize_group_as_hashmap(
        map: &VersionedGroupData<KeyType<Vec<u8>>, usize, TestValue>,
        key: &KeyType<Vec<u8>>,
        idx: TxnIndex,
    ) -> (
        HashMap<usize, ValueWithLayout<TestValue>>,
        ResourceGroupSize,
    ) {
        let (group, size) = map.finalize_group(key, idx).unwrap();

        (group.into_iter().collect(), size)
    }

    #[test]
    fn group_finalize() {
        let ap = KeyType(b"/foo/f".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        let base_values: Vec<_> = (1..4)
            .map(|i| (i, TestValue::creation_with_len(i)))
            .collect();

        assert_ok!(map.set_raw_base_values(
            ap.clone(),
            // base 中包含 tag 1 到 tag 3。
            base_values.clone(),
        ));
        let base_size = group_size_as_sum(
            base_values
                .into_iter()
                .map(|(tag, value)| (tag, value.bytes().unwrap().len())),
        )
        .unwrap();

        // 这些 size 只用于区分不同写入版本，不要求与 value 字节一致。
        let idx_3_size = ResourceGroupSize::Combined {
            num_tagged_resources: 2,
            all_tagged_resources_size: 20,
        };
        let idx_5_size = ResourceGroupSize::Combined {
            num_tagged_resources: 5,
            all_tagged_resources_size: 50,
        };
        let idx_7_size = ResourceGroupSize::Combined {
            num_tagged_resources: 7,
            all_tagged_resources_size: 70,
        };
        let idx_8_size = ResourceGroupSize::Combined {
            num_tagged_resources: 8,
            all_tagged_resources_size: 80,
        };

        assert_ok!(map.write(
            ap.clone(),
            7,
            3,
            // 插入 tag 0，删除 tag 1。
            vec![
                (0, (TestValue::creation_with_len(100), None)),
                (1, (TestValue::deletion(), None)),
            ],
            idx_7_size,
            HashSet::new(),
        ));
        assert_ok!(map.write(
            ap.clone(),
            3,
            0,
            // 写入 tag 2 和 tag 3。
            (2..4).map(|i| (i, (TestValue::creation_with_len(200 + i), None))),
            idx_3_size,
            HashSet::new(),
        ));

        let (finalized_3, size_3) = finalize_group_as_hashmap(&map, &ap, 3);
        // finalize 按已提交索引包含 txn 3 的 size；普通读在 txn index 3 处只能看到其之前的 size。
        assert_eq!(size_3, idx_3_size);
        assert_ok_eq!(map.get_group_size_no_record(&ap, 3), base_size,);

        // tag 1 来自 base，tag 2 和 tag 3 来自 txn 3；`Arc` 在断言中按内部 value 比较。
        assert_eq!(finalized_3.len(), 3);
        assert_some_eq!(
            finalized_3.get(&1),
            &ValueWithLayout::RawFromStorage(Arc::new(TestValue::creation_with_len(1)))
        );
        assert_some_eq!(
            finalized_3.get(&2),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(202)), None)
        );
        assert_some_eq!(
            finalized_3.get(&3),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(203)), None)
        );

        assert_ok!(map.write(
            ap.clone(),
            5,
            3,
            vec![
                (3, (TestValue::creation_with_len(303), None)),
                (4, (TestValue::creation_with_len(304), None)),
            ],
            idx_5_size,
            HashSet::new(),
        ));
        // 即使目标索引本身没有写入，finalize 也应返回其前序最新版本。
        let (finalized_6, size_6) = finalize_group_as_hashmap(&map, &ap, 6);
        assert_eq!(size_6, idx_5_size);
        assert_eq!(finalized_6.len(), 4);
        assert_some_eq!(
            finalized_6.get(&1),
            &ValueWithLayout::RawFromStorage(Arc::new(TestValue::creation_with_len(1)))
        );
        assert_some_eq!(
            finalized_6.get(&2),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(202)), None)
        );
        assert_some_eq!(
            finalized_6.get(&3),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(303)), None)
        );
        assert_some_eq!(
            finalized_6.get(&4),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(304)), None)
        );

        let (finalized_7, size_7) = finalize_group_as_hashmap(&map, &ap, 7);
        assert_eq!(size_7, idx_7_size);
        assert_eq!(finalized_7.len(), 4);
        assert_some_eq!(
            finalized_7.get(&0),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(100)), None)
        );
        assert_none!(finalized_7.get(&1));
        assert_some_eq!(
            finalized_7.get(&2),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(202)), None)
        );
        assert_some_eq!(
            finalized_7.get(&3),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(303)), None)
        );
        assert_some_eq!(
            finalized_7.get(&4),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(304)), None)
        );

        assert_ok!(map.write(
            ap.clone(),
            8,
            0,
            // 重新插入 tag 1，并删除其他 tag。
            vec![
                (0, (TestValue::deletion(), None)),
                (1, (TestValue::creation_with_len(400), None)),
                (2, (TestValue::deletion(), None)),
                (3, (TestValue::deletion(), None)),
                (4, (TestValue::deletion(), None)),
            ],
            idx_8_size,
            HashSet::new(),
        ));
        let (finalized_8, size_8) = finalize_group_as_hashmap(&map, &ap, 8);
        assert_eq!(size_8, idx_8_size);
        assert_eq!(finalized_8.len(), 1);
        assert_some_eq!(
            finalized_8.get(&1),
            &ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(400)), None)
        );
    }

    // TODO[agg_v2](test): 增加非平凡 layout 的覆盖。
    #[test]
    fn group_base_layout() {
        let ap = KeyType(b"/foo/f".to_vec());
        let map = VersionedGroupData::<KeyType<Vec<u8>>, usize, TestValue>::empty();

        assert_ok!(map.set_raw_base_values(ap.clone(), vec![(1, TestValue::creation_with_len(1))],));
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 6).unwrap(),
            (
                Err(StorageVersion),
                ValueWithLayout::RawFromStorage(Arc::new(TestValue::creation_with_len(1)))
            )
        );

        map.update_tagged_base_value_with_layout(
            ap.clone(),
            1,
            TestValue::creation_with_len(1),
            None,
        );
        assert_eq!(
            map.fetch_tagged_data_no_record(&ap, &1, 6).unwrap(),
            (
                Err(StorageVersion),
                ValueWithLayout::Exchanged(Arc::new(TestValue::creation_with_len(1)), None)
            )
        );
    }

    #[test]
    fn group_key_ref_equivalence_and_hashing() {
        use std::hash::{DefaultHasher, Hash, Hasher};

        let dashmap: DashMap<(u32, u32), String> = DashMap::new();

        // 覆盖一组 key 和 tag 组合，确保借用 key 在大量桶分布下仍与 tuple key 一致。
        for k in 1u32..50u32 {
            for t in 1u32..50u32 {
                let tuple_key = (k, t);
                let ref_key = GroupKeyRef {
                    group_key: &k,
                    tag: &t,
                };
                let expected_value = format!("value_{}_{}", k, t);

                // 检查 `(K, T)` 与 `GroupKeyRef` 的哈希值完全一致。
                let mut hasher1 = DefaultHasher::new();
                tuple_key.hash(&mut hasher1);
                let tuple_hash = hasher1.finish();

                let mut hasher2 = DefaultHasher::new();
                ref_key.hash(&mut hasher2);
                let ref_hash = hasher2.finish();

                assert_eq!(
                    tuple_hash, ref_hash,
                    "Tuple ({}, {}) and GroupKeyRef should hash to the same value",
                    k, t
                );

                // 直接检查 `Equivalent` 关系。
                assert!(
                    ref_key.equivalent(&tuple_key),
                    "GroupKeyRef should be equivalent to corresponding tuple ({}, {})",
                    k,
                    t
                );
                // 不同 tag 不应被误判为等价。
                let different_tuple = (k, t + 1000);
                assert!(
                    !ref_key.equivalent(&different_tuple),
                    "GroupKeyRef should not be equivalent to different tuple ({}, {})",
                    k,
                    t + 1000
                );

                // 使用 tuple key 插入真实 entry。
                dashmap.insert(tuple_key, expected_value.clone());

                // 使用借用 key 查询，必须命中同一个 entry。
                let retrieved = dashmap.get(&ref_key);
                assert!(
                    retrieved.is_some(),
                    "Should be able to access entry ({}, {}) using GroupKeyRef",
                    k,
                    t
                );
                assert_eq!(
                    retrieved.unwrap().as_str(),
                    expected_value,
                    "Retrieved value should match expected value for ({}, {})",
                    k,
                    t
                );

                // 使用借用 key 删除，并确认删除的是原始 tuple key 对应的 entry。
                let removed = dashmap.remove(&ref_key);
                assert!(
                    removed.is_some(),
                    "Should be able to remove entry ({}, {}) using GroupKeyRef",
                    k,
                    t
                );
                let (removed_key, removed_value) = removed.unwrap();
                assert_eq!(
                    removed_key, tuple_key,
                    "Removed key should match original tuple key ({}, {})",
                    k, t
                );
                assert_eq!(
                    removed_value, expected_value,
                    "Removed value should match expected value for ({}, {})",
                    k, t
                );

                // 确认两种 key 形式都无法再访问已删除 entry。
                assert!(
                    dashmap.get(&ref_key).is_none(),
                    "Entry ({}, {}) should be removed and not accessible",
                    k,
                    t
                );
                assert!(
                    dashmap.get(&tuple_key).is_none(),
                    "Entry ({}, {}) should be removed and not accessible via tuple key",
                    k,
                    t
                );
            }
        }

        // 所有插入项都应已被删除。
        assert_eq!(dashmap.len(), 0, "All entries should be removed");
    }
}
