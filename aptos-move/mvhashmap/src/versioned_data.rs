// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 普通资源的多版本数据结构。
//!
//! 每个 access path 对应一条按交易 index 排序的版本链。并行执行时，交易读取自己 index 之前的最新
//! 非 estimate entry；写入或删除更低 index entry 时，会把已经登记在旧 entry 上的更高 index 读依赖
//! 取出并做 push validation，失败的依赖交给 scheduler abort。
//!
//! 该模块只维护单 key 内部的版本可见性和依赖迁移；跨 key 的串行一致性由 Block-STM 读集校验保证。

use crate::{
    registered_dependencies::{
        check_lowest_dependency_idx, take_dependencies, RegisteredReadDependencies,
    },
    types::{Incarnation, MVDataError, MVDataOutput, ShiftedTxnIndex, TxnIndex, ValueWithLayout},
};
use anyhow::Result;
use aptos_aggregator::delta_change_set::DeltaOp;
use aptos_infallible::Mutex;
use aptos_types::{
    error::{code_invariant_error, PanicError},
    write_set::TransactionWrite,
};
use claims::{assert_ok, assert_some};
use crossbeam::utils::CachePadded;
use dashmap::DashMap;
use equivalent::Equivalent;
use move_core_types::value::MoveTypeLayout;
use std::{
    collections::btree_map::{self, BTreeMap},
    fmt::Debug,
    hash::Hash,
    sync::atomic::{AtomicBool, AtomicU64, Ordering},
};
use triomphe::Arc;

pub(crate) const FLAG_DONE: bool = false;
pub(crate) const FLAG_ESTIMATE: bool = true;

/// 共享多版本结构中的单个 entry。
///
/// 每个 entry 包含实际内容和 estimate 标记。estimate 表示该写入来自未来 incarnation 的估计值，
/// v1 读取遇到它时需要等待依赖；v2 不应把 entry 标成 estimate。
/// TODO：AggregatorV1 废弃后可移除 `pub(crate)`。
pub(crate) struct Entry<V> {
    /// entry 的实际内容。
    pub(crate) value: V,

    /// 标记该 entry 是否为 write estimate。
    ///
    /// 使用原子是为了在只持有读访问时也能标记 estimate。`Relaxed` 足够，因为该标志只影响调度选择，
    /// 内容可见性由 `DashMap` entry guard 和版本链访问保证。
    flag: AtomicBool,
}

/// 多版本结构中单个 entry 的内容。
enum EntryCell<V> {
    /// 某笔交易写入的资源值。
    ///
    /// `TxnIndex` 存在外层 `BTreeMap` key 中，这里只保存 incarnation、实际值和读取依赖集合。
    /// 值通过 `Arc` 间接持有，避免在校验和迁移依赖时克隆大对象。
    ResourceWrite {
        incarnation: Incarnation,
        value_with_layout: ValueWithLayout<V>,
        dependencies: Mutex<RegisteredReadDependencies>,
    },

    /// AggregatorV1 delta entry。
    ///
    /// `Option<u128>` 是提交后记录的物化快捷值；存在时，后续读取不必继续向更低 index 遍历 delta 链。
    Delta(DeltaOp, Option<u128>),
}

/// 单个 access path 的版本链。
///
/// key 是 `ShiftedTxnIndex`，value 是带 cache padding 的 entry。`BTreeMap` 允许读取时快速找出
/// 小于当前交易 index 的最后一个可见版本。
struct VersionedValue<V> {
    versioned_map: BTreeMap<ShiftedTxnIndex, CachePadded<Entry<EntryCell<V>>>>,
}

/// 从 access path 映射到内部版本链。
pub struct VersionedData<K, V> {
    values: DashMap<K, VersionedValue<V>>,
    // storage/pre-block base values 的近似内存占用。
    //
    // 该计数只用于统计和执行后报告，不作为读取可见性、依赖迁移或提交顺序的同步对象。
    // 版本链内容由 `DashMap` entry guard、`BTreeMap` 顺序和 Block-STM 调度校验保证。
    total_base_value_size: AtomicU64,
}

fn new_write_entry<V>(
    incarnation: Incarnation,
    value: ValueWithLayout<V>,
    dependencies: BTreeMap<TxnIndex, Incarnation>,
) -> Entry<EntryCell<V>> {
    Entry::new(EntryCell::ResourceWrite {
        incarnation,
        value_with_layout: value,
        dependencies: Mutex::new(RegisteredReadDependencies::from_dependencies(dependencies)),
    })
}

fn new_delta_entry<V>(data: DeltaOp) -> Entry<EntryCell<V>> {
    Entry::new(EntryCell::Delta(data, None))
}

impl<V> Entry<V> {
    pub(crate) fn new(value: V) -> Entry<V> {
        Entry {
            value,
            flag: AtomicBool::new(FLAG_DONE),
        }
    }

    pub(crate) fn is_estimate(&self) -> bool {
        self.flag.load(Ordering::Relaxed) == FLAG_ESTIMATE
    }

    pub(crate) fn mark_estimate(&self) {
        self.flag.store(FLAG_ESTIMATE, Ordering::Relaxed);
    }
}

impl<V> Entry<EntryCell<V>> {
    // 当前 entry 必须是 delta。这里记录对应的物化快捷值；如果已经记录过，必须与新值一致。
    fn record_delta_shortcut(&mut self, value: u128) {
        use crate::versioned_data::EntryCell::Delta;

        self.value = match self.value {
            Delta(delta_op, maybe_shortcut) => {
                if let Some(prev_value) = maybe_shortcut {
                    assert_eq!(value, prev_value, "Recording different shortcuts");
                }
                Delta(delta_op, Some(value))
            },
            _ => unreachable!("Must contain a delta"),
        }
    }
}

impl<V: TransactionWrite> Default for VersionedValue<V> {
    fn default() -> Self {
        Self {
            versioned_map: BTreeMap::new(),
        }
    }
}

// TODO(BlockSTMv2)：即使暂不删除 AggregatorV1，也可通过更专门的 trait 移除 `V: TransactionWrite`
// 要求，并在不支持的变体上运行时断言。也应考虑增加新的 cell 变体，把资源组 metadata 和 size 一起
// 存在 group key 下；当前 metadata 用伪写 entry 表示，group size 存在 `MVGroupData` 中。
impl<V: TransactionWrite + PartialEq> VersionedValue<V> {
    // 取出会受 `txn_idx` 处新写入影响的读依赖，并判断这些依赖在新值下是否仍有效。
    // 若仍有效，调用方可把依赖迁移到新 entry；返回的 bool 表示 push validation 是否通过。
    fn split_off_affected_read_dependencies<const ONLY_COMPARE_METADATA: bool>(
        &self,
        txn_idx: TxnIndex,
        new_data: &Arc<V>,
        new_maybe_layout: &Option<Arc<MoveTypeLayout>>,
    ) -> (BTreeMap<TxnIndex, Incarnation>, bool) {
        let mut affected_deps = BTreeMap::new();
        let mut still_valid = false;

        // 只需查看 `txn_idx` 及以下的最后一个 entry，因为受影响读依赖只可能登记在那里。
        // 为了覆盖重写同一 index 的情况，也把等于 `txn_idx` 的 entry 视为可能被覆盖，其依赖全部受影响。
        if let Some((_, entry)) = self
            .versioned_map
            .range(..=ShiftedTxnIndex::new(txn_idx))
            .next_back()
        {
            // 未完成 exchange 的值无法可靠比较，默认校验失败。
            if let EntryCell::ResourceWrite {
                incarnation: _,
                value_with_layout,
                dependencies,
            } = &entry.value
            {
                // 只取出更高 index 的读依赖。
                affected_deps = dependencies.lock().split_off(txn_idx + 1);
                if !affected_deps.is_empty() {
                    if let ValueWithLayout::Exchanged(
                        previous_entry_value,
                        previous_entry_maybe_layout,
                    ) = value_with_layout
                    {
                        still_valid = compare_values_and_layouts::<ONLY_COMPARE_METADATA, V>(
                            previous_entry_value,
                            new_data,
                            previous_entry_maybe_layout.as_ref(),
                            new_maybe_layout.as_ref(),
                        );
                    }
                }
            }
        }
        (affected_deps, still_valid)
    }

    /// 处理被删除 entry 上的读依赖。
    ///
    /// 调用方必须先从 `versioned_map` 删除 `txn_idx` 对应 entry，再调用本函数。若存在下一个更低 entry，
    /// 会把删除 entry 的值与更低 entry 做 push validation；通过的依赖迁移到更低 entry，失败的依赖返回给
    /// 调用方。若不存在更低 entry，则所有依赖都视为 invalidated；后续重执行读取时可按需创建 baseline
    /// sentinel entry。
    fn handle_removed_dependencies<const ONLY_COMPARE_METADATA: bool>(
        &mut self,
        txn_idx: TxnIndex,
        mut dependencies: BTreeMap<TxnIndex, Incarnation>,
        removed_data: &Arc<V>,
        removed_maybe_layout: &Option<Arc<MoveTypeLayout>>,
    ) -> Result<BTreeMap<TxnIndex, Incarnation>, PanicError> {
        // 只有依赖非空且存在更低 entry 时，才可能迁移依赖。
        if !dependencies.is_empty() {
            if let Some((idx, next_lower_entry)) = self
                .versioned_map
                .range(..=ShiftedTxnIndex::new(txn_idx))
                .next_back()
            {
                assert_ne!(
                    idx.idx(),
                    Ok(txn_idx),
                    "Entry at txn_idx must be removed before calling handle_removed_dependencies"
                );

                // 只有 `Exchanged` 格式可比较；其他格式默认校验失败并返回依赖。
                if let EntryCell::ResourceWrite {
                    incarnation: _,
                    value_with_layout: ValueWithLayout::Exchanged(entry_value, entry_maybe_layout),
                    dependencies: next_lower_deps,
                } = &next_lower_entry.value
                {
                    let still_valid = compare_values_and_layouts::<ONLY_COMPARE_METADATA, V>(
                        entry_value,
                        removed_data,
                        entry_maybe_layout.as_ref(),
                        removed_maybe_layout.as_ref(),
                    );

                    if still_valid {
                        next_lower_deps
                            .lock()
                            .extend_with_higher_dependencies(std::mem::take(&mut dependencies))?;
                    }
                }
            }
        }
        Ok(dependencies)
    }

    // `maybe_reader_incarnation` 在 BlockSTMv1 中为 `None`，在 BlockSTMv2 读取时必须为 `Some`，
    // 以便记录读依赖。
    fn read(
        &self,
        reader_txn_idx: TxnIndex,
        maybe_reader_incarnation: Option<Incarnation>,
    ) -> Result<MVDataOutput<V>, MVDataError> {
        use MVDataError::*;
        use MVDataOutput::*;

        let mut iter = self
            .versioned_map
            .range(ShiftedTxnIndex::zero_idx()..ShiftedTxnIndex::new(reader_txn_idx));

        // 读取遇到 delta 时，需要从当前 index 向下遍历，直到遇到真实写入或到达块前状态。
        // 遍历期间所有 aggregator delta 必须合并到同一个 accumulator 中。
        let mut accumulator: Option<Result<DeltaOp, ()>> = None;
        while let Some((idx, entry)) = iter.next_back() {
            if entry.is_estimate() {
                debug_assert!(
                    maybe_reader_incarnation.is_none(),
                    "Entry must not be marked as estimate for BlockSTMv2"
                );
                // 遇到 estimate，说明读取依赖于更低 index 的未来稳定输出。
                return Err(Dependency(
                    idx.idx().expect("May not depend on storage version"),
                ));
            }

            match (&entry.value, accumulator.as_mut()) {
                (
                    EntryCell::ResourceWrite {
                        incarnation,
                        value_with_layout,
                        dependencies,
                    },
                    None,
                ) => {
                    // 只在 v2 路径记录读依赖，避免给 v1 增加锁竞争。
                    if let Some(reader_incarnation) = maybe_reader_incarnation {
                        // TODO(BlockSTMv2)：MVHashMap 重构后改成返回 `PanicError`。
                        assert_ok!(dependencies
                            .lock()
                            .insert(reader_txn_idx, reader_incarnation));
                    }

                    // 中间没有 delta 时，直接解析为该版本写入。
                    return Ok(Versioned(
                        idx.idx().map(|idx| (idx, *incarnation)),
                        value_with_layout.clone(),
                    ));
                },
                (
                    EntryCell::ResourceWrite {
                        incarnation,
                        value_with_layout,
                        // accumulator 已存在，说明处于不带 push validation 的 AggregatorV1 流程；
                        // 这里不记录依赖。
                        dependencies: _,
                    },
                    Some(accumulator),
                ) => {
                    // 已累积 delta，必须把写入值反序列化为 aggregator value，再应用累积 delta。
                    let value = value_with_layout.extract_value_no_layout();
                    return match value
                        .as_u128()
                        .expect("Aggregator value must deserialize to u128")
                    {
                        None => {
                            // 若写入是 deletion，则直接返回该写入，让 MoveVM 观察到删除。
                            // deletion 优先于上层任何推测 delta 累积错误。
                            Ok(Versioned(
                                idx.idx().map(|idx| (idx, *incarnation)),
                                value_with_layout.clone(),
                            ))
                        },
                        Some(value) => {
                            // 若数据不能解析为 aggregator value，上面的 `expect` 会触发错误。
                            accumulator
                                .map_err(|_| DeltaApplicationFailure)
                                .and_then(|a| {
                                    // 应用累积 delta，得到最终 aggregator value。
                                    a.apply_to(value)
                                        .map(Resolved)
                                        .map_err(|_| DeltaApplicationFailure)
                                })
                        },
                    };
                },
                (EntryCell::Delta(delta, maybe_shortcut), Some(accumulator)) => {
                    if let Some(shortcut_value) = maybe_shortcut {
                        return accumulator
                            .map_err(|_| DeltaApplicationFailure)
                            .and_then(|a| {
                                // 应用累积 delta，得到最终 aggregator value。
                                a.apply_to(*shortcut_value)
                                    .map(Resolved)
                                    .map_err(|_| DeltaApplicationFailure)
                            });
                    }

                    *accumulator = accumulator.and_then(|mut a| {
                        // 遍历期间又遇到 delta，将其并入 accumulator。若合并失败，先记录错误并继续向下找，
                        // 因为更低位置可能有 deletion，使最终读取应解析为 deletion。
                        if a.merge_with_previous_delta(*delta).is_err() {
                            Err(())
                        } else {
                            Ok(a)
                        }
                    });
                },
                (EntryCell::Delta(delta, maybe_shortcut), None) => {
                    if let Some(shortcut_value) = maybe_shortcut {
                        return Ok(Resolved(*shortcut_value));
                    }

                    // 第一次遇到 delta，初始化 accumulator 并继续向下遍历。
                    accumulator = Some(Ok(*delta))
                },
            }
        }

        // 遍历并解析 delta 时可能尚未看到实际写入值，也就是 base entry 尚未加入该数据结构。
        match accumulator {
            Some(Ok(accumulator)) => Err(Unresolved(accumulator)),
            Some(Err(_)) => Err(DeltaApplicationFailure),
            None => Err(Uninitialized),
        }
    }
}

// push validation 辅助函数：判断原本读取 `prev_value/prev_maybe_layout` 的依赖，
// 在新写入 `new_value/new_maybe_layout` 后是否仍能保持有效。
fn compare_values_and_layouts<
    const ONLY_COMPARE_METADATA: bool,
    V: TransactionWrite + PartialEq,
>(
    prev_value: &V,
    new_value: &V,
    prev_maybe_layout: Option<&Arc<MoveTypeLayout>>,
    new_maybe_layout: Option<&Arc<MoveTypeLayout>>,
) -> bool {
    // `ONLY_COMPARE_METADATA` 表示这些 entry 只用于版本化 metadata，而不是实际资源值。
    // 当前仅用于资源组 metadata，因此只比较 metadata。
    if ONLY_COMPARE_METADATA {
        prev_value.as_state_value_metadata() == new_value.as_state_value_metadata()
    } else {
        // 只有两边 layout 都为 `None` 时才做值比较；存在 layout 时保守判定失败，避免昂贵或不完整的
        // layout 深比较。
        prev_maybe_layout.is_none() && new_maybe_layout.is_none() && prev_value == new_value
    }
    // TODO(BlockSTMv2)：优化 layout validation，例如基于 size 或更高效表示；也可给 value validation
    // 加可配置 size 阈值，超过后自动保守失败。
}

impl<K: Hash + Clone + Debug + Eq, V: TransactionWrite + PartialEq> VersionedData<K, V> {
    pub(crate) fn empty() -> Self {
        Self {
            values: DashMap::new(),
            total_base_value_size: AtomicU64::new(0),
        }
    }

    pub(crate) fn num_keys(&self) -> usize {
        self.values.len()
    }

    pub(crate) fn total_base_value_size(&self) -> u64 {
        // `Relaxed` 只读取统计值；不发布 base value，也不与版本链写入建立 happens-before。
        self.total_base_value_size.load(Ordering::Relaxed)
    }

    pub fn add_delta(&self, key: K, txn_idx: TxnIndex, delta: DeltaOp) {
        let mut v = self.values.entry(key).or_default();
        v.versioned_map.insert(
            ShiftedTxnIndex::new(txn_idx),
            CachePadded::new(new_delta_entry(delta)),
        );
    }

    /// 将指定 key 和 `txn_idx` 的 entry 标记为未来 incarnation 的 estimate 写入。
    ///
    /// 对应 entry 必须已经存在，否则 panic。接口使用 `Equivalent` 做 key lookup，避免调用方只有引用时
    /// 被迫克隆完整 key。
    pub fn mark_estimate<Q>(&self, key: &Q, txn_idx: TxnIndex)
    where
        Q: Equivalent<K> + Hash,
    {
        // `DashMap::get` 可在 `Borrow`/`Equivalent` 关系满足时接受引用；`equivalent` crate 提供相应 trait。
        let v = self.values.get(key).expect("Path must exist");
        v.versioned_map
            .get(&ShiftedTxnIndex::new(txn_idx))
            .expect("Entry by the txn must exist to mark estimate")
            .mark_estimate();
    }

    /// 删除指定 key 和 `txn_idx` 的 entry。
    ///
    /// v1 路径只做物理删除，不迁移读依赖；对应 entry 不存在会 panic。
    pub fn remove<Q>(&self, key: &Q, txn_idx: TxnIndex)
    where
        Q: Equivalent<K> + Hash,
    {
        // TODO：评估逻辑删除是否能减少依赖迁移和 map 修改成本。
        let mut v = self.values.get_mut(key).expect("Path must exist");
        assert_some!(
            v.versioned_map.remove(&ShiftedTxnIndex::new(txn_idx)),
            "Entry for key / idx must exist to be deleted"
        );
    }

    /// v2 路径删除指定 key 和 `txn_idx` 的 entry。
    ///
    /// 删除后会把该 entry 上的读取依赖与下一个更低 entry 做 push validation；仍然有效的依赖迁移，
    /// 失效的依赖返回给调用方用于 abort。key 或 entry 不存在表示调度不变量损坏，返回 `PanicError`。
    pub fn remove_v2<Q, const ONLY_COMPARE_METADATA: bool>(
        &self,
        key: &Q,
        txn_idx: TxnIndex,
    ) -> Result<BTreeMap<TxnIndex, Incarnation>, PanicError>
    where
        Q: Equivalent<K> + Hash + Debug,
    {
        let mut v = self.values.get_mut(key).ok_or_else(|| {
            code_invariant_error(format!("Path must exist for remove_v2: {:?}", key))
        })?;

        // 先取出待删除 entry，后续迁移依赖时才能保证同 index entry 已不存在。
        let removed_entry = v
            .versioned_map
            .remove(&ShiftedTxnIndex::new(txn_idx))
            .ok_or_else(|| {
                code_invariant_error(format!(
                    "Entry for key / idx must exist to be deleted: {:?}, {}",
                    key, txn_idx
                ))
            })?;

        if let EntryCell::ResourceWrite {
            incarnation: _,
            value_with_layout,
            dependencies,
        } = &removed_entry.value
        {
            match value_with_layout {
                ValueWithLayout::RawFromStorage(_) => {
                    unreachable!(
                        "Removed value written by txn {txn_idx} may not be RawFromStorage"
                    );
                },
                ValueWithLayout::Exchanged(data, layout) => {
                    let removed_deps = take_dependencies(dependencies);
                    v.handle_removed_dependencies::<ONLY_COMPARE_METADATA>(
                        txn_idx,
                        removed_deps,
                        data,
                        layout,
                    )
                },
            }
        } else {
            Ok(BTreeMap::new())
        }
    }

    // 读取数据但不记录读依赖。用于 BlockSTMv1，或 BlockSTMv2 post-commit 的最终安全校验。
    pub fn fetch_data_no_record<Q>(
        &self,
        key: &Q,
        txn_idx: TxnIndex,
    ) -> anyhow::Result<MVDataOutput<V>, MVDataError>
    where
        Q: Equivalent<K> + Hash,
    {
        self.values
            .get(key)
            .map(|v| v.read(txn_idx, None))
            .unwrap_or(Err(MVDataError::Uninitialized))
    }

    // 读取数据并记录读依赖。用于 BlockSTMv2 执行期读取。
    // TODO(BlockSTMv2)：为 data、metadata、size、exists predicate 建立分派或专用接口，
    // 返回已转换的值，同时记录每条依赖的读取种类，再在写入/删除时按种类校验。
    pub fn fetch_data_and_record_dependency<Q>(
        &self,
        key: &Q,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
    ) -> Result<MVDataOutput<V>, MVDataError>
    where
        Q: Equivalent<K> + Hash,
    {
        self.values
            .get(key)
            .map(|v| v.read(txn_idx, Some(incarnation)))
            .unwrap_or(Err(MVDataError::Uninitialized))
    }

    // 调用方在 `set_base_value()` 后必须重新读取，因为并发调用方可能已经完成 delayed field identifier
    // exchange 并写入了不同的 base value 表示。
    pub fn set_base_value(&self, key: K, base_value_with_layout: ValueWithLayout<V>) {
        let mut v = self.values.entry(key).or_default();
        // base value 对应 storage/pre-block 版本，incarnation 无意义，固定为 0。

        use btree_map::Entry::*;
        use ValueWithLayout::*;
        match v.versioned_map.entry(ShiftedTxnIndex::zero_idx()) {
            Vacant(vacant_entry) => {
                if let Some(base_size) = base_value_with_layout.bytes_len() {
                    // 只在首次插入 base value 时累计近似大小。`Relaxed` 足够，因为该计数不驱动
                    // 读写正确性，重复插入由 `BTreeMap` vacant/occupied 状态控制。
                    self.total_base_value_size
                        .fetch_add(base_size as u64, Ordering::Relaxed);
                }
                vacant_entry.insert(CachePadded::new(new_write_entry(
                    0,
                    base_value_with_layout,
                    BTreeMap::new(),
                )));
            },
            Occupied(mut o) => {
                if let EntryCell::ResourceWrite {
                    incarnation,
                    value_with_layout: existing_value_with_layout,
                    dependencies,
                } = &o.get().value
                {
                    assert!(*incarnation == 0);
                    match (existing_value_with_layout, &base_value_with_layout) {
                        (RawFromStorage(existing_value), RawFromStorage(base_value)) => {
                            // 两个调用都只提供了存储原始值；为效率只比较 bytes 长度而不做完整值比较。
                            assert!(
                                base_value.bytes().map(|b| b.len())
                                    == existing_value.bytes().map(|b| b.len())
                            );
                        },
                        (Exchanged(_, _), RawFromStorage(_)) => {
                            // 已存值携带更多信息，保留现有 exchanged 表示。
                        },
                        (RawFromStorage(_), Exchanged(_, _)) => {
                            // 新值携带更多信息，替换 value 但保留已有读依赖。
                            // TODO(BlockSTMv2)：支持 dependency kind 后，可检查迁移过来的依赖是否只来自
                            // size/metadata 读取。
                            o.insert(CachePadded::new(new_write_entry(
                                0,
                                base_value_with_layout,
                                take_dependencies(dependencies),
                            )));
                        },
                        (
                            Exchanged(existing_value, existing_layout),
                            Exchanged(base_value, base_layout),
                        ) => {
                            // 另一个并发交易可能已经为同一资源提供 base value。来自存储的值必须一致，
                            // 但 delayed field identifier exchange 可能改变 bytes。若 layout 为 `None`，
                            // 两边表示应一致；若 layout 为 `Some`，允许已发生 exchange。为效率只检查长度。
                            assert_eq!(existing_layout.is_some(), base_layout.is_some());
                            if existing_layout.is_none() {
                                assert_eq!(
                                    existing_value.bytes().map(|b| b.len()),
                                    base_value.bytes().map(|b| b.len())
                                );
                            }
                        },
                    }
                }
            },
        };
    }

    fn write_impl(
        versioned_values: &mut VersionedValue<V>,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        value: ValueWithLayout<V>,
        dependencies: BTreeMap<TxnIndex, Incarnation>,
    ) -> Result<(), PanicError> {
        // `ValueWithLayout` 只包含 `Arc` 引用，clone 只增加原子引用计数，成本为 O(1)。
        let value_clone = value.clone();
        let prev_entry = versioned_values.versioned_map.insert(
            ShiftedTxnIndex::new(txn_idx),
            CachePadded::new(new_write_entry(incarnation, value, dependencies)),
        );

        // 如果同一 `txn_idx` 已有 entry，旧 entry 的 incarnation 必须更低，防止版本回退。
        //
        // incarnation 0 有一个特例：pre-write 优化可能在执行开始前写入相同 key/value；执行后又以
        // incarnation 0 写入相同值时，只要两边都不携带 layout 且值相同即可接受。包含 delayed field 的
        // layout 值需要额外处理，不能用该简单比较。
        if let Some(entry) = prev_entry {
            if let EntryCell::ResourceWrite {
                incarnation: prev_incarnation,
                value_with_layout: prev_value,
                ..
            } = &entry.value
            {
                // BlockSTMv1 中依赖集合总为空。TODO(BlockSTMv2)：AggregatorV1 废弃后可断言
                // 旧依赖为空，因为同 index 旧 entry 的依赖应已提前 drain 并并入新 dependencies。
                if *prev_incarnation >= incarnation {
                    // incarnation 0 的 pre-write 优化允许相同无 layout 值覆盖。
                    if incarnation == 0
                        && !prev_value.has_layout()
                        && !value_clone.has_layout()
                        && prev_value.extract_value() == value_clone.extract_value()
                    {
                        return Ok(());
                    }

                    // 细分错误原因，便于定位是 pre-write 不匹配还是 incarnation 回退。
                    let error_cause = if incarnation == 0 && *prev_incarnation == 0 {
                        if prev_value.has_layout() || value_clone.has_layout() {
                            "pre-write mismatch: values have layouts that cannot be compared"
                        } else {
                            "pre-write mismatch: values differ"
                        }
                    } else {
                        "incarnation regression"
                    };

                    return Err(code_invariant_error(format!(
                        "Write failed for txn_idx {} ({}): prev_incarnation={}, current_incarnation={}",
                        txn_idx, error_cause, prev_incarnation, incarnation
                    )));
                }
            }
        }
        Ok(())
    }

    pub fn write(
        &self,
        key: K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        data: Arc<V>,
        maybe_layout: Option<Arc<MoveTypeLayout>>,
    ) -> Result<(), PanicError> {
        let mut v = self.values.entry(key).or_default();
        Self::write_impl(
            &mut v,
            txn_idx,
            incarnation,
            ValueWithLayout::Exchanged(data, maybe_layout),
            BTreeMap::new(),
        )
    }

    /// v2 路径写入指定 key 和版本的资源值。
    ///
    /// 写入前会取出受影响读依赖并做 push validation。校验通过的依赖会保留在新 entry；
    /// 校验失败的依赖返回给调用方，用于 abort 对应交易。
    pub fn write_v2<const ONLY_COMPARE_METADATA: bool>(
        &self,
        key: K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        data: Arc<V>,
        maybe_layout: Option<Arc<MoveTypeLayout>>,
    ) -> Result<BTreeMap<TxnIndex, Incarnation>, PanicError> {
        let mut v = self.values.entry(key).or_default();
        let (affected_dependencies, validation_passed) = v
            .split_off_affected_read_dependencies::<ONLY_COMPARE_METADATA>(
                txn_idx,
                &data,
                &maybe_layout,
            );

        // 局部可检查不变量：受影响依赖来自 `split_off(txn_idx + 1)`，因此最低依赖必须大于当前 `txn_idx`。
        assert!(check_lowest_dependency_idx(&affected_dependencies, txn_idx).is_ok());

        // 校验通过则把依赖迁移到新 entry；校验失败则返回给调用方作为 invalidated read dependencies。
        let (deps_to_retain, deps_to_return) = if validation_passed {
            (affected_dependencies, BTreeMap::new())
        } else {
            (BTreeMap::new(), affected_dependencies)
        };

        Self::write_impl(
            &mut v,
            txn_idx,
            incarnation,
            ValueWithLayout::Exchanged(data, maybe_layout),
            deps_to_retain,
        )?;

        Ok(deps_to_return)
    }

    /// 在资源组 key 上写入版本化 metadata。
    ///
    /// 返回值表示更高 index 交易可观察到的 metadata 是否发生变化。例如 deletion 的 metadata 不会被
    /// 后续交易观察到，因此比较时只关注可见 metadata。
    pub fn write_metadata(
        &self,
        key: K,
        txn_idx: TxnIndex,
        incarnation: Incarnation,
        data: V,
    ) -> bool {
        let arc_data = Arc::new(data);

        let mut v = self.values.entry(key).or_default();
        let prev_entry = v.versioned_map.insert(
            ShiftedTxnIndex::new(txn_idx),
            CachePadded::new(new_write_entry(
                incarnation,
                ValueWithLayout::Exchanged(arc_data.clone(), None),
                BTreeMap::new(),
            )),
        );

        // 与已存版本化 metadata 比较，判断是否改变了后续交易可见结果。
        prev_entry.is_none_or(|entry| -> bool {
            if let EntryCell::ResourceWrite {
                value_with_layout: existing_value_with_layout,
                ..
            } = &entry.value
            {
                arc_data.as_state_value_metadata()
                    != existing_value_with_layout
                        .extract_value_no_layout()
                        .as_state_value_metadata()
            } else {
                unreachable!("Group metadata can't be written at AggregatorV1 key");
            }
        })
    }

    /// 在交易提交时为其 delta 输出记录物化快捷值。
    ///
    /// 调用方必须保证该 index 之下的数据在调用后不会再变化，并且该交易确实在给定 key 上产生了 delta。
    /// 成功后，后续读取不必继续向该 index 以下遍历。若返回 `Err(op)`，表示应用该 `DeltaOp` 所需的
    /// base value 尚未设置。
    pub fn materialize_delta(&self, key: &K, txn_idx: TxnIndex) -> Result<u128, DeltaOp> {
        let mut v = self.values.get_mut(key).expect("Path must exist");

        // `txn_idx + 1` 确保读取包含当前交易自己的 delta。
        match v.read(txn_idx + 1, None) {
            Ok(MVDataOutput::Resolved(value)) => {
                v.versioned_map
                    .get_mut(&ShiftedTxnIndex::new(txn_idx))
                    .expect("Entry by the txn must exist to commit delta")
                    .record_delta_shortcut(value);

                Ok(value)
            },
            Err(MVDataError::Unresolved(op)) => Err(op),
            _ => unreachable!(
                "Must resolve delta at key = {:?}, txn_idx = {}",
                key, txn_idx
            ),
        }
    }

    #[cfg(test)]
    pub(crate) fn get_dependencies(
        &self,
        key: &K,
        shifted_txn_idx: ShiftedTxnIndex,
    ) -> BTreeMap<TxnIndex, Incarnation> {
        match &self
            .values
            .get(key)
            .expect("Entry must exist for the given key")
            .versioned_map
            .get(&shifted_txn_idx)
            .expect("Entry must exist for the given txn_idx")
            .value
        {
            EntryCell::ResourceWrite { dependencies, .. } => {
                dependencies.lock().clone_dependencies_for_test()
            },
            _ => unreachable!("Dependencies can only be recorded for resource writes"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::StorageVersion;
    use aptos_aggregator::{bounded_math::SignedU128, delta_math::DeltaHistory};
    use aptos_types::{
        on_chain_config::CurrentTimeMicroseconds,
        state_store::state_value::{StateValue, StateValueMetadata},
        write_set::{TransactionWrite, WriteOpKind},
    };
    use bytes::Bytes;
    use claims::{assert_err, assert_ok_eq};
    use fail::FailScenario;
    use test_case::test_case;

    #[derive(Debug, Clone, PartialEq, Eq)]
    struct TestValueWithMetadata {
        value: u64,
        metadata: u64,
    }

    impl TestValueWithMetadata {
        fn new(value: u64, metadata: u64) -> Self {
            Self { value, metadata }
        }
    }

    impl TransactionWrite for TestValueWithMetadata {
        fn bytes(&self) -> Option<&Bytes> {
            unimplemented!("Irrelevant for the test")
        }

        fn write_op_kind(&self) -> WriteOpKind {
            unimplemented!("Irrelevant for the test")
        }

        fn from_state_value(_maybe_state_value: Option<StateValue>) -> Self {
            unimplemented!("Irrelevant for the test")
        }

        fn as_state_value(&self) -> Option<StateValue> {
            unimplemented!("Irrelevant for the test")
        }

        fn set_bytes(&mut self, _bytes: Bytes) {
            unimplemented!("Irrelevant for the test")
        }

        fn as_state_value_metadata(&self) -> Option<StateValueMetadata> {
            Some(StateValueMetadata::legacy(
                self.metadata,
                &CurrentTimeMicroseconds {
                    microseconds: self.metadata,
                },
            ))
        }
    }

    fn get_deps_from_entry(
        entry: &Entry<EntryCell<TestValueWithMetadata>>,
    ) -> BTreeMap<TxnIndex, Incarnation> {
        if let EntryCell::ResourceWrite { dependencies, .. } = &entry.value {
            dependencies.lock().clone_dependencies_for_test()
        } else {
            unreachable!()
        }
    }

    #[test_case(1, BTreeMap::from([(2, 0), (3, 1), (7, 1)]), true; "deps > 1 from idx 0 write, pass validation")]
    #[test_case(7, BTreeMap::from([(8, 1), (9, 0), (10, 2)]), false; "deps > 7 from idx 7 write, fail validation")]
    #[test_case(5, BTreeMap::from([(7, 1)]), true; "deps > 5 from write at idx 0, pass validation")]
    #[test_case(0, BTreeMap::from([(1, 0), (2, 0), (3, 1), (7, 1)]), true; "all deps > 0 from idx 0 write, pass validation")]
    #[test_case(9, BTreeMap::from([(10, 2)]), false; "deps > 9 from write at idx 7, fail validation")]
    #[test_case(12, BTreeMap::from([]), false; "entries >= idx 12 - no deps, default fail validation")]
    #[test_case(7, BTreeMap::from([(8, 1), (9, 0), (10, 2)]), false; "all deps from write at idx 7, fail validation")]
    fn test_split_off_affected_read_dependencies(
        idx: TxnIndex,
        expected_deps: BTreeMap<TxnIndex, Incarnation>,
        expected_validation_result: bool,
    ) {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();

        // 构造带依赖的写入 entry。
        let deps_idx0 = BTreeMap::from([(1, 0), (2, 0)]);
        let deps_idx7 = BTreeMap::from([(8, 1), (9, 0), (10, 1)]);

        v.versioned_map.insert(
            ShiftedTxnIndex::new(0),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
                deps_idx0,
            )),
        );
        v.versioned_map.insert(
            ShiftedTxnIndex::new(7),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(20, 200)), None),
                deps_idx7,
            )),
        );

        // 通过 read 调用登记一些读依赖。
        let _ = v.read(3, Some(0)); // 将 `(3, 0)` 加到最新 `<= 3` 写入，也就是 idx 0 写入。
        let _ = v.read(3, Some(1)); // 为交易 3 记录另一个 incarnation。
        let _ = v.read(7, Some(1)); // 将 `(7, 1)` 加到 idx 0 写入。
                                    // TODO：改用 `PanicError` 后，检查重复或过期 incarnation 时的 `is_ok()` / `is_err()`。
        let _ = v.read(10, Some(2)); // 只应记录最新的更高 incarnation。

        // 保存调用前的依赖状态。
        let mut recorded_deps_idx0 =
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap());
        let mut recorded_deps_idx7 =
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(7)).unwrap());

        // 取出实际受影响依赖，并验证与期望一致。
        let (affected_deps, validation_passed) = v.split_off_affected_read_dependencies::<false>(
            idx,
            &Arc::new(TestValueWithMetadata::new(10, 100)),
            &None,
        );
        assert_eq!(
            affected_deps, expected_deps,
            "Dependencies above idx don't match expected."
        );
        assert_eq!(
            validation_passed, expected_validation_result,
            "Validation result doesn't match expected."
        );

        // 验证 entry 中剩余依赖与期望一致。
        if idx < 7 {
            let (remaining_deps, _) = v.split_off_affected_read_dependencies::<false>(
                6,
                &Arc::new(TestValueWithMetadata::new(10, 100)),
                &None,
            );
            assert!(remaining_deps.is_empty());
            recorded_deps_idx0.retain(|txn_idx, _| *txn_idx <= idx);
        } else {
            recorded_deps_idx7.retain(|txn_idx, _| *txn_idx <= idx);
        }

        let final_deps_idx0 =
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap());
        assert_eq!(
            final_deps_idx0, recorded_deps_idx0,
            "Dependencies in write at idx 0 don't match expected."
        );

        let final_deps_idx7 =
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(7)).unwrap());
        assert_eq!(
            final_deps_idx7, recorded_deps_idx7,
            "Dependencies in write at idx 7 don't match expected."
        );
    }

    #[should_panic]
    #[test_case(0)]
    #[test_case(1)]
    fn test_read_panic_outdated_incarnation(outdated_incarnation: Incarnation) {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();
        v.versioned_map.insert(
            ShiftedTxnIndex::new(2),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
                BTreeMap::from([(5, 2)]),
            )),
        );

        let _ = v.read(5, Some(outdated_incarnation));
    }

    #[test]
    fn test_split_off_affected_read_dependencies_delta_only() {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();
        v.versioned_map.insert(
            ShiftedTxnIndex::new(0),
            CachePadded::new(new_delta_entry(DeltaOp::new(
                SignedU128::Positive(10),
                1000,
                DeltaHistory {
                    max_achieved_positive_delta: 10,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
            ))),
        );
        v.versioned_map.insert(
            ShiftedTxnIndex::new(5),
            CachePadded::new(new_delta_entry(DeltaOp::new(
                SignedU128::Positive(20),
                1000,
                DeltaHistory {
                    max_achieved_positive_delta: 20,
                    min_achieved_negative_delta: 0,
                    min_overflow_positive_delta: None,
                    max_underflow_negative_delta: None,
                },
            ))),
        );
        let (deps, _) = v.split_off_affected_read_dependencies::<false>(
            3,
            &Arc::new(TestValueWithMetadata::new(10, 100)),
            &None,
        );
        assert_eq!(deps, BTreeMap::new());
    }

    #[test]
    fn test_value_metadata_layout_comparison() {
        macro_rules! test_metadata_layout_case {
            ($only_compare_metadata:expr) => {
                // 覆盖 value、metadata、layout 比较参数的所有组合。
                for same_value in [true, false] {
                    for same_metadata in [true, false] {
                        for no_layouts in [true, false] {
                            let mut v = VersionedValue::<TestValueWithMetadata>::default();

                            // 构造 value=10、metadata=100 且带一个依赖的写入。
                            let deps = BTreeMap::from([(1, 0)]);
                            let layout = if no_layouts { None } else { Some(Arc::new(MoveTypeLayout::Bool)) };
                            v.versioned_map.insert(
                                ShiftedTxnIndex::new(0),
                                CachePadded::new(new_write_entry(0, ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), layout), deps)),
                            );

                            // 按参数构造测试值。
                            let test_value = TestValueWithMetadata::new(
                                if same_value { 10 } else { 20 },
                                if same_metadata { 100 } else { 200 }
                            );

                            // 计算期望校验结果。
                            let expected_validation = if $only_compare_metadata {
                                same_metadata
                            } else {
                                same_value && same_metadata && no_layouts
                            };

                            // 测试 `split_off_affected_read_dependencies`。
                            let (deps, validation_passed) = v.split_off_affected_read_dependencies::<{ $only_compare_metadata }>(
                                0,
                                &Arc::new(test_value.clone()),
                                &None,
                            );

                            // 验证校验结果和返回依赖。
                            assert_eq!(
                                validation_passed,
                                expected_validation,
                                "Validation failed for same_value={}, same_metadata={}, only_compare_metadata={}, no_layouts={}",
                                same_value, same_metadata, $only_compare_metadata, no_layouts
                            );
                            assert_eq!(
                                deps,
                                BTreeMap::from([(1, 0)]),
                                "Dependencies don't match for same_value={}, same_metadata={}, only_compare_metadata={}, no_layouts={}",
                                same_value, same_metadata, $only_compare_metadata, no_layouts
                            );

                            // 测试 `handle_removed_dependencies`。
                            let remaining_deps = v.handle_removed_dependencies::<{ $only_compare_metadata }>(
                                1,
                                BTreeMap::from([(2, 0)]),
                                &Arc::new(test_value),
                                &None,
                            ).unwrap();

                            if expected_validation {
                                assert!(remaining_deps.is_empty());
                                // 验证 `(2, 0)` 已记录到第 0 个 entry。
                                assert_eq!(get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()), BTreeMap::from([(2, 0)]));
                            } else {
                                assert_eq!(remaining_deps, BTreeMap::from([(2, 0)]));
                                // 验证第 0 个 entry 中依赖为空。
                                assert_eq!(get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()).len(), 0);
                            }
                        }
                    }
                }
            };
        }

        // 同时测试仅比较 metadata 和完整比较两种模式。
        test_metadata_layout_case!(true);
        test_metadata_layout_case!(false);
    }

    #[test]
    fn test_same_layout_validation_fails() {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();

        // 构造 value=10、metadata=100、layout=Some(Bool) 的写入。
        let deps = BTreeMap::from([(1, 0)]);
        let layout = Some(Arc::new(MoveTypeLayout::Bool));
        v.versioned_map.insert(
            ShiftedTxnIndex::new(0),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(
                    Arc::new(TestValueWithMetadata::new(10, 100)),
                    layout.clone(),
                ),
                deps,
            )),
        );

        // 构造 value、metadata、layout 都相同的测试值。
        let test_value = TestValueWithMetadata::new(10, 100);

        // 使用 `ONLY_COMPARE_METADATA = false` 测试依赖分离。
        let (deps, validation_passed) = v.split_off_affected_read_dependencies::<false>(
            0,
            &Arc::new(test_value.clone()),
            &layout,
        );

        // 即使 layout 相同，只要双方都是 `Some`，当前保守策略也应判定失败。
        assert!(
            !validation_passed,
            "Validation should fail when both layouts are Some, even if identical"
        );
        assert_eq!(
            deps,
            BTreeMap::from([(1, 0)]),
            "Dependencies should be returned"
        );

        // 测试删除 entry 后的依赖处理。
        let remaining_deps = v
            .handle_removed_dependencies::<false>(
                1,
                BTreeMap::from([(2, 0)]),
                &Arc::new(test_value),
                &layout,
            )
            .unwrap();

        assert_eq!(
            remaining_deps,
            BTreeMap::from([(2, 0)]),
            "Dependencies should be returned when validation fails"
        );
        // 校验失败后，第 0 个 entry 中依赖应被清空。
        assert_eq!(
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()).len(),
            0,
            "Dependencies should be cleared when validation fails"
        );
    }

    #[test]
    fn test_raw_from_storage_validation() {
        macro_rules! test_raw_from_storage_case {
            ($only_compare_metadata:expr) => {
                let mut v = VersionedValue::<TestValueWithMetadata>::default();

                // 构造带 `RawFromStorage` 值和一个依赖的写入。
                let deps = BTreeMap::from([(1, 0)]);
                v.versioned_map.insert(
                    ShiftedTxnIndex::new(0),
                    CachePadded::new(new_write_entry(0, ValueWithLayout::RawFromStorage(Arc::new(TestValueWithMetadata::new(10, 100))), deps)),
                );

                // 用 `Exchanged` 新值测试依赖分离。
                let (deps, validation_passed) = v.split_off_affected_read_dependencies::<{ $only_compare_metadata }>(
                    0,
                    &Arc::new(TestValueWithMetadata::new(10, 100)),
                    &None,
                );

                // 即使 value 和 metadata 相同，与 `RawFromStorage` 比较也应保守失败。
                assert!(!validation_passed, "Validation should fail when comparing with RawFromStorage (only_compare_metadata={})", $only_compare_metadata);
                assert_eq!(deps, BTreeMap::from([(1, 0)]), "Dependencies should be returned even when validation fails (only_compare_metadata={})", $only_compare_metadata);

                // 测试删除 entry 后的依赖处理。
                let remaining_deps = v.handle_removed_dependencies::<{ $only_compare_metadata }>(
                    1,
                    BTreeMap::from([(2, 0)]),
                    &Arc::new(TestValueWithMetadata::new(10, 100)),
                    &None,
                ).unwrap();

                // 校验失败时，依赖不应迁移到更低 entry，而应返回给调用方。
                assert_eq!(
                    remaining_deps,
                    BTreeMap::from([(2, 0)]),
                    "Dependencies should be returned when validation fails (only_compare_metadata={})",
                    $only_compare_metadata
                );
                assert_eq!(
                    get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()).len(),
                    0,
                    "Dependencies should not be passed to next entry when validation fails (only_compare_metadata={})",
                    $only_compare_metadata
                );
            };
        }

        // 同时测试仅比较 metadata 和完整比较两种模式。
        test_raw_from_storage_case!(true);
        test_raw_from_storage_case!(false);
    }

    #[test]
    #[should_panic(
        expected = "Entry at txn_idx must be removed before calling handle_removed_dependencies"
    )]
    fn test_handle_removed_dependencies_panic() {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();

        // 构造一个写入 entry。
        v.versioned_map.insert(
            ShiftedTxnIndex::new(0),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
                BTreeMap::new(),
            )),
        );

        v.handle_removed_dependencies::<false>(
            0,
            BTreeMap::from([(2, 0)]),
            &Arc::new(TestValueWithMetadata::new(10, 100)),
            &None,
        )
        .unwrap();
    }

    #[test]
    fn test_remove_v2_storage_version() {
        let mut v = VersionedValue::<TestValueWithMetadata>::default();

        // 构造一个无关的更高 index 写入 entry。
        v.versioned_map.insert(
            ShiftedTxnIndex::new(3),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
                BTreeMap::new(),
            )),
        );

        let dependency_2_0 = BTreeMap::from([(2, 0)]);
        assert_eq!(
            dependency_2_0,
            v.handle_removed_dependencies::<true>(
                1,
                dependency_2_0.clone(),
                &Arc::new(TestValueWithMetadata::new(10, 100)),
                &None,
            )
            .unwrap()
        );
        assert_eq!(
            dependency_2_0,
            v.handle_removed_dependencies::<false>(
                1,
                dependency_2_0.clone(),
                &Arc::new(TestValueWithMetadata::new(10, 100)),
                &None,
            )
            .unwrap()
        );

        // 插入 index 0 的新 entry，用于接收仍有效的依赖。
        v.versioned_map.insert(
            ShiftedTxnIndex::new(0),
            CachePadded::new(new_write_entry(
                0,
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
                BTreeMap::new(),
            )),
        );
        assert_eq!(
            v.handle_removed_dependencies::<true>(
                1,
                dependency_2_0.clone(),
                &Arc::new(TestValueWithMetadata::new(10, 100)),
                &None,
            )
            .unwrap()
            .len(),
            0
        );
        assert_eq!(
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()),
            dependency_2_0
        );

        // 调用语义表示 idx 1 的 entry 已被删除，但 storage version 中已有交易 2 的依赖；
        // 这会破坏 index 分隔不变量，因此应报错。
        assert_err!(v.handle_removed_dependencies::<false>(
            1,
            dependency_2_0.clone(),
            &Arc::new(TestValueWithMetadata::new(10, 100)),
            &None,
        ));
        // 被删除 entry 的依赖若包含小于等于自身 index 的交易，也应报错。
        assert_err!(v.handle_removed_dependencies::<false>(
            2,
            dependency_2_0,
            &Arc::new(TestValueWithMetadata::new(10, 100)),
            &None,
        ));

        assert_eq!(
            v.handle_removed_dependencies::<false>(
                2,
                BTreeMap::from([(3, 1)]),
                &Arc::new(TestValueWithMetadata::new(10, 100)),
                &None,
            )
            .unwrap()
            .len(),
            0
        );
        assert_eq!(
            get_deps_from_entry(v.versioned_map.get(&ShiftedTxnIndex::new(0)).unwrap()),
            BTreeMap::from([(2, 0), (3, 1)])
        );
    }

    fn check_versioned_data_deps(
        versioned_data: &VersionedData<(), TestValueWithMetadata>,
        shifted_txn_idx: ShiftedTxnIndex,
        expected_deps: BTreeMap<TxnIndex, Incarnation>,
    ) {
        assert_eq!(
            get_deps_from_entry(
                versioned_data
                    .values
                    .get(&())
                    .unwrap()
                    .versioned_map
                    .get(&shifted_txn_idx)
                    .unwrap()
            ),
            expected_deps
        );
    }

    #[test]
    fn test_base_value_dep_transfer() {
        let versioned_data = VersionedData::<(), TestValueWithMetadata>::empty();

        let scenario = FailScenario::setup();
        assert!(fail::has_failpoints());
        // failpoint 将 bytes 长度固定返回为 10。
        fail::cfg("value_with_layout_bytes_len", "return").unwrap();
        assert!(!fail::list().is_empty());

        versioned_data.set_base_value(
            (),
            ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
        );
        assert_eq!(versioned_data.total_base_value_size(), 10);
        scenario.teardown();

        assert_ok_eq!(
            versioned_data.fetch_data_and_record_dependency(&(), 5, 1),
            MVDataOutput::Versioned(
                Err(StorageVersion),
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
            ),
        );
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::zero_idx(),
            BTreeMap::from([(5, 1)]),
        );

        assert!(versioned_data
            .write_v2::<true>(
                (),
                1,
                1,
                Arc::new(TestValueWithMetadata::new(10, 100)),
                None,
            )
            .unwrap()
            .is_empty());
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::zero_idx(),
            BTreeMap::new(),
        );
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::new(1),
            BTreeMap::from([(5, 1)]),
        );

        versioned_data
            .write_v2::<true>(
                (),
                3,
                0,
                Arc::new(TestValueWithMetadata::new(10, 100)),
                None,
            )
            .unwrap();
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::zero_idx(),
            BTreeMap::new(),
        );
        check_versioned_data_deps(&versioned_data, ShiftedTxnIndex::new(1), BTreeMap::new());
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::new(3),
            BTreeMap::from([(5, 1)]),
        );

        assert_ok_eq!(
            versioned_data.fetch_data_and_record_dependency(&(), 2, 0),
            MVDataOutput::Versioned(
                Ok((1, 1)),
                ValueWithLayout::Exchanged(Arc::new(TestValueWithMetadata::new(10, 100)), None),
            ),
        );
        assert_eq!(
            versioned_data.remove_v2::<_, false>(&(), 3).unwrap().len(),
            0
        );
        assert_eq!(
            versioned_data.remove_v2::<_, true>(&(), 1).unwrap().len(),
            0
        );
        check_versioned_data_deps(
            &versioned_data,
            ShiftedTxnIndex::zero_idx(),
            BTreeMap::from([(2, 0), (5, 1)]),
        );
    }

    #[test]
    fn test_remove_v2_err_no_entry() {
        let versioned_data = VersionedData::<(), TestValueWithMetadata>::empty();

        // 在 index 0 添加 entry。
        versioned_data
            .write(
                (),
                0,
                0,
                Arc::new(TestValueWithMetadata::new(10, 100)),
                None,
            )
            .unwrap();

        // 尝试删除不存在的 index 1 entry。
        assert_err!(versioned_data.remove_v2::<_, false>(&(), 1));
        assert_err!(versioned_data.remove_v2::<_, true>(&(), 1));
    }
}
