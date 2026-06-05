// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::types::{AtomicTxnIndex, MVDelayedFieldsError, TxnIndex};
use aptos_aggregator::{
    delayed_change::{ApplyBase, DelayedApplyEntry, DelayedEntry},
    types::{DelayedFieldValue, ReadPosition},
};
use aptos_types::error::{code_invariant_error, PanicError, PanicOr};
use claims::assert_matches;
use crossbeam::utils::CachePadded;
use dashmap::DashMap;
use std::{
    collections::btree_map::{BTreeMap, Entry},
    fmt::Debug,
    hash::Hash,
    iter::DoubleEndedIterator,
    ops::Deref,
    sync::atomic::{AtomicU64, Ordering},
};

pub enum CommitError {
    CodeInvariantError(String),
    ReExecutionNeeded(String),
}

// 当某个 delayed field 版本被标记为 `Estimate` 时，可以把旧 entry 中携带的 apply 信息保留下来。
// 如果下一次读取只需要这个 apply 关系，而不依赖最终 materialized value，就可以绕过 estimate，
// 避免把读者阻塞在待重执行交易上。
#[derive(Clone, Debug, PartialEq)]
enum EstimatedEntry<K: Clone> {
    NoBypass,
    // 可用旧的 apply 关系绕过 estimate；读取时会继续按依赖来源解析 base。
    Bypass(DelayedApplyEntry<K>),
}

// delayed field 没有显式 deletion entry。资源删除后，ID 不再出现在任何资源里，也就无法再解析到
// 被删除的 aggregator；持有该 ID 的资源写入以及 Block-STM 读校验共同保证不会继续使用失效 ID。
#[derive(Debug)]
enum VersionEntry<K: Clone> {
    // 已物化的 delayed field 值。第二个字段可携带生成该值时使用的 apply 关系；
    // 当 speculative 执行 abort 后 entry 被转成 estimate 时，这个 apply 可作为 bypass，
    // 让后续读取在结果结构未变化时不必等待该交易重执行。
    Value(DelayedFieldValue, Option<DelayedApplyEntry<K>>),
    // 延迟应用的变化。它可能基于同一个 ID 的前序版本，也可能基于 `apply_base_id` 指向的
    // 另一个 delayed field；具体读取哪个版本由 `ApplyBase` 决定。
    Apply(DelayedApplyEntry<K>),
    // 估计版本，表示该交易的下一 incarnation 预计会重新产生这个 entry。内部可能保存 bypass，
    // 读取路径可以在 bypass 仍等价时继续解析，不能绕过时才返回 `Dependency(txn_idx)`。
    Estimate(EstimatedEntry<K>),
}

// 单个 delayed field ID 的多版本状态。`BTreeMap` 按交易索引排序，使读取可以从当前交易之前的
// 最近版本向低索引遍历并累积 delta。
#[derive(Debug)]
struct VersionedValue<K: Clone> {
    versioned_map: BTreeMap<TxnIndex, Box<CachePadded<VersionEntry<K>>>>,

    // 区块执行前的 storage/base 值。`None` 表示该 delayed field 是本区块内创建的，
    // 读取时若找不到区块内可用 value 会返回 `NotFound`。
    base_value: Option<DelayedFieldValue>,

    // 是否允许读取通过 estimate 中保存的 delta/apply bypass 继续前进。初始乐观为 `true`；
    // 一旦同一索引的新 incarnation 产生了不同形态或不同内容的 entry，就降级为 `false`，
    // 防止后续读者依据旧 bypass 看到错误值。
    read_estimate_deltas: bool,
}

#[derive(Debug, PartialEq)]
enum VersionedRead<K: Clone> {
    Value(DelayedFieldValue),
    // 读取 snapshot/derived 时可能需要转到另一个 delayed field。这里记录依赖 ID、应该读取的
    // 交易边界，以及待应用的 apply；外层调用方会在释放当前 ID 的 guard 后递归解析，避免锁嵌套。
    DependentApply(K, TxnIndex, DelayedApplyEntry<K>),
}

fn variant_eq<T>(a: &T, b: &T) -> bool {
    std::mem::discriminant(a) == std::mem::discriminant(b)
}

impl<K: Copy + Clone + Debug + Eq> VersionedValue<K> {
    // 只有在调用方已知道该 ID 的 base 状态时才创建 `VersionedValue`。`Some` 代表来自 storage，
    // `None` 代表本区块创建且尚无 base。
    fn new(base_value: Option<DelayedFieldValue>) -> Self {
        Self {
            versioned_map: BTreeMap::new(),
            base_value,
            // 默认启用 estimate bypass 优化；写入路径会在发现行为变化时关闭。
            read_estimate_deltas: true,
        }
    }

    fn mark_estimate(&mut self, txn_idx: TxnIndex) {
        use EstimatedEntry::*;
        use VersionEntry::*;

        match self.versioned_map.entry(txn_idx) {
            Entry::Occupied(mut o) => {
                let bypass = match o.get().as_ref().deref() {
                    Value(_, maybe_apply) => maybe_apply.clone().map_or(NoBypass, Bypass),
                    Apply(apply) => Bypass(apply.clone()),
                    Estimate(_) => {
                        // 准备 block epilogue 时可能再次标记同一 entry 为 estimate：例如区块因
                        // gas limit 截断，目标交易已 abort，而 block 执行随后停止。这里不再断言；
                        // 返回值无实际影响，因为 epilogue 前这些 entry 会被移除。
                        NoBypass
                    },
                };

                o.insert(Box::new(CachePadded::new(Estimate(bypass))));
            },
            Entry::Vacant(_) => unreachable!("Versioned entry must exist when marking as estimate"),
        };
    }

    fn remove(&mut self, txn_idx: TxnIndex, is_blockstm_v2: bool) {
        let deleted_entry = self.versioned_map.remove(&txn_idx);

        // TODO(BlockSTMv2): 明确 V2 与 estimate 的交互后，恢复“只能删除 estimate entry”的检查，
        // 并使用 `PanicError` 返回而不是断言。
        if is_blockstm_v2 {
            return;
        }

        // V1 中只有产生该 entry 的交易 abort 并准备重执行时才会删除；abort 阶段必须先将 entry
        // 标记为 `Estimate`，否则删除会破坏仍可能被读者观察到的版本链。
        assert_matches!(
            deleted_entry
                .expect("Entry must exist to be removed")
                .as_ref()
                .deref(),
            VersionEntry::Estimate(_),
            "Removed entry must be an Estimate",
        );
        // 删除 estimate 表示 incarnation 输出行为已变化，禁用后续 estimate bypass 优化。
        self.read_estimate_deltas = false;
    }

    // 插入 speculative 执行产生的真实 entry，允许覆盖同一交易索引上的旧 estimate。
    // 直接插入 `Estimate` 会绕过 bypass 构建流程，因此必须使用 `mark_estimate`。
    fn insert_speculative_value(
        &mut self,
        txn_idx: TxnIndex,
        entry: VersionEntry<K>,
    ) -> Result<(), PanicError> {
        use EstimatedEntry::*;
        use VersionEntry::*;

        assert!(
            !matches!(entry, Estimate(_)),
            "Inserting Estimate is not allowed - must call mark_estimate"
        );

        match self.versioned_map.entry(txn_idx) {
            Entry::Occupied(mut o) => {
                if !match (o.get().as_ref().deref(), &entry) {
                    // 旧 estimate 保存了 bypass；若新 entry 的 apply 类型和内容完全一致，
                    // 读取行为未变化，可以继续允许 estimate bypass。
                    (Estimate(Bypass(apply_l)), Apply(apply_r) | Value(_, Some(apply_r))) => {
                        if variant_eq(apply_l, apply_r) {
                            *apply_l == *apply_r
                        } else {
                            return Err(code_invariant_error(format!(
                                "Storing {:?} for aggregator ID that previously had a different type of entry - {:?}",
                                apply_r, apply_l,
                            )));
                        }
                    },
                    // 旧版本没有 fallback apply，新版本也只是普通 value，读行为保持一致。
                    (Estimate(NoBypass), Value(_, None)) => true,
                    // estimate 中保存的 bypass 与新 entry 不匹配，读行为已变化。
                    (Estimate(_), _) => false,

                    (_cur, _new) => {
                        // TODO(BlockSTMv2): 当前 V2 不会标记 estimate。V1 过去会在替换非 estimate
                        // 时返回代码不变量错误；重构后应统一这类覆盖语义。
                        true
                    },
                } {
                    // TODO[agg_v2](optimize): 关闭 `read_estimate_deltas` 时评估是否需要主动失效读者。
                    self.read_estimate_deltas = false;
                }
                o.insert(Box::new(CachePadded::new(entry)));
            },
            Entry::Vacant(v) => {
                v.insert(Box::new(CachePadded::new(entry)));
            },
        }
        Ok(())
    }

    fn insert_final_value(&mut self, txn_idx: TxnIndex, value: DelayedFieldValue) {
        use VersionEntry::*;

        match self.versioned_map.entry(txn_idx) {
            Entry::Occupied(mut o) => {
                match o.get().as_ref().deref() {
                    Value(v, _) => assert_eq!(v, &value),
                    Apply(_) => (),
                    _ => unreachable!("When inserting final value, it needs to be either be Apply or have the same value"),
                };
                o.insert(Box::new(CachePadded::new(VersionEntry::Value(value, None))));
            },
            Entry::Vacant(_) => unreachable!("When inserting final value, it needs to be present"),
        };
    }

    // 给定下一步应提交的交易索引，返回该索引之前最新的已物化值。若没有前序值，说明该 delayed
    // field 可能在当前区块内创建；此时选择最低索引上的 value 作为乐观预测值。预测只用于提交期
    // materialize apply，宁可得到一个可重执行验证的候选值，也不要因为尚未提交的创建版本而停滞。
    fn read_latest_predicted_value(
        &self,
        next_idx_to_commit: TxnIndex,
    ) -> Result<DelayedFieldValue, MVDelayedFieldsError> {
        use VersionEntry::*;

        self.versioned_map
            .range(0..next_idx_to_commit)
            .next_back()
            .map_or_else(
                || match &self.base_value {
                    Some(value) => Ok(value.clone()),
                    None => match self.versioned_map.first_key_value() {
                        Some((_, entry)) => match entry.as_ref().deref() {
                            Value(v, _) => Ok(v.clone()),
                            Apply(_) | Estimate(_) => Err(MVDelayedFieldsError::NotFound),
                        },
                        None => Err(MVDelayedFieldsError::NotFound),
                    },
                },
                |(_, entry)| match entry.as_ref().deref() {
                    Value(v, _) => Ok(v.clone()),
                    Apply(_) => {
                        unreachable!("Apply entries may not exist for committed txn indices")
                    },
                    Estimate(_) => unreachable!("Committed entry may not be an Estimate"),
                },
            )
    }

    // 针对 Aggregator，从 `txn_idx` 之前向低索引回溯并累积 delta，直到遇到可应用的 value。
    // 若既找不到 base value 又出现 delta 应用错误，`NotFound` 优先，因为没有解析基准时
    // delta 溢出/下溢没有确定意义。
    fn apply_aggregator_change_suffix(
        &self,
        iter: &mut dyn DoubleEndedIterator<Item = (&TxnIndex, &Box<CachePadded<VersionEntry<K>>>)>,
        suffix: &DelayedApplyEntry<K>,
    ) -> Result<VersionedRead<K>, PanicOr<MVDelayedFieldsError>> {
        use DelayedApplyEntry::*;
        use EstimatedEntry::*;
        use VersionEntry::*;

        let mut accumulator = if let AggregatorDelta { delta } = suffix {
            *delta
        } else {
            unreachable!("Only AggregatorDelta accepted in apply_aggregator_change_suffix (i.e. has no apply_base_id)")
        };

        while let Some((idx, entry)) = iter.next_back() {
            let delta = match (entry.as_ref().deref(), self.read_estimate_deltas) {
                (Value(DelayedFieldValue::Aggregator(v), _), _) => {
                    // 找到 materialized aggregator 后，应用累计 delta 得到读取值。
                    return accumulator
                        .apply_to(*v)
                        .map_err(MVDelayedFieldsError::from_panic_or)
                        .map(DelayedFieldValue::Aggregator)
                        .map(VersionedRead::Value);
                },
                (Value(_, _), _) => {
                    unreachable!("Value not DelayedFieldValue::Aggregator for Aggregator")
                },
                (Apply(AggregatorDelta { delta }), _)
                | (Estimate(Bypass(AggregatorDelta { delta })), true) => *delta,
                (Estimate(NoBypass), _) | (Estimate(_), false) => {
                    // 没有 bypass，或全局禁用了 bypass，读者必须等待对应交易重执行。
                    return Err(PanicOr::Or(MVDelayedFieldsError::Dependency(*idx)));
                },
                (Apply(_), _) | (Estimate(Bypass(_)), true) => {
                    unreachable!("Apply change type not AggregatorDelta for aggregator")
                },
            };

            // 回溯过程中遇到更早的 delta，需要把它合并进当前累计 delta。合并失败会返回
            // `DeltaApplicationFailure` 或代码不变量错误；已提交输出不会包含会失败的 delta，
            // 因此这里不会引入确定性风险。
            accumulator
                .merge_with_previous_delta(delta)
                .map_err(MVDelayedFieldsError::from_panic_or)?;
        }

        // 若区块内没有 materialized value，则尝试用 storage/base value 解析累计 delta。
        self.base_value
            .as_ref()
            .ok_or(PanicOr::Or(MVDelayedFieldsError::NotFound))
            .and_then(|base_value| match base_value {
                DelayedFieldValue::Aggregator(v) => accumulator
                    .apply_to(*v)
                    .map_err(MVDelayedFieldsError::from_panic_or)
                    .map(DelayedFieldValue::Aggregator)
                    .map(VersionedRead::Value),
                _ => Err(PanicOr::from(code_invariant_error(
                    "Found non-DelayedFieldValue::Aggregator base value for aggregator with delta",
                ))),
            })
    }

    // 读取给定交易索引之前可见的 delayed field。返回值要么是已解析 value，要么是一个
    // `DependentApply`，由外层在正确版本上读取另一个 ID 后再应用 delta/formula。
    fn read(&self, txn_idx: TxnIndex) -> Result<VersionedRead<K>, PanicOr<MVDelayedFieldsError>> {
        use EstimatedEntry::*;
        use MVDelayedFieldsError::*;
        use VersionEntry::*;

        let mut iter = self.versioned_map.range(0..txn_idx);

        iter.next_back().map_or_else(
            // 没有区块内版本时只能读取 base value。
            || {
                self.base_value
                    .clone()
                    .ok_or(PanicOr::Or(NotFound))
                    .map(VersionedRead::Value)
            },
            // 根据当前交易之前的最新 entry 决定是否直接返回、累积 delta 或转向依赖 ID。
            |(idx, entry)| match (entry.as_ref().deref(), self.read_estimate_deltas) {
                (Value(v, _), _) => Ok(VersionedRead::Value(v.clone())),
                (Apply(apply), _) | (Estimate(Bypass(apply)), true) => {
                    apply.get_apply_base_id_option().map_or_else(
                        || self.apply_aggregator_change_suffix(&mut iter, apply),
                        |apply_base| {
                            let (base_id, end_index) = match apply_base {
                                ApplyBase::Previous(id) => (id, *idx),
                                ApplyBase::Current(id) => (id, *idx + 1),
                            };

                            Ok(VersionedRead::DependentApply(
                                base_id,
                                end_index,
                                apply.clone(),
                            ))
                        },
                    )
                },
                (Estimate(NoBypass), _) | (Estimate(_), false) => {
                    Err(PanicOr::Or(Dependency(*idx)))
                },
            },
        )
    }
}

pub trait TVersionedDelayedFieldView<K> {
    fn read(
        &self,
        id: &K,
        txn_idx: TxnIndex,
    ) -> Result<DelayedFieldValue, PanicOr<MVDelayedFieldsError>>;

    /// 返回当前交易边界之前最近的已提交或已物化预测值。
    ///
    /// `read_position` 决定是否把当前交易自身的版本纳入读取范围。若没有更早版本，说明该
    /// delayed field 可能在本区块内创建，调用方允许读取最低索引上的 value 作为提交期预测。
    fn read_latest_predicted_value(
        &self,
        id: &K,
        current_txn_idx: TxnIndex,
        read_position: ReadPosition,
    ) -> Result<DelayedFieldValue, MVDelayedFieldsError>;
}

/// 管理 delayed field ID 到内部 `VersionedValue` 的多版本映射。
///
/// delayed field 覆盖 `Aggregator`、`AggregatorSnapshot` 以及 derived snapshot。Block-STM
/// 在 speculative 执行时记录 delta/apply，在 abort 时把输出转成 estimate，在提交时按索引顺序
/// 将所有 apply 物化为 value。
///
/// # 调用方不变量
/// - 对每个 ID，调用读取、写入、删除或 estimate 标记前，必须已经执行过 `set_base_value`
///   或 `initialize_*`，使内部 `VersionedValue` 存在。
/// - 提交索引单调递增：提交某个交易时，所有更低索引都被视为已提交。提交前，调用方必须把该
///   索引上的 delta 与 snapshot apply 记录为可物化的最终值。
/// - 交易 abort 后，相关 entry 必须先转为 `Estimate`，等待下一 incarnation 重新产生输出；
///   新输出写入完成后，旧 estimate 必须被删除。
/// - 同一个 delayed field ID 在结构生命周期内不能同时或先后复用为 aggregator delta 与
///   snapshot/derived。调用方通常通过不同 ID 段区分 Aggregator 与 AggregatorSnapshot，
///   这样内部代码可以对 entry 类型做严格断言。
pub struct VersionedDelayedFields<K: Clone> {
    values: DashMap<K, VersionedValue<K>>,

    /// 下一个必须提交的交易索引。
    ///
    /// 小于该索引的版本必须已经在 `try_commit` 中转换为 `Value`，不能再保留 delta 或 snapshot
    /// apply。提交路径使用 `SeqCst` 读写它，给并发提交检查提供单一全序；普通预测读取只需要
    /// `Relaxed` 上界，因为它只用于限制可见索引，不发布 value 内容。
    next_idx_to_commit: CachePadded<AtomicTxnIndex>,

    // storage/pre-block delayed field base values 的近似内存占用。
    //
    // 该计数只用于统计，不发布 delayed field 内容；entry 可见性由 `DashMap`、版本链和提交索引控制。
    total_base_value_size: CachePadded<AtomicU64>,
}

impl<K: Eq + Hash + Clone + Debug + Copy> VersionedDelayedFields<K> {
    /// 创建空的 delayed field 多版本表。
    ///
    /// 这是更大的 MVHashMap 内部组件；外部调用应通过上层结构分派访问，避免绕过初始化、
    /// 提交索引和类型隔离不变量。
    pub(crate) fn empty() -> Self {
        Self {
            values: DashMap::new(),
            next_idx_to_commit: CachePadded::new(AtomicTxnIndex::new(0)),
            total_base_value_size: CachePadded::new(AtomicU64::new(0)),
        }
    }

    pub(crate) fn num_keys(&self) -> usize {
        self.values.len()
    }

    pub(crate) fn total_base_value_size(&self) -> u64 {
        // `Relaxed` 只读取统计值，不与 delayed field 版本发布或提交顺序建立同步关系。
        self.total_base_value_size.load(Ordering::Relaxed)
    }

    /// 记录从 storage 解析出的 delayed field base value。
    ///
    /// 首次解析某个 ID 时会创建 `VersionedValue`，使后续 delta、snapshot 或读取都有可挂载的
    /// base。对同一 ID 重复或并发设置是安全的，因为区块执行前的 base value 是固定的；
    /// `entry(...).or_insert_with(...)` 只会让一个调用负责增加 `total_base_value_size`。
    ///
    /// `total_base_value_size` 使用 `Relaxed`：它只是统计近似内存占用，不参与发布 base value
    /// 或协调执行顺序。
    pub fn set_base_value(&self, id: K, base_value: DelayedFieldValue) {
        self.values.entry(id).or_insert_with(|| {
            self.total_base_value_size.fetch_add(
                base_value.get_approximate_memory_size() as u64,
                Ordering::Relaxed,
            );
            VersionedValue::new(Some(base_value))
        });
    }

    /// 记录某个交易创建 delayed field 的初始物化值。
    ///
    /// 该 ID 不能已经存在；若存在，说明调用方复用了 delayed field ID 或重复记录创建输出。
    pub fn initialize_delayed_field(
        &self,
        id: K,
        txn_idx: TxnIndex,
        value: DelayedFieldValue,
    ) -> Result<(), PanicError> {
        let mut created = VersionedValue::new(None);
        created.insert_speculative_value(txn_idx, VersionEntry::Value(value, None))?;

        if self.values.insert(id, created).is_some() {
            Err(code_invariant_error(
                "VersionedValue when initializing delayed field may not already exist for same id",
            ))
        } else {
            Ok(())
        }
    }

    /// 记录 snapshot 或 derived delayed field 的创建。
    ///
    /// `apply` 必须基于另一个 ID，而不是当前 ID 自身；读取时会返回 `DependentApply`，
    /// 由外层解析源 ID 的正确版本后再应用。
    pub fn initialize_dependent_delayed_field(
        &self,
        id: K,
        txn_idx: TxnIndex,
        apply: DelayedApplyEntry<K>,
    ) -> Result<(), PanicError> {
        let mut created = VersionedValue::new(None);
        created.insert_speculative_value(txn_idx, VersionEntry::Apply(apply))?;

        if self.values.insert(id, created).is_some() {
            Err(code_invariant_error("VersionedValue when initializing dependent delayed field may not already exist for same id"))
        } else {
            Ok(())
        }
    }

    pub fn record_change(
        &self,
        id: K,
        txn_idx: TxnIndex,
        change: DelayedEntry<K>,
    ) -> Result<(), PanicOr<MVDelayedFieldsError>> {
        match change {
            DelayedEntry::Create(value) => self.initialize_delayed_field(id, txn_idx, value)?,
            DelayedEntry::Apply(apply) => match &apply {
                DelayedApplyEntry::AggregatorDelta { .. } => self
                    .values
                    .get_mut(&id)
                    .ok_or(PanicOr::Or(MVDelayedFieldsError::NotFound))?
                    .insert_speculative_value(txn_idx, VersionEntry::Apply(apply))?,
                DelayedApplyEntry::SnapshotDelta { .. }
                | DelayedApplyEntry::SnapshotDerived { .. } => {
                    self.initialize_dependent_delayed_field(id, txn_idx, apply)?
                },
            },
        };
        Ok(())
    }

    /// 将指定交易版本标记为 estimate。
    ///
    /// 调用前必须已经对该 ID 调用 `initialize_*` 或 `set_base_value`。estimate 表示旧输出因
    /// abort 暂时不可作为最终值，但可能保留 apply bypass 供读者继续解析。
    pub fn mark_estimate(&self, id: &K, txn_idx: TxnIndex) {
        self.values
            .get_mut(id)
            .expect("VersionedValue for an (resolved) ID must already exist")
            .mark_estimate(txn_idx);
    }

    pub fn remove(
        &self,
        id: &K,
        txn_idx: TxnIndex,
        is_blockstm_v2: bool,
    ) -> Result<(), PanicError> {
        self.values
            .get_mut(id)
            .ok_or_else(|| {
                code_invariant_error(format!(
                    "VersionedValue for an (resolved) ID {:?} must already exist",
                    id
                ))
            })?
            .remove(txn_idx, is_blockstm_v2);
        Ok(())
    }

    /// 推进提交索引，并把该交易上的 apply entry 物化为确定 value。
    ///
    /// 必须按交易索引逐个调用。函数完成后，`idx_to_commit` 及其之前的版本都应处于
    /// `Value` 状态；若 delta 应用失败，返回 `ReExecutionNeeded`，调用方应重执行对应交易。
    pub fn try_commit(
        &self,
        idx_to_commit: TxnIndex,
        ids_iter: impl Iterator<Item = K>,
    ) -> Result<(), CommitError> {
        // 提交阶段只需要把 entry 原地物化，不需要把新值返回给调用方。
        use DelayedApplyEntry::*;

        if idx_to_commit != self.next_idx_to_commit.load(Ordering::SeqCst) {
            return Err(CommitError::CodeInvariantError(
                "idx_to_commit must be next_idx_to_commit".to_string(),
            ));
        }

        // snapshot delta 依赖 aggregator，derived 又可能依赖本次提交中刚物化的 snapshot，
        // 因此分两批处理，并保证 delta 先于 derived。
        let mut todo_deltas = Vec::new();
        let mut todo_derived = Vec::new();

        for id in ids_iter {
            let mut versioned_value = self
                .values
                .get_mut(&id)
                .expect("Value in commit needs to be in the HashMap");
            let entry_to_commit = versioned_value
                .versioned_map
                .get(&idx_to_commit)
                .expect("Value in commit at that transaction version needs to be in the HashMap");

            let new_entry = match entry_to_commit.as_ref().deref() {
                VersionEntry::Value(_, None) => None,
                // 提交时去掉 value 携带的 bypass apply，只保留最终 value。
                VersionEntry::Value(v, Some(_)) => Some(v.clone()),
                VersionEntry::Apply(AggregatorDelta { delta }) => {
                    let prev_value = versioned_value.read_latest_predicted_value(idx_to_commit)
                        .map_err(|e| CommitError::CodeInvariantError(format!("Cannot read latest committed value for Apply(AggregatorDelta) during commit: {:?}", e)))?;
                    if let DelayedFieldValue::Aggregator(base) = prev_value {
                        let new_value = delta.apply_to(base).map_err(|e| {
                            CommitError::ReExecutionNeeded(format!(
                                "Failed to apply delta to base: {:?}",
                                e
                            ))
                        })?;
                        Some(DelayedFieldValue::Aggregator(new_value))
                    } else {
                        return Err(CommitError::CodeInvariantError(
                            "Cannot apply delta to non-DelayedField::Aggregator".to_string(),
                        ));
                    }
                },
                VersionEntry::Apply(SnapshotDelta {
                    base_aggregator,
                    delta,
                }) => {
                    todo_deltas.push((id, *base_aggregator, *delta));
                    None
                },
                VersionEntry::Apply(SnapshotDerived {
                    base_snapshot,
                    formula,
                }) => {
                    // derived 可能依赖当前提交中刚生成的 snapshot，先暂存到第二批处理。
                    todo_derived.push((id, *base_snapshot, formula.clone()));
                    None
                },
                VersionEntry::Estimate(_) => {
                    return Err(CommitError::CodeInvariantError(
                        "Cannot commit an estimate".to_string(),
                    ))
                },
            };

            if let Some(new_entry) = new_entry {
                versioned_value.insert_final_value(idx_to_commit, new_entry);
            }
        }

        for (id, base_aggregator, delta) in todo_deltas {
            let new_entry = {
                let prev_value = self.values
                    .get_mut(&base_aggregator)
                    .ok_or_else(|| CommitError::CodeInvariantError("Cannot find base_aggregator for Apply(SnapshotDelta) during commit".to_string()))?
                    .read_latest_predicted_value(idx_to_commit)
                    .map_err(|e| CommitError::CodeInvariantError(format!("Cannot read latest committed value for base aggregator for ApplySnapshotDelta) during commit: {:?}", e)))?;

                if let DelayedFieldValue::Aggregator(base) = prev_value {
                    let new_value = delta.apply_to(base).map_err(|e| {
                        CommitError::ReExecutionNeeded(format!(
                            "Failed to apply delta to base: {:?}",
                            e
                        ))
                    })?;
                    DelayedFieldValue::Snapshot(new_value)
                } else {
                    return Err(CommitError::CodeInvariantError(
                        "Cannot apply delta to non-DelayedField::Aggregator".to_string(),
                    ));
                }
            };

            let mut versioned_value = self
                .values
                .get_mut(&id)
                .expect("Value in commit needs to be in the HashMap");
            versioned_value.insert_final_value(idx_to_commit, new_entry);
        }

        for (id, base_snapshot, formula) in todo_derived {
            let new_entry = {
                let prev_value = self.values
                    .get_mut(&base_snapshot)
                    .ok_or_else(|| CommitError::CodeInvariantError("Cannot find base_aggregator for Apply(SnapshotDelta) during commit".to_string()))?
                    // 读取本轮提交刚物化的值，因此使用 `idx_to_commit + 1` 作为边界。
                    .read_latest_predicted_value(idx_to_commit + 1)
                    .map_err(|e| CommitError::CodeInvariantError(format!("Cannot read latest committed value for base aggregator for ApplySnapshotDelta) during commit: {:?}", e)))?;

                if let DelayedFieldValue::Snapshot(base) = prev_value {
                    let new_value = formula.apply_to(base);
                    DelayedFieldValue::Derived(new_value)
                } else {
                    return Err(CommitError::CodeInvariantError(
                        "Cannot apply delta to non-DelayedField::Aggregator".to_string(),
                    ));
                }
            };

            let mut versioned_value = self
                .values
                .get_mut(&id)
                .expect("Value in commit needs to be in the HashMap");
            versioned_value.insert_final_value(idx_to_commit, new_entry);
        }

        // 使用 `SeqCst` 递增提交索引，和入口处的 `SeqCst` load 形成提交顺序的全序检查。
        // 如果返回的旧值不匹配，说明有乱序提交或重复提交，内部状态已经不一致。
        assert_eq!(
            idx_to_commit,
            self.next_idx_to_commit.fetch_add(1, Ordering::SeqCst)
        );

        Ok(())
    }

    fn read_checked_depth(
        &self,
        id: &K,
        txn_idx: TxnIndex,
        cur_depth: usize,
    ) -> Result<DelayedFieldValue, PanicOr<MVDelayedFieldsError>> {
        let read_res = self
            .values
            .get(id)
            .ok_or(PanicOr::Or(MVDelayedFieldsError::NotFound))?
            .read(txn_idx)?;
        // 当前 ID 的 `DashMap` guard 在这里释放，递归读取依赖 ID 时不会持有嵌套锁。

        match read_res {
            VersionedRead::Value(v) => Ok(v),
            VersionedRead::DependentApply(dependent_id, dependent_txn_idx, apply) => {
                if &dependent_id == id {
                    return Err(code_invariant_error(format!(
                        "ID of dependent apply {:?} is same as self {:?}",
                        VersionedRead::DependentApply(dependent_id, dependent_txn_idx, apply),
                        id
                    ))
                    .into());
                }

                if cur_depth > 2 {
                    return Err(code_invariant_error(format!(
                        "Recursive depth for read(), {:?} for {:?}",
                        VersionedRead::DependentApply(dependent_id, dependent_txn_idx, apply),
                        id
                    ))
                    .into());
                }
                // 读取 snapshot/derived 依赖的源 delayed field，再应用原始 apply。
                let source_value =
                    self.read_checked_depth(&dependent_id, dependent_txn_idx, cur_depth + 1)?;

                apply
                    .apply_to_base(source_value)
                    .map_err(MVDelayedFieldsError::from_panic_or)
            },
        }
    }
}

impl<K: Eq + Hash + Clone + Debug + Copy> TVersionedDelayedFieldView<K>
    for VersionedDelayedFields<K>
{
    fn read(
        &self,
        id: &K,
        txn_idx: TxnIndex,
    ) -> Result<DelayedFieldValue, PanicOr<MVDelayedFieldsError>> {
        self.read_checked_depth(id, txn_idx, 0)
    }

    /// 读取提交前缀内最近的已物化值，必要时使用区块内最低 value 做预测。
    ///
    /// `read_position` 控制当前交易是否可见；读取提交上界时使用 `Relaxed`，因为这里不依赖
    /// 原子同步发布数据，只需要避免越过 `try_commit` 已确认的前缀。
    fn read_latest_predicted_value(
        &self,
        id: &K,
        current_txn_idx: TxnIndex,
        read_position: ReadPosition,
    ) -> Result<DelayedFieldValue, MVDelayedFieldsError> {
        self.values
            .get_mut(id)
            .ok_or(MVDelayedFieldsError::NotFound)
            .and_then(|v| {
                v.read_latest_predicted_value(
                    match read_position {
                        ReadPosition::BeforeCurrentTxn => current_txn_idx,
                        ReadPosition::AfterCurrentTxn => current_txn_idx + 1,
                    }
                    .min(self.next_idx_to_commit.load(Ordering::Relaxed)),
                )
            })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use aptos_aggregator::{
        bounded_math::SignedU128, delta_change_set::DeltaOp, delta_math::DeltaHistory,
    };
    use aptos_types::delayed_fields::SnapshotToStringFormula;
    use claims::{assert_err_eq, assert_ok_eq, assert_some};
    use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
    use test_case::test_case;

    // 用数字代号生成不同 entry 类型的测试矩阵。
    const NO_ENTRY: usize = 0;
    const VALUE_AGGREGATOR: usize = 1;
    const VALUE_SNAPSHOT: usize = 2;
    const VALUE_DERIVED: usize = 3;
    const APPLY_AGGREGATOR: usize = 4;
    const APPLY_SNAPSHOT: usize = 5;
    const APPLY_DERIVED: usize = 6;
    const ESTIMATE_NO_BYPASS: usize = 7;

    // 构造测试用 delta；在不关心 delta 内容的用例中保持简洁。
    fn test_delta() -> DeltaOp {
        DeltaOp::new(SignedU128::Positive(30), 1000, DeltaHistory {
            max_achieved_positive_delta: 30,
            min_achieved_negative_delta: 0,
            max_underflow_negative_delta: None,
            min_overflow_positive_delta: None,
        })
    }

    fn negative_delta() -> DeltaOp {
        DeltaOp::new(SignedU128::Negative(30), 1000, DeltaHistory {
            max_achieved_positive_delta: 0,
            min_achieved_negative_delta: 30,
            min_overflow_positive_delta: None,
            max_underflow_negative_delta: None,
        })
    }

    fn test_formula() -> SnapshotToStringFormula {
        SnapshotToStringFormula::Concat {
            prefix: vec![70],
            suffix: vec![90],
        }
    }

    fn aggregator_entry(type_index: usize) -> Option<VersionEntry<DelayedFieldID>> {
        match type_index {
            NO_ENTRY => None,
            VALUE_AGGREGATOR => Some(VersionEntry::Value(DelayedFieldValue::Aggregator(10), None)),
            VALUE_SNAPSHOT => Some(VersionEntry::Value(DelayedFieldValue::Snapshot(13), None)),
            VALUE_DERIVED => Some(VersionEntry::Value(
                DelayedFieldValue::Derived(vec![70, 80, 90]),
                None,
            )),
            APPLY_AGGREGATOR => Some(VersionEntry::Apply(DelayedApplyEntry::AggregatorDelta {
                delta: test_delta(),
            })),
            APPLY_SNAPSHOT => Some(VersionEntry::Apply(DelayedApplyEntry::SnapshotDelta {
                base_aggregator: DelayedFieldID::new_for_test_for_u64(2),
                delta: test_delta(),
            })),
            APPLY_DERIVED => Some(VersionEntry::Apply(DelayedApplyEntry::SnapshotDerived {
                base_snapshot: DelayedFieldID::new_for_test_for_u64(3),
                formula: test_formula(),
            })),
            ESTIMATE_NO_BYPASS => Some(VersionEntry::Estimate(EstimatedEntry::NoBypass)),
            _ => unreachable!("Wrong type index in test"),
        }
    }

    fn aggregator_entry_aggregator_value_and_delta(
        value: u128,
        delta: DeltaOp,
    ) -> VersionEntry<DelayedFieldID> {
        VersionEntry::Value(
            DelayedFieldValue::Aggregator(value),
            Some(DelayedApplyEntry::AggregatorDelta { delta }),
        )
    }

    fn aggregator_entry_snapshot_value_and_delta(
        value: u128,
        delta: DeltaOp,
        base_aggregator: DelayedFieldID,
    ) -> VersionEntry<DelayedFieldID> {
        VersionEntry::Value(
            DelayedFieldValue::Snapshot(value),
            Some(DelayedApplyEntry::SnapshotDelta {
                base_aggregator,
                delta,
            }),
        )
    }

    fn aggregator_entry_derived_value_and_delta(
        value: Vec<u8>,
        formula: SnapshotToStringFormula,
        base_snapshot: DelayedFieldID,
    ) -> VersionEntry<DelayedFieldID> {
        VersionEntry::Value(
            DelayedFieldValue::Derived(value),
            Some(DelayedApplyEntry::SnapshotDerived {
                base_snapshot,
                formula,
            }),
        )
    }

    macro_rules! assert_read_aggregator_value {
        ($cond:expr, $expected:expr) => {
            assert_ok_eq!(
                $cond,
                VersionedRead::Value(DelayedFieldValue::Aggregator($expected))
            );
        };
    }

    macro_rules! assert_read_snapshot_value {
        ($cond:expr, $expected:expr) => {
            assert_ok_eq!(
                $cond,
                VersionedRead::Value(DelayedFieldValue::Snapshot($expected))
            );
        };
    }

    macro_rules! assert_read_derived_value {
        ($cond:expr, $expected:expr) => {
            assert_ok_eq!(
                $cond,
                VersionedRead::Value(DelayedFieldValue::Derived($expected))
            );
        };
    }

    macro_rules! assert_read_snapshot_dependent_apply {
        ($cond:expr, $expected_id:expr, $expected_txn_index:expr, $expected_delta:expr) => {
            assert_ok_eq!(
                $cond,
                VersionedRead::DependentApply(
                    DelayedFieldID::new_for_test_for_u64($expected_id),
                    $expected_txn_index,
                    DelayedApplyEntry::SnapshotDelta {
                        base_aggregator: DelayedFieldID::new_for_test_for_u64($expected_id),
                        delta: $expected_delta
                    }
                )
            );
        };
    }

    macro_rules! assert_read_derived_dependent_apply {
        ($cond:expr, $expected_id:expr, $expected_txn_index:expr, $expected_formula:expr) => {
            assert_ok_eq!(
                $cond,
                VersionedRead::DependentApply(
                    DelayedFieldID::new_for_test_for_u64($expected_id),
                    $expected_txn_index,
                    DelayedApplyEntry::SnapshotDerived {
                        base_snapshot: DelayedFieldID::new_for_test_for_u64($expected_id),
                        formula: $expected_formula
                    }
                )
            );
        };
    }

    #[should_panic]
    #[test_case(NO_ENTRY)]
    #[test_case(VALUE_AGGREGATOR)]
    #[test_case(VALUE_SNAPSHOT)]
    #[test_case(VALUE_DERIVED)]
    #[test_case(APPLY_AGGREGATOR)]
    #[test_case(APPLY_SNAPSHOT)]
    #[test_case(APPLY_DERIVED)]
    #[test_case(ESTIMATE_NO_BYPASS)]
    // 在错误交易索引上插入各种 entry，确认 `mark_estimate` 必须命中已有版本。
    fn mark_estimate_no_entry(type_index: usize) {
        let mut v = VersionedValue::new(None);
        if let Some(entry) = aggregator_entry(type_index) {
            v.insert_speculative_value(10, entry).unwrap();
        }
        if let Some(entry) = aggregator_entry(type_index) {
            v.insert_speculative_value(3, entry).unwrap();
        }
        v.mark_estimate(5);
    }

    #[should_panic]
    // estimate 只能通过 `mark_estimate` 生成，不能作为 speculative value 直接插入。
    #[test]
    fn insert_estimate() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(3, aggregator_entry(ESTIMATE_NO_BYPASS).unwrap())
            .unwrap();
    }

    #[test]
    fn estimate_bypass() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(2, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(
            3,
            aggregator_entry_aggregator_value_and_delta(15, test_delta()),
        )
        .unwrap();
        v.insert_speculative_value(4, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(
            10,
            aggregator_entry_aggregator_value_and_delta(15, test_delta()),
        )
        .unwrap();

        // 当前版本链等价于 `Delta + Value(15)`。
        assert_read_aggregator_value!(v.read(5), 45);

        v.mark_estimate(3);
        let val_bypass = v.versioned_map.get(&3);
        assert_some!(val_bypass);
        assert_matches!(
            val_bypass.unwrap().as_ref().deref(),
            VersionEntry::Estimate(EstimatedEntry::Bypass(
                DelayedApplyEntry::AggregatorDelta { .. }
            ))
        );
        // estimate 中的 value bypass 仍携带 delta，读取可继续合成结果。
        assert_read_aggregator_value!(v.read(5), 70);

        v.mark_estimate(4);
        let delta_bypass = v.versioned_map.get(&4);
        assert_some!(delta_bypass);
        assert_matches!(
            delta_bypass.unwrap().as_ref().deref(),
            VersionEntry::Estimate(EstimatedEntry::Bypass(
                DelayedApplyEntry::AggregatorDelta { .. }
            ))
        );
        // 两个 estimate 都可用 bypass 时，读取无需等待依赖交易。
        assert_read_aggregator_value!(v.read(5), 70);

        v.mark_estimate(2);
        let val_no_bypass = v.versioned_map.get(&2);
        assert_some!(val_no_bypass);
        assert_matches!(
            val_no_bypass.unwrap().as_ref().deref(),
            VersionEntry::Estimate(EstimatedEntry::NoBypass)
        );
        assert_err_eq!(v.read(5), PanicOr::Or(MVDelayedFieldsError::Dependency(2)));

        // 接着确认用相同 delta 覆盖 entry 时不会关闭 `read_estimate_deltas`。
        // 每次覆盖后都检查，避免测试只依赖该标志单向从 `true` 变为 `false` 的事实。
        v.insert_speculative_value(2, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();
        assert!(v.read_estimate_deltas);
        v.insert_speculative_value(
            3,
            aggregator_entry_aggregator_value_and_delta(15, test_delta()),
        )
        .unwrap();
        assert!(v.read_estimate_deltas);
        v.insert_speculative_value(4, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        assert!(v.read_estimate_deltas);

        // 之前带 delta fallback 的 value 会在 estimate 中转换为 delta bypass；它可以与新的
        // delta entry 匹配，因此不应关闭 `read_estimate_deltas`。
        v.mark_estimate(10);
        v.insert_speculative_value(10, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        assert!(v.read_estimate_deltas);
    }

    #[test]
    fn estimate_logic_and_bypass_snapshot() {
        {
            let mut v = VersionedValue::new(None);

            v.insert_speculative_value(6, aggregator_entry(VALUE_SNAPSHOT).unwrap())
                .unwrap();
            assert_read_snapshot_value!(v.read(7), 13);

            v.mark_estimate(6);
            let val_no_bypass = v.versioned_map.get(&6);
            assert_some!(val_no_bypass);
            assert_matches!(
                val_no_bypass.unwrap().as_ref().deref(),
                VersionEntry::Estimate(EstimatedEntry::NoBypass)
            );
            assert_err_eq!(v.read(7), PanicOr::Or(MVDelayedFieldsError::Dependency(6)));
        }

        {
            let mut v = VersionedValue::new(None);
            v.insert_speculative_value(
                8,
                aggregator_entry_snapshot_value_and_delta(
                    13,
                    test_delta(),
                    DelayedFieldID::new_for_test_for_u64(2),
                ),
            )
            .unwrap();

            assert_read_snapshot_value!(v.read(9), 13);

            v.mark_estimate(8);
            let snapshot_bypass = v.versioned_map.get(&8);
            assert_some!(snapshot_bypass);
            assert_matches!(
                snapshot_bypass.unwrap().as_ref().deref(),
                VersionEntry::Estimate(EstimatedEntry::Bypass(
                    DelayedApplyEntry::SnapshotDelta { .. }
                ))
            );

            assert_read_snapshot_dependent_apply!(v.read(9), 2, 8, test_delta());

            v.insert_speculative_value(6, aggregator_entry(VALUE_SNAPSHOT).unwrap())
                .unwrap();
            assert!(v.read_estimate_deltas);
        }

        {
            // 旧 snapshot value 不应影响计算，因为 snapshot 读取依赖源 aggregator 的值。
            let mut v = VersionedValue::new(Some(DelayedFieldValue::Snapshot(3)));
            v.insert_speculative_value(10, aggregator_entry(APPLY_SNAPSHOT).unwrap())
                .unwrap();

            assert_read_snapshot_dependent_apply!(v.read(12), 2, 10, test_delta());
        }
    }

    #[test]
    fn estimate_logic_and_bypass_derive() {
        {
            let mut v = VersionedValue::new(None);

            v.insert_speculative_value(6, aggregator_entry(VALUE_DERIVED).unwrap())
                .unwrap();
            assert_read_derived_value!(v.read(7), vec![70, 80, 90]);

            v.mark_estimate(6);
            let val_no_bypass = v.versioned_map.get(&6);
            assert_some!(val_no_bypass);
            assert_matches!(
                val_no_bypass.unwrap().as_ref().deref(),
                VersionEntry::Estimate(EstimatedEntry::NoBypass)
            );
            assert_err_eq!(v.read(7), PanicOr::Or(MVDelayedFieldsError::Dependency(6)));
        }

        {
            let mut v = VersionedValue::new(None);
            v.insert_speculative_value(
                8,
                aggregator_entry_derived_value_and_delta(
                    vec![70, 80, 90],
                    test_formula(),
                    DelayedFieldID::new_for_test_for_u64(3),
                ),
            )
            .unwrap();

            assert_read_derived_value!(v.read(10), vec![70, 80, 90]);

            v.mark_estimate(8);
            let snapshot_bypass = v.versioned_map.get(&8);
            assert_some!(snapshot_bypass);
            assert_matches!(
                snapshot_bypass.unwrap().as_ref().deref(),
                VersionEntry::Estimate(EstimatedEntry::Bypass(
                    DelayedApplyEntry::SnapshotDerived { .. }
                ))
            );

            assert_read_derived_dependent_apply!(v.read(10), 3, 9, test_formula());

            v.insert_speculative_value(6, aggregator_entry(VALUE_SNAPSHOT).unwrap())
                .unwrap();
            assert!(v.read_estimate_deltas);
        }

        {
            // 旧 derived value 不应影响计算，因为 derived 读取依赖源 snapshot 的值。
            let mut v = VersionedValue::new(Some(DelayedFieldValue::Derived(vec![80])));
            v.insert_speculative_value(10, aggregator_entry(APPLY_DERIVED).unwrap())
                .unwrap();

            assert_read_derived_dependent_apply!(v.read(12), 3, 11, test_formula());
        }
    }

    #[should_panic]
    #[test_case(NO_ENTRY)]
    #[test_case(VALUE_AGGREGATOR)]
    #[test_case(VALUE_SNAPSHOT)]
    #[test_case(VALUE_DERIVED)]
    #[test_case(APPLY_AGGREGATOR)]
    #[test_case(APPLY_SNAPSHOT)]
    #[test_case(APPLY_DERIVED)]
    fn remove_non_estimate(type_index: usize) {
        let mut v = VersionedValue::new(None);
        if let Some(entry) = aggregator_entry(type_index) {
            v.insert_speculative_value(10, entry).unwrap();
        }
        v.remove(10, false);
    }

    #[test]
    fn remove_estimate() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(3, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();
        v.mark_estimate(3);
        v.remove(3, false);
        assert!(!v.read_estimate_deltas);
    }

    #[should_panic]
    #[test_case(APPLY_AGGREGATOR)]
    #[test_case(APPLY_SNAPSHOT)]
    #[test_case(APPLY_DERIVED)]
    fn read_committed_not_value(type_index: usize) {
        let mut v = VersionedValue::new(None);
        if let Some(entry) = aggregator_entry(type_index) {
            v.insert_speculative_value(10, entry).unwrap();
        }
        let _ = v.read_latest_predicted_value(11);
    }

    #[test_case(APPLY_AGGREGATOR)]
    #[test_case(APPLY_SNAPSHOT)]
    #[test_case(APPLY_DERIVED)]
    fn read_first_entry_not_value(type_index: usize) {
        let mut v = VersionedValue::new(None);
        assert_matches!(
            v.read_latest_predicted_value(11),
            Err(MVDelayedFieldsError::NotFound)
        );

        if let Some(entry) = aggregator_entry(type_index) {
            v.insert_speculative_value(12, entry).unwrap();
        }
        assert_matches!(
            v.read_latest_predicted_value(11),
            Err(MVDelayedFieldsError::NotFound)
        );
    }

    #[test]
    fn read_first_entry_value() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(13, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(12, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();

        assert_matches!(
            v.read_latest_predicted_value(11),
            Ok(DelayedFieldValue::Aggregator(10))
        );

        v.insert_speculative_value(
            9,
            VersionEntry::Value(DelayedFieldValue::Aggregator(9), None),
        )
        .unwrap();
        assert_matches!(
            v.read_latest_predicted_value(11),
            Ok(DelayedFieldValue::Aggregator(9))
        );
    }

    #[should_panic]
    #[test]
    fn read_committed_estimate() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(3, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();
        v.mark_estimate(3);
        let _ = v.read_latest_predicted_value(11);
    }

    #[test]
    fn read_latest_predicted_value() {
        let mut v = VersionedValue::new(Some(DelayedFieldValue::Aggregator(5)));
        v.insert_speculative_value(2, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(
            4,
            aggregator_entry_aggregator_value_and_delta(15, test_delta()),
        )
        .unwrap();

        assert_ok_eq!(
            v.read_latest_predicted_value(5),
            DelayedFieldValue::Aggregator(15)
        );
        assert_ok_eq!(
            v.read_latest_predicted_value(4),
            DelayedFieldValue::Aggregator(10)
        );
        assert_ok_eq!(
            v.read_latest_predicted_value(2),
            DelayedFieldValue::Aggregator(5)
        );
    }

    #[test]
    fn read_delta_chain() {
        let mut v = VersionedValue::new(Some(DelayedFieldValue::Aggregator(5)));
        v.insert_speculative_value(4, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(8, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(12, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();
        v.insert_speculative_value(16, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap();

        assert_read_aggregator_value!(v.read(0), 5);
        assert_read_aggregator_value!(v.read(5), 35);
        assert_read_aggregator_value!(v.read(9), 65);
        assert_read_aggregator_value!(v.read(13), 95);
        assert_read_aggregator_value!(v.read(17), 125);
    }

    #[test]
    fn read_errors() {
        let mut v = VersionedValue::new(None);
        v.insert_speculative_value(2, aggregator_entry(VALUE_AGGREGATOR).unwrap())
            .unwrap();

        assert_err_eq!(v.read(1), PanicOr::Or(MVDelayedFieldsError::NotFound));

        v.insert_speculative_value(
            8,
            VersionEntry::Apply(DelayedApplyEntry::AggregatorDelta {
                delta: negative_delta(),
            }),
        )
        .unwrap();
        assert_err_eq!(
            v.read(9),
            PanicOr::Or(MVDelayedFieldsError::DeltaApplicationFailure)
        );
        // 再加入一个正 delta 后不会下溢，读取应恢复成功。

        v.insert_speculative_value(4, aggregator_entry(APPLY_AGGREGATOR).unwrap())
            .unwrap(); // 增加 30。
        assert_read_aggregator_value!(v.read(9), 10);

        v.insert_speculative_value(
            6,
            VersionEntry::Value(DelayedFieldValue::Aggregator(35), None),
        )
        .unwrap();
        assert_read_aggregator_value!(v.read(9), 5);

        v.mark_estimate(2);
        assert_err_eq!(v.read(3), PanicOr::Or(MVDelayedFieldsError::Dependency(2)));
    }

    // TODO[agg_v2](tests): 增加 `try_commit` 覆盖。
}
