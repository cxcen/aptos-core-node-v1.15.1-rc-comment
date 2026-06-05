// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    code_cache_global::GlobalModuleCache,
    types::InputOutputKey,
    view::{GroupReadResult, LatestView, ReadResult},
};
use anyhow::bail;
use aptos_aggregator::{
    delta_change_set::serialize,
    delta_math::DeltaHistory,
    types::{DelayedFieldValue, DelayedFieldsSpeculativeError, ReadPosition},
};
use aptos_mvhashmap::{
    types::{
        Incarnation, MVDataError, MVDataOutput, MVDelayedFieldsError, MVGroupError, StorageVersion,
        TxnIndex, ValueWithLayout, Version,
    },
    versioned_data::VersionedData,
    versioned_delayed_fields::TVersionedDelayedFieldView,
    versioned_group_data::VersionedGroupData,
};
use aptos_types::{
    error::{code_invariant_error, PanicError, PanicOr},
    executable::ModulePath,
    state_store::{state_value::StateValueMetadata, TStateView},
    transaction::BlockExecutableTransaction as Transaction,
    vm::modules::AptosModuleExtension,
    vm_status::StatusCode,
    write_set::TransactionWrite,
};
use aptos_vm_types::resolver::ResourceGroupSize;
use bytes::Bytes;
use derivative::Derivative;
use hashbrown::Equivalent;
use move_binary_format::{
    errors::{Location, PartialVMError, PartialVMResult, VMResult},
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress, identifier::IdentStr, language_storage::ModuleId,
    value::MoveTypeLayout,
};
use move_vm_runtime::{
    Module, ModuleStorage, NoOpLayoutCache, RuntimeEnvironment, WithRuntimeEnvironment,
};
use move_vm_types::{
    code::{ModuleCode, SyncModuleCache, WithAddress, WithBytes, WithHash, WithName, WithSize},
    delayed_values::delayed_field_id::DelayedFieldID,
};
use std::{
    collections::{
        hash_map::Entry::{self, Occupied, Vacant},
        BTreeMap, BTreeSet, HashMap, HashSet,
    },
    hash::Hash,
    ops::Deref,
    sync::Arc,
};
use triomphe::Arc as TriompheArc;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ReadKind {
    Exists,
    Metadata,
    ResourceSize,
    MetadataAndResourceSize,
    Value,
}

/// 记录交易执行通过 block executor 读回调观察到的状态，供 Block-STM 后续 validation 使用。
///
/// 捕获粒度是细分的：完整 value 读取、只读取 metadata、只读取 resource size、以及仅检查 key
/// 是否存在，都被建模成不同信息层级。这样 validation 可以只比较执行真正依赖的信息，避免
/// metadata 读取被无关 value 变化误判为冲突。
#[derive(Derivative)]
#[derivative(Clone(bound = ""), Debug(bound = ""), PartialEq(bound = ""))]
pub(crate) enum DataRead<V> {
    // Version 优先于 V 值比较。
    Versioned(
        Version,
        // 当前保守地检查 version 是否相等：version 相等蕴含 value 相等，但反过来不成立。
        // TODO: 如果比较 V 实例更便宜，可以改为比较值本身。
        #[derivative(PartialEq = "ignore", Debug = "ignore")] TriompheArc<V>,
        #[derivative(PartialEq = "ignore", Debug = "ignore")] Option<TriompheArc<MoveTypeLayout>>,
    ),
    // Metadata 和 ResourceSize 彼此不能推出，但都能从 Versioned 读推出。两者都可用时，统一
    // 存进 MetadataAndResourceSize。
    MetadataAndResourceSize(Option<StateValueMetadata>, Option<u64>),
    Metadata(Option<StateValueMetadata>),
    ResourceSize(Option<u64>),
    // Exists 是更低信息层级，可由 Metadata 或 ResourceSize 推出。
    Exists(bool),
    /// 读取把 aggregatorV1 delta 解析成了具体值。
    /// TODO[agg_v1](cleanup): 废弃该路径。
    Resolved(u128),
    // 注意：这里新增变体时，必须同步实现 data read 比较逻辑，否则会触发 unreachable 分支。
}

impl<V> DataRead<V> {
    // 按信息量排序：Versioned/Resolved 最高，其次是 Metadata/ResourceSize，最后是 Exists。
    // 例如 versioned read 蕴含 metadata 和存在性信息，metadata 信息又蕴含存在性信息。
    fn get_kind(&self) -> ReadKind {
        use DataRead::*;
        match self {
            Versioned(_, _, _) | Resolved(_) => ReadKind::Value,
            MetadataAndResourceSize(_, _) => ReadKind::MetadataAndResourceSize,
            Metadata(_) => ReadKind::Metadata,
            ResourceSize(_) => ReadKind::ResourceSize,
            Exists(_) => ReadKind::Exists,
        }
    }
}

impl<V: TransactionWrite> DataRead<V> {
    fn merge_metadata_and_size(&mut self, other: &DataRead<V>) -> bool {
        if let DataRead::ResourceSize(size) = other {
            if let DataRead::Metadata(metadata) = self {
                *self = DataRead::MetadataAndResourceSize(std::mem::take(metadata), *size);
                return true;
            }
        }
        if let DataRead::Metadata(metadata) = other {
            if let DataRead::ResourceSize(size) = self {
                *self = DataRead::MetadataAndResourceSize(metadata.clone(), std::mem::take(size));
                return true;
            }
        }
        false
    }

    fn value_size(v: &TriompheArc<V>) -> Option<u64> {
        v.bytes().map(|bytes| bytes.len() as u64)
    }

    /// 转换为另一种 DataRead 信息层级。
    ///
    /// 如果当前 read 包含足够信息，则提取对应信息并生成目标类型的 DataRead（例如从 Value
    /// 下投到 Metadata）。
    ///
    /// 注意：单独 metadata 或 size 不足以推出 MetadataAndResourceSize，但可以从
    /// MetadataAndResourceSize 反向转换到单独 metadata 或 size。
    pub(crate) fn convert_to(&self, kind: &ReadKind) -> Option<DataRead<V>> {
        match self {
            DataRead::Versioned(version, v, layout) => {
                Self::versioned_convert_to(version, v, layout, kind)
            },
            DataRead::Resolved(v) => Self::resolved_convert_to(*v, kind),
            DataRead::MetadataAndResourceSize(metadata, size) => {
                Self::metadata_and_size_convert_to(metadata, *size, kind)
            },
            DataRead::Metadata(metadata) => Self::metadata_convert_to(metadata, kind),
            DataRead::ResourceSize(size) => Self::resource_size_convert_to(*size, kind),
            DataRead::Exists(exists) => Self::exists_convert_to(*exists, kind),
        }
    }

    fn versioned_convert_to(
        version: &Version,
        v: &TriompheArc<V>,
        layout: &Option<TriompheArc<MoveTypeLayout>>,
        kind: &ReadKind,
    ) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value => Some(DataRead::Versioned(
                version.clone(),
                v.clone(),
                layout.clone(),
            )),
            ReadKind::MetadataAndResourceSize => Some(DataRead::MetadataAndResourceSize(
                v.as_state_value_metadata(),
                Self::value_size(v),
            )),
            ReadKind::Metadata => Some(DataRead::Metadata(v.as_state_value_metadata())),
            ReadKind::ResourceSize => Some(DataRead::ResourceSize(Self::value_size(v))),
            ReadKind::Exists => Some(DataRead::Exists(!v.is_deletion())),
        }
    }

    fn resolved_convert_to(v: u128, kind: &ReadKind) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value => Some(DataRead::Resolved(v)),
            ReadKind::MetadataAndResourceSize => Some(DataRead::MetadataAndResourceSize(
                Some(StateValueMetadata::none()),
                Some(serialize(&v).len() as u64),
            )),
            ReadKind::Metadata => Some(DataRead::Metadata(Some(StateValueMetadata::none()))),
            ReadKind::ResourceSize => {
                Some(DataRead::ResourceSize(Some(serialize(&v).len() as u64)))
            },
            ReadKind::Exists => Some(DataRead::Exists(true)),
        }
    }

    fn metadata_and_size_convert_to(
        maybe_metadata: &Option<StateValueMetadata>,
        maybe_size: Option<u64>,
        kind: &ReadKind,
    ) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value => None,
            ReadKind::MetadataAndResourceSize => Some(DataRead::MetadataAndResourceSize(
                maybe_metadata.clone(),
                maybe_size,
            )),
            ReadKind::Metadata => Some(DataRead::Metadata(maybe_metadata.clone())),
            ReadKind::ResourceSize => Some(DataRead::ResourceSize(maybe_size)),
            ReadKind::Exists => Some(DataRead::Exists(maybe_metadata.is_some())),
        }
    }

    fn metadata_convert_to(
        maybe_metadata: &Option<StateValueMetadata>,
        kind: &ReadKind,
    ) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value | ReadKind::MetadataAndResourceSize | ReadKind::ResourceSize => None,
            ReadKind::Metadata => Some(DataRead::Metadata(maybe_metadata.clone())),
            ReadKind::Exists => Some(DataRead::Exists(maybe_metadata.is_some())),
        }
    }

    fn resource_size_convert_to(maybe_size: Option<u64>, kind: &ReadKind) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value | ReadKind::MetadataAndResourceSize | ReadKind::Metadata => None,
            ReadKind::ResourceSize => Some(DataRead::ResourceSize(maybe_size)),
            ReadKind::Exists => Some(DataRead::Exists(maybe_size.is_some())),
        }
    }

    fn exists_convert_to(exists: bool, kind: &ReadKind) -> Option<DataRead<V>> {
        match kind {
            ReadKind::Value
            | ReadKind::MetadataAndResourceSize
            | ReadKind::Metadata
            | ReadKind::ResourceSize => None,
            ReadKind::Exists => Some(DataRead::Exists(exists)),
        }
    }

    pub(crate) fn from_value_with_layout(version: Version, value: ValueWithLayout<V>) -> Self {
        match value {
            // 如果 value 从未完成 delayed field exchange，就不应作为 value 参与比较；这里构造
            // MetadataAndResourceSize，表示它只支持非 value 信息。同时这也保证 RawFromStorage
            // 不会和任何真正 value read 被判为一致。
            ValueWithLayout::RawFromStorage(v) => {
                DataRead::MetadataAndResourceSize(v.as_state_value_metadata(), Self::value_size(&v))
            },
            ValueWithLayout::Exchanged(v, layout) => {
                DataRead::Versioned(version, v.clone(), layout)
            },
        }
    }
}

// 表示比较两个 DataRead（self 和 other）的结果。
#[derive(Debug)]
enum DataReadComparison {
    // self 的信息覆盖 other 所需的信息层级，并且与 other 一致。
    Contains,
    // self 的信息覆盖 other 所需的信息层级，但与 other 不一致。
    Inconsistent,
    // self 的信息层级不足以判断 other。例如 exists 不足以判断 metadata。
    Insufficient,
}

struct DataReadComparator {
    // 设为 Some 时表示启用 BlockSTM V2，并携带当前 incarnation。
    blockstm_v2_incarnation: Option<Incarnation>,
}

impl DataReadComparator {
    fn new(blockstm_v2_incarnation: Option<Incarnation>) -> Self {
        Self {
            blockstm_v2_incarnation,
        }
    }

    fn data_read_equals<V: PartialEq>(&self, v1: &DataRead<V>, v2: &DataRead<V>) -> bool {
        match (v1, v2) {
            (
                DataRead::Versioned(v1_version, v1_value, v1_layout),
                DataRead::Versioned(v2_version, v2_value, v2_layout),
            ) => {
                if v1_version == v2_version {
                    true
                } else {
                    // TODO(BlockSTMv2): 和 MVDataMap 一样，为避免昂贵的相等性检查，当两侧 layout
                    // 都存在时默认认为 data reads 不相等。上方 version 相等的快速返回会补偿这一点，
                    // 对 V1/V2 BlockSTM 都适用。
                    self.blockstm_v2_incarnation.is_some()
                        && v1_layout.is_none()
                        && v2_layout.is_none()
                        && v1_value == v2_value
                }
            },
            (DataRead::Metadata(v1_metadata), DataRead::Metadata(v2_metadata)) => {
                v1_metadata == v2_metadata
            },
            (DataRead::Exists(v1_exists), DataRead::Exists(v2_exists)) => v1_exists == v2_exists,
            (DataRead::Resolved(v1_resolved), DataRead::Resolved(v2_resolved)) => {
                v1_resolved == v2_resolved
            },
            (
                DataRead::MetadataAndResourceSize(v1_metadata, v1_size),
                DataRead::MetadataAndResourceSize(v2_metadata, v2_size),
            ) => v1_metadata == v2_metadata && v1_size == v2_size,
            (DataRead::ResourceSize(v1_size), DataRead::ResourceSize(v2_size)) => {
                v1_size == v2_size
            },
            (
                DataRead::Versioned(_, _, _),
                DataRead::Resolved(_)
                | DataRead::MetadataAndResourceSize(_, _)
                | DataRead::Metadata(_)
                | DataRead::ResourceSize(_)
                | DataRead::Exists(_),
            )
            | (
                DataRead::Resolved(_),
                DataRead::Versioned(_, _, _)
                | DataRead::MetadataAndResourceSize(_, _)
                | DataRead::Metadata(_)
                | DataRead::ResourceSize(_)
                | DataRead::Exists(_),
            )
            | (
                DataRead::MetadataAndResourceSize(_, _),
                DataRead::Versioned(_, _, _)
                | DataRead::Resolved(_)
                | DataRead::Metadata(_)
                | DataRead::ResourceSize(_)
                | DataRead::Exists(_),
            )
            | (
                DataRead::Metadata(_),
                DataRead::Versioned(_, _, _)
                | DataRead::Resolved(_)
                | DataRead::MetadataAndResourceSize(_, _)
                | DataRead::ResourceSize(_)
                | DataRead::Exists(_),
            )
            | (
                DataRead::ResourceSize(_),
                DataRead::Versioned(_, _, _)
                | DataRead::Resolved(_)
                | DataRead::MetadataAndResourceSize(_, _)
                | DataRead::Metadata(_)
                | DataRead::Exists(_),
            )
            | (
                DataRead::Exists(_),
                DataRead::Versioned(_, _, _)
                | DataRead::Resolved(_)
                | DataRead::MetadataAndResourceSize(_, _)
                | DataRead::Metadata(_)
                | DataRead::ResourceSize(_),
            ) => false,
        }
    }

    // 便捷比较方法：同一个 key 可能以不同模式读取，生成不同 DataRead/ReadKind。若 self 的
    // 信息层级不低于 other，且与 other 信息一致，则返回 Contains。
    fn compare_data_reads<V: TransactionWrite + PartialEq>(
        &self,
        self_read: &DataRead<V>,
        other_read: &DataRead<V>,
    ) -> DataReadComparison {
        let self_kind = self_read.get_kind();
        let other_kind = other_read.get_kind();

        if self_kind == other_kind {
            // 避免在 validation 高频调用路径中为了 convert_to 产生不必要 clone。
            if self.data_read_equals(self_read, other_read) {
                DataReadComparison::Contains
            } else {
                DataReadComparison::Inconsistent
            }
        } else {
            match self_read.convert_to(&other_kind) {
                Some(value) => {
                    if self.data_read_equals(&value, other_read) {
                        DataReadComparison::Contains
                    } else {
                        DataReadComparison::Inconsistent
                    }
                },
                None => DataReadComparison::Insufficient,
            }
        }
    }
}

/// 交易执行期间提供给 VM 并被捕获的 resource group 附加状态。
///
/// group 内每个 tag 都可能有一个 DataRead，同时还可能捕获 group size。group size 基于
/// MVHashMap 中的推测信息计算：它会收集当前 group 内各 tag/value 的最新可见内容。因而从
/// 推测性角度看，group size 比普通 read 更脆弱，因为它不依赖单个“latest”条目，而是依赖
/// 多个 latest 条目的聚合大小。
#[derive(Derivative, Clone)]
#[derivative(Default(bound = ""))]
pub(crate) struct GroupRead<T: Transaction> {
    /// resource group 的可读大小，主要用于 gas charging。
    pub(crate) collected_size: Option<ResourceGroupSize>,
    /// group 内单个资源的读取结果，按 tag 索引。
    pub(crate) inner_reads: HashMap<T::Tag, DataRead<T::Value>>,
}

/// 定义 `DelayedFieldResolver` 从状态读取 delayed field 的不同方式。
///
/// 变体顺序表达信息层级关系 `HistoryBounded < Value`，不要重排。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum DelayedFieldReadKind {
    /// 返回值保证是正确的完整值。
    HistoryBounded,
    /// 返回值基于最后提交值，并忽略所有待处理变更。
    Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelayedFieldRead {
    // 完整读取：value 已返回给调用方，因此 validation 时只有 value 完全一致才有效。
    Value {
        value: DelayedFieldValue,
    },
    // 受限读取：满足 DeltaHistory 的一段值都会产生相同结果，因此都可视为有效。
    // 调用方只拿到了 `try_add_delta` 操作的布尔结果，validation 必须保证这些操作仍返回相同
    // 结果。运行中的 inner_aggregator_value 仅用于内部记账和结果计算，不作为 read validation
    // 的相等性条件。只有 aggregator 可以处于 HistoryBounded 状态。
    HistoryBounded {
        restriction: DeltaHistory,
        max_value: u128,
        inner_aggregator_value: u128,
    },
}

impl DelayedFieldRead {
    fn get_kind(&self) -> DelayedFieldReadKind {
        use DelayedFieldRead::*;
        match self {
            Value { .. } => DelayedFieldReadKind::Value,
            HistoryBounded { .. } => DelayedFieldReadKind::HistoryBounded,
        }
    }

    /// 如果该 read 包含请求层级所需的信息则返回它，否则返回 None。
    pub(crate) fn filter_by_kind(
        &self,
        min_kind: DelayedFieldReadKind,
    ) -> Option<DelayedFieldRead> {
        let self_kind = self.get_kind();
        // 遵守信息层级顺序：HistoryBounded < Value。
        if self_kind >= min_kind {
            Some(self.clone())
        } else {
            None
        }
    }

    // 便捷比较方法：同一 delayed field 可用不同模式读取。若 self 信息层级不低于 other，且
    // 与 other 一致，则返回 Contains。
    fn contains(&self, other: &DelayedFieldRead) -> DataReadComparison {
        use DelayedFieldRead::*;
        match (&self, other) {
            (Value { value: v1, .. }, Value { value: v2, .. }) => {
                if v1 == v2 {
                    DataReadComparison::Contains
                } else {
                    DataReadComparison::Inconsistent
                }
            },
            (
                HistoryBounded {
                    restriction: h1,
                    inner_aggregator_value: v1,
                    max_value: m1,
                },
                HistoryBounded {
                    restriction: h2,
                    inner_aggregator_value: v2,
                    max_value: m2,
                },
            ) => {
                if v1 == v2 && m1 == m2 && h1.stricter_than(h2) {
                    DataReadComparison::Contains
                } else {
                    DataReadComparison::Inconsistent
                }
            },
            (HistoryBounded { .. }, Value { .. }) => DataReadComparison::Insufficient,
            (
                Value { value: v1 },
                HistoryBounded {
                    restriction: h2,
                    max_value: m2,
                    ..
                },
            ) => {
                if let Ok(v1) = v1.clone().into_aggregator_value() {
                    if h2.validate_against_base_value(v1, *m2).is_ok() {
                        DataReadComparison::Contains
                    } else {
                        DataReadComparison::Inconsistent
                    }
                } else {
                    DataReadComparison::Inconsistent
                }
            },
        }
    }
}

/// 表示一次模块读取，来源可能是跨 block 复用的 global module cache，也可能是 block executor
/// 用于保存已提交/新加载模块的 per-block cache。
///
/// 交易读取模块时必须先查询这里的读集，确保同一交易内如果已经读过模块 A，后续仍读到同一个 A。
enum ModuleRead<DC, VC, S> {
    /// 从 global module cache 读取。该 cache 中的模块对应 storage 版本，但 validation 需要
    /// 额外确认它们未被当前 block 的模块发布覆盖。
    GlobalCache(Arc<ModuleCode<DC, VC, S>>),
    /// 从 per-block cache 读取。该 cache 保存指定交易提交的模块，以及从 storage 新加载但尚未
    /// 移入 global module cache 的模块。
    PerBlockCache(Option<(Arc<ModuleCode<DC, VC, S>>, Option<TxnIndex>)>),
}

/// [CapturedReads] 作为交易级 cache 时的读取结果。
#[derive(Debug, Eq, PartialEq)]
pub enum CacheRead<T> {
    Hit(T),
    Miss,
}

/// 作为一次交易执行的读集，提供捕获读取、基于已捕获读取解析新读取、以及 validation 的 API。
///
/// 所有读取都必须先尝试从 CapturedReads 解析；如果无法解析，再从 MVHashMap/storage 取得真实
/// 结果并捕获。该约束保证 `capture_read` 不会收到一个已能由现有捕获项推出的 read，例如已经
/// 捕获 SizeAndMetadata 后又捕获 Size、Metadata 或 exists。
pub(crate) struct CapturedReads<T: Transaction, K, DC, VC, S> {
    data_reads: HashMap<T::Key, DataRead<T::Value>>,
    group_reads: HashMap<T::Key, GroupRead<T>>,
    delayed_field_reads: HashMap<DelayedFieldID, DelayedFieldRead>,
    // 始终捕获，但只在 BlockSTMv2 流程中用于 aggregator v1 validation。
    aggregator_v1_reads: HashSet<T::Key>,

    module_reads: hashbrown::HashMap<K, ModuleRead<DC, VC, S>>,

    /// 如果出现推测失败（例如 delta application failure 或观察到不一致），交易输出已经无效，
    /// 必须丢弃并重新执行。这里保留两个全局标志：一个用于 delayed fields 相关推测失败，另一个
    /// 用于其他推测失败，因为 delayed fields 在 commit-time validation，处理路径不同。
    delayed_field_speculative_failure: bool,
    non_delayed_field_speculative_failure: bool,
    /// 当 CapturedReads 的使用不变量被破坏时置位。该状态会触发告警并回退到顺序执行。
    incorrect_use: bool,

    data_read_comparator: DataReadComparator,
}

impl<T: Transaction, K, DC, VC, S> Default for CapturedReads<T, K, DC, VC, S> {
    fn default() -> Self {
        Self::new(None)
    }
}

impl<T: Transaction, K, DC, VC, S> CapturedReads<T, K, DC, VC, S> {
    pub(crate) fn new(blockstm_v2_incarnation: Option<Incarnation>) -> Self {
        Self {
            data_reads: HashMap::new(),
            group_reads: HashMap::new(),
            delayed_field_reads: HashMap::new(),
            aggregator_v1_reads: HashSet::new(),
            module_reads: hashbrown::HashMap::new(),
            delayed_field_speculative_failure: false,
            non_delayed_field_speculative_failure: false,
            incorrect_use: false,
            data_read_comparator: DataReadComparator::new(blockstm_v2_incarnation),
        }
    }
}

#[derive(Debug)]
enum UpdateResult {
    Inserted,
    Updated,
    IncorrectUse(String),
    // 不一致会进入 VMError，虽然不应被提交，这里仍不携带 read-specific 错误信息。
    Inconsistency,
}

impl<T, K, DC, VC, S> CapturedReads<T, K, DC, VC, S>
where
    T: Transaction,
    K: Hash + Eq + Ord + Clone,
    VC: Deref<Target = Arc<DC>>,
    S: WithSize,
{
    pub(crate) fn blockstm_v2_incarnation(&self) -> Option<Incarnation> {
        self.data_read_comparator.blockstm_v2_incarnation
    }

    // 返回包含 delayed field 的已捕获 data reads，用于后续 value/id exchange。
    pub(crate) fn get_read_values_with_delayed_fields<SV: TStateView<Key = T::Key>>(
        &self,
        view: &LatestView<T, SV>,
        delayed_write_set_ids: &HashSet<DelayedFieldID>,
        skip: &HashSet<T::Key>,
    ) -> Result<BTreeMap<T::Key, (StateValueMetadata, u64, TriompheArc<MoveTypeLayout>)>, PanicError>
    {
        self.data_reads
            .iter()
            .filter_map(|(key, data_read)| {
                if skip.contains(key) {
                    return None;
                }

                if let DataRead::Versioned(_version, value, Some(layout)) = data_read {
                    view.filter_value_for_exchange(value, layout, delayed_write_set_ids, key)
                } else {
                    None
                }
            })
            .collect()
    }

    // 返回包含 delayed field 的已捕获 group reads。
    pub(crate) fn get_group_read_values_with_delayed_fields<'a>(
        &'a self,
        skip: &'a HashSet<T::Key>,
    ) -> impl Iterator<Item = (&'a T::Key, &'a GroupRead<T>)> {
        self.group_reads.iter().filter(|(key, group_read)| {
            !skip.contains(key)
                && group_read
                    .inner_reads
                    .iter()
                    .any(|(_, data_read)| matches!(data_read, DataRead::Versioned(_, _, Some(_))))
        })
    }

    // 给定某个 key 的 HashMap entry，合并新的 DataRead。该过程会检查一致性，并确保最终记录
    // 信息量最高的 read。
    //
    // 必须遵守的调用模式：如果现有 entry 已包含足够信息可以推出本次 read，调用方就不应调用
    // update_entry；也就是说，调用到这里时已经确定确实需要缓存该 read。
    fn update_entry<Q, V: TransactionWrite + PartialEq>(
        entry: Entry<Q, DataRead<V>>,
        read: DataRead<V>,
        data_read_comparator: &DataReadComparator,
    ) -> UpdateResult {
        match entry {
            Vacant(e) => {
                e.insert(read);
                UpdateResult::Inserted
            },
            Occupied(mut e) => {
                let existing_read = e.get_mut();

                if existing_read.merge_metadata_and_size(&read) {
                    // 先尝试合并 metadata 和 size 信息。
                    return UpdateResult::Updated;
                }

                if read.get_kind() == existing_read.get_kind() {
                    // 同层级重复捕获属于使用错误，优先级高于不一致判断。
                    return UpdateResult::IncorrectUse(format!(
                        "Read {:?} must be resolved from a stored read {:?} of same kind",
                        read, existing_read
                    ));
                }

                // 其他情况下，新 read 必须包含更多信息。
                match data_read_comparator.compare_data_reads(&read, existing_read) {
                    DataReadComparison::Contains => {
                        *existing_read = read;
                        UpdateResult::Updated
                    },
                    DataReadComparison::Inconsistent => UpdateResult::Inconsistency,
                    DataReadComparison::Insufficient => UpdateResult::IncorrectUse(format!(
                        "Read {:?} must be resolved from stored read {:?} of higher kind",
                        read, existing_read
                    )),
                }
            },
        }
    }

    pub(crate) fn capture_group_size(
        &mut self,
        group_key: T::Key,
        group_size: ResourceGroupSize,
    ) -> anyhow::Result<()> {
        let group = self.group_reads.entry(group_key).or_default();

        if let Some(recorded_size) = group.collected_size {
            if recorded_size != group_size {
                bail!("Inconsistent recorded group size");
            }
        }

        group.collected_size = Some(group_size);
        Ok(())
    }

    pub(crate) fn group_size(&self, group_key: &T::Key) -> Option<ResourceGroupSize> {
        self.group_reads
            .get(group_key)
            .and_then(|group| group.collected_size)
    }

    // 注意：capture_group_read 会把不一致转换为 PartialVMError；下面的 capture_data_read 则返回
    // Ok(ReadResult::HaltSpeculativeExecution)，再由 view.rs 映射。TODO: 统一接口/处理方式。
    pub(crate) fn capture_group_read(
        &mut self,
        group_key: T::Key,
        tag: T::Tag,
        data_read: DataRead<T::Value>,
        target_kind: &ReadKind,
    ) -> PartialVMResult<GroupReadResult> {
        let data_read = data_read.convert_to(target_kind).ok_or_else(|| {
            // read 无法转换到目标层级。并发推测不会导致这种情况，因此返回 PanicError，并设置
            // incorrect_use 标志供 fallback/告警使用。
            self.incorrect_use = true;
            code_invariant_error("Couldn't convert a value from versioned group map")
        })?;

        match self.capture_read(group_key, Some(tag), data_read.clone()) {
            Ok(_) => Ok(GroupReadResult::from_data_read(data_read)),
            Err(PanicOr::CodeInvariantError(e)) => Err(code_invariant_error(e).into()),
            Err(PanicOr::Or(_)) => Err(PartialVMError::new(
                StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR,
            )
            .with_message(
                "Inconsistency in group data reads (must be due to speculation)".to_string(),
            )),
        }
    }

    pub(crate) fn capture_aggregator_v1_read(&mut self, key: T::Key) {
        self.aggregator_v1_reads.insert(key);
    }

    pub(crate) fn capture_data_read(
        &mut self,
        group_key: T::Key,
        data_read: DataRead<T::Value>,
        target_kind: &ReadKind,
    ) -> PartialVMResult<ReadResult> {
        let data_read = data_read.convert_to(target_kind).ok_or_else(|| {
            // read 无法转换到目标层级。并发推测不会导致这种情况，因此返回 PanicError，并设置
            // incorrect_use 标志供 fallback/告警使用。
            self.incorrect_use = true;
            code_invariant_error("Couldn't convert a value from versioned data map")
        })?;

        match self.capture_read(group_key, None, data_read.clone()) {
            Ok(_) => Ok(ReadResult::from_data_read(data_read)),
            Err(PanicOr::CodeInvariantError(e)) => Err(code_invariant_error(e).into()),
            Err(PanicOr::Or(())) => Ok(ReadResult::HaltSpeculativeExecution(
                "Inconsistency in data reads (must be due to speculation)".to_string(),
            )),
        }
    }

    // PanicOr<()> 中的 () 表示 delayed_field_speculative_failure，并会转换为
    // HaltSpeculativeExecution（针对 ReadResult 或 GroupReadResult）。使用错误则通过设置
    // incorrect_use 并返回 PanicError 处理。
    fn capture_read(
        &mut self,
        state_key: T::Key,
        maybe_tag: Option<T::Tag>,
        read: DataRead<T::Value>,
    ) -> Result<(), PanicOr<()>> {
        let ret = match maybe_tag {
            Some(tag) => {
                let group = self.group_reads.entry(state_key).or_default();
                Self::update_entry(
                    group.inner_reads.entry(tag),
                    read,
                    &self.data_read_comparator,
                )
            },
            None => Self::update_entry(
                self.data_reads.entry(state_key),
                read,
                &self.data_read_comparator,
            ),
        };

        match ret {
            UpdateResult::IncorrectUse(m) => {
                self.incorrect_use = true;
                Err(code_invariant_error(m).into())
            },
            UpdateResult::Inconsistency => {
                self.non_delayed_field_speculative_failure = true;
                Err(PanicOr::Or(()))
            },
            UpdateResult::Inserted | UpdateResult::Updated => Ok(()),
        }
    }

    // 提供 maybe_tag 时检查 group read；否则检查普通 data read。
    pub(crate) fn get_by_kind(
        &self,
        state_key: &T::Key,
        maybe_tag: Option<&T::Tag>,
        kind: ReadKind,
    ) -> Option<DataRead<T::Value>> {
        assert!(
            kind != ReadKind::Metadata || maybe_tag.is_none(),
            "May not request metadata of a group member"
        );

        match maybe_tag {
            Some(tag) => self
                .group_reads
                .get(state_key)
                .and_then(|group| group.inner_reads.get(tag).and_then(|r| r.convert_to(&kind))),
            None => self
                .data_reads
                .get(state_key)
                .and_then(|r| r.convert_to(&kind)),
        }
    }

    pub(crate) fn capture_delayed_field_read(
        &mut self,
        id: DelayedFieldID,
        update: bool,
        read: DelayedFieldRead,
    ) -> Result<(), PanicOr<DelayedFieldsSpeculativeError>> {
        let result = match self.delayed_field_reads.entry(id) {
            Vacant(e) => {
                e.insert(read);
                UpdateResult::Inserted
            },
            Occupied(mut e) => {
                let existing_read = e.get_mut();
                let read_kind = read.get_kind();
                let existing_kind = existing_read.get_kind();
                if read_kind < existing_kind || (!update && read_kind == existing_kind) {
                    UpdateResult::IncorrectUse(format!(
                        "Incorrect use capture_delayed_field_read, read {:?}, existing {:?}",
                        read, existing_read
                    ))
                } else {
                    match read.contains(existing_read) {
                        DataReadComparison::Contains => {
                            *existing_read = read;
                            UpdateResult::Updated
                        },
                        // 立即在下面转换为 delayed field 推测失败。
                        DataReadComparison::Inconsistent => UpdateResult::Inconsistency,
                        DataReadComparison::Insufficient => UpdateResult::IncorrectUse(format!(
                            "Incorrect use capture_delayed_field_read, {:?} insufficient for {:?}",
                            read, existing_read
                        )),
                    }
                }
            },
        };

        match result {
            UpdateResult::IncorrectUse(m) => {
                self.incorrect_use = true;
                Err(code_invariant_error(m).into())
            },
            UpdateResult::Inconsistency => {
                // 记录 delayed field 推测失败，提交期 validation 会据此让交易重执行。
                self.delayed_field_speculative_failure = true;
                Err(PanicOr::Or(DelayedFieldsSpeculativeError::InconsistentRead))
            },
            UpdateResult::Updated | UpdateResult::Inserted => Ok(()),
        }
    }

    pub(crate) fn capture_delayed_field_read_error<E: std::fmt::Debug>(&mut self, e: &PanicOr<E>) {
        match e {
            PanicOr::CodeInvariantError(_) => self.incorrect_use = true,
            PanicOr::Or(_) => self.delayed_field_speculative_failure = true,
        };
    }

    pub(crate) fn get_delayed_field_by_kind(
        &self,
        id: &DelayedFieldID,
        min_kind: DelayedFieldReadKind,
    ) -> Option<DelayedFieldRead> {
        self.delayed_field_reads
            .get(id)
            .and_then(|r| r.filter_by_kind(min_kind))
    }

    pub(crate) fn is_incorrect_use(&self) -> bool {
        self.incorrect_use
    }

    fn validate_data_reads_impl<'a>(
        &'a self,
        iter: impl Iterator<Item = (&'a T::Key, &'a DataRead<T::Value>)>,
        data_map: &VersionedData<T::Key, T::Value>,
        idx_to_validate: TxnIndex,
    ) -> bool {
        use MVDataError::*;
        use MVDataOutput::*;
        for (key, read) in iter {
            // 即使在 BlockSTMv2 中也使用 fetch_data_no_record，因为 validation 不应新增读集。
            if !match data_map.fetch_data_no_record(key, idx_to_validate) {
                Ok(Versioned(version, value)) => {
                    matches!(
                        self.data_read_comparator.compare_data_reads(
                            &DataRead::from_value_with_layout(version, value),
                            read
                        ),
                        DataReadComparison::Contains
                    )
                },
                Ok(Resolved(value)) => matches!(
                    self.data_read_comparator
                        .compare_data_reads(&DataRead::Resolved(value), read),
                    DataReadComparison::Contains
                ),
                // 依赖意味着 validation 失败。如果原始读取观察到 unresolved delta，它会在多版本
                // 数据结构中设置 aggregator base value、完成解析，并记录 resolved value。
                Err(Dependency(_))
                | Err(Unresolved(_))
                | Err(DeltaApplicationFailure)
                | Err(Uninitialized) => false,
            } {
                return false;
            }
        }
        true
    }

    pub(crate) fn validate_data_reads(
        &self,
        data_map: &VersionedData<T::Key, T::Value>,
        idx_to_validate: TxnIndex,
    ) -> bool {
        if self.non_delayed_field_speculative_failure {
            return false;
        }

        // 包含 AggregatorV1 reads，以保持 BlockSTMv1 行为不变。
        self.validate_data_reads_impl(self.data_reads.iter(), data_map, idx_to_validate)
    }

    // 该方法只用于 BlockSTMv2。BlockSTMv1 会把 aggregator v1 reads 作为普通 data reads 的
    // 一部分进行 validation。
    pub(crate) fn validate_aggregator_v1_reads(
        &self,
        data_map: &VersionedData<T::Key, T::Value>,
        aggregator_write_keys: impl Iterator<Item = T::Key>,
        idx_to_validate: TxnIndex,
    ) -> Result<bool, PanicError> {
        // 系统中的 aggregator v1 实例很少，且已是被 DelayedFields 取代的 legacy 机制，因此
        // 下面构造临时 Vec 的效率不是重点。
        let mut aggregator_v1_iterable = Vec::with_capacity(self.aggregator_v1_reads.len());
        for k in &self.aggregator_v1_reads {
            match self.data_reads.get(k) {
                Some(data_read) => aggregator_v1_iterable.push((k, data_read)),
                None => {
                    return Err(code_invariant_error(format!(
                        "Aggregator v1 read {:?} not found among captured data reads",
                        k
                    )));
                },
            }
        }

        let ret = self.validate_data_reads_impl(
            aggregator_v1_iterable.into_iter(),
            data_map,
            idx_to_validate,
        );

        if ret {
            // 额外不变量检查：aggregator write key 对应的 AggregatorV1 reads 必须被捕获。这可防止
            // aggregator v1 state value 通过错误接口（例如 resource API）被读取。
            for key in aggregator_write_keys {
                if self.data_reads.contains_key(&key) && !self.aggregator_v1_reads.contains(&key) {
                    // 这里不假设 read-before-write；只要发生过读取，就必须同时作为 aggregator_v1
                    // read 被捕获。
                    return Err(code_invariant_error(format!(
                        "Captured read at aggregator key {:?} not found among AggregatorV1 reads",
                        key
                    )));
                }
            }
        }

        Ok(ret)
    }

    /// 记录一次来自跨 block global cache 的模块读取。
    pub(crate) fn capture_global_cache_read(&mut self, key: K, read: Arc<ModuleCode<DC, VC, S>>) {
        self.module_reads.insert(key, ModuleRead::GlobalCache(read));
    }

    /// 记录一次来自 per-block cache 的模块读取。
    pub(crate) fn capture_per_block_cache_read(
        &mut self,
        key: K,
        read: Option<(Arc<ModuleCode<DC, VC, S>>, Option<TxnIndex>)>,
    ) {
        self.module_reads
            .insert(key, ModuleRead::PerBlockCache(read));
    }

    /// 如果该模块已经在当前交易中读过，则返回捕获的读取结果。
    pub(crate) fn get_module_read<Q>(
        &self,
        key: &Q,
    ) -> CacheRead<Option<(Arc<ModuleCode<DC, VC, S>>, Option<TxnIndex>)>>
    where
        Q: Hash + Equivalent<K>,
    {
        match self.module_reads.get(key) {
            Some(ModuleRead::PerBlockCache(read)) => CacheRead::Hit(read.clone()),
            Some(ModuleRead::GlobalCache(read)) => {
                // 全局 cache 中的模块对应 storage 版本，因此返回 None 作为交易版本。
                CacheRead::Hit(Some((read.clone(), None)))
            },
            None => CacheRead::Miss,
        }
    }

    /// 对每个捕获到的模块读取，检查当前读取是否仍与执行时一致：
    /// 1. 来自 global module cache 的条目没有被当前 block 覆盖。
    /// 2. 执行时不在 per-block cache 中的条目现在仍不存在。
    /// 3. 执行时在 per-block cache 中的条目仍具有相同 commit index。
    ///
    /// BlockSTMv1 会传入 None，此时校验全部 module reads。BlockSTMv2 会提供已更新模块 key 集合，
    /// validation 只需检查它与 captured module reads 的交集。
    pub(crate) fn validate_module_reads(
        &self,
        global_module_cache: &GlobalModuleCache<K, DC, VC, S>,
        per_block_module_cache: &SyncModuleCache<K, DC, VC, S, Option<TxnIndex>>,
        maybe_updated_module_keys: Option<&BTreeSet<K>>,
    ) -> bool {
        if self.non_delayed_field_speculative_failure {
            return false;
        }

        let validate = |key: &K, read: &ModuleRead<DC, VC, S>| match read {
            ModuleRead::GlobalCache(_) => global_module_cache.contains_not_overridden(key),
            ModuleRead::PerBlockCache(previous) => {
                let current_version = per_block_module_cache.get_module_version(key);
                let previous_version = previous.as_ref().map(|(_, version)| *version);
                current_version == previous_version
            },
        };

        match maybe_updated_module_keys {
            Some(updated_module_keys) if updated_module_keys.len() <= self.module_reads.len() => {
                // updated_module_keys 更小时，遍历它并在 module_reads 中查找。
                updated_module_keys
                    .iter()
                    .filter(|&k| self.module_reads.contains_key(k))
                    .all(|key| validate(key, self.module_reads.get(key).unwrap()))
            },
            Some(updated_module_keys) => {
                // module_reads 更小时，遍历 module_reads 并用 updated_module_keys 过滤。
                self.module_reads
                    .iter()
                    .filter(|(k, _)| updated_module_keys.contains(k))
                    .all(|(key, read)| validate(key, read))
            },
            None => self
                .module_reads
                .iter()
                .all(|(key, read)| validate(key, read)),
        }
    }

    pub(crate) fn validate_group_reads(
        &self,
        group_map: &VersionedGroupData<T::Key, T::Tag, T::Value>,
        idx_to_validate: TxnIndex,
    ) -> bool {
        use MVGroupError::*;

        if self.non_delayed_field_speculative_failure {
            return false;
        }

        self.group_reads.iter().all(|(key, group)| {
            let mut ret = true;
            if let Some(size) = group.collected_size {
                ret &= group_map.validate_group_size(key, idx_to_validate, size);
            }

            ret && group.inner_reads.iter().all(|(tag, r)| {
                match group_map.fetch_tagged_data_no_record(key, tag, idx_to_validate) {
                    Ok((version, v)) => {
                        matches!(
                            self.data_read_comparator.compare_data_reads(
                                &DataRead::from_value_with_layout(version, v),
                                r,
                            ),
                            DataReadComparison::Contains
                        )
                    },
                    Err(TagNotFound) => {
                        let sentinel_deletion =
                            TriompheArc::<T::Value>::new(TransactionWrite::from_state_value(None));
                        assert!(sentinel_deletion.is_deletion());
                        matches!(
                            self.data_read_comparator.compare_data_reads(
                                &DataRead::Versioned(Err(StorageVersion), sentinel_deletion, None),
                                r,
                            ),
                            DataReadComparison::Contains
                        )
                    },
                    Err(Dependency(_)) => false,
                    Err(Uninitialized) => {
                        unreachable!("May not be uninitialized if captured for validation");
                    },
                }
            })
        })
    }

    // 该 validation 必须在 commit time 调用，因为内部会用 read_latest_predicted_value 读取当前
    // 预测值。
    pub(crate) fn validate_delayed_field_reads(
        &self,
        delayed_fields: &dyn TVersionedDelayedFieldView<DelayedFieldID>,
        idx_to_validate: TxnIndex,
    ) -> Result<bool, PanicError> {
        if self.delayed_field_speculative_failure {
            return Ok(false);
        }

        use MVDelayedFieldsError::*;
        for (id, read_value) in &self.delayed_field_reads {
            match delayed_fields.read_latest_predicted_value(
                id,
                idx_to_validate,
                ReadPosition::BeforeCurrentTxn,
            ) {
                Ok(current_value) => match read_value {
                    DelayedFieldRead::Value { value, .. } => {
                        if value != &current_value {
                            return Ok(false);
                        }
                    },
                    DelayedFieldRead::HistoryBounded {
                        restriction,
                        max_value,
                        ..
                    } => match restriction.validate_against_base_value(
                        current_value.into_aggregator_value()?,
                        *max_value,
                    ) {
                        Ok(_) => {},
                        Err(_) => {
                            return Ok(false);
                        },
                    },
                },
                Err(NotFound) | Err(Dependency(_)) | Err(DeltaApplicationFailure) => {
                    return Ok(false);
                },
            }
        }
        Ok(true)
    }

    pub(crate) fn mark_failure(&mut self, delayed_field_failure: bool) {
        if delayed_field_failure {
            self.delayed_field_speculative_failure = true;
        } else {
            self.non_delayed_field_speculative_failure = true;
        }
    }

    pub(crate) fn mark_incorrect_use(&mut self) {
        self.incorrect_use = true;
    }
}

impl<T, K, DC, VC, S> CapturedReads<T, K, DC, VC, S>
where
    T: Transaction,
    K: Hash + Eq + Ord + Clone + WithAddress + WithName,
    VC: Deref<Target = Arc<DC>>,
{
    pub(crate) fn get_read_summary(&self) -> HashSet<InputOutputKey<T::Key, T::Tag>> {
        let mut ret = HashSet::new();
        for (key, read) in &self.data_reads {
            if let DataRead::Versioned(_, _, _) = read {
                ret.insert(InputOutputKey::Resource(key.clone()));
            }
        }

        for (key, group_reads) in &self.group_reads {
            for (tag, read) in &group_reads.inner_reads {
                if let DataRead::Versioned(_, _, _) = read {
                    ret.insert(InputOutputKey::Group(key.clone(), tag.clone()));
                }
            }
        }

        // TODO(loader_v2): 测试 summary 是否保持一致。
        for key in self.module_reads.keys() {
            let key = T::Key::from_address_and_module_name(key.address(), key.name());
            ret.insert(InputOutputKey::Resource(key));
        }

        for (key, read) in &self.delayed_field_reads {
            if let DelayedFieldRead::Value { .. } = read {
                ret.insert(InputOutputKey::DelayedField(*key));
            }
        }

        ret
    }
}

#[derive(Derivative)]
#[derivative(Default(bound = "", new = "true"))]
pub(crate) struct UnsyncReadSet<T: Transaction, K> {
    pub(crate) resource_reads: HashSet<T::Key>,
    pub(crate) group_reads: HashMap<T::Key, HashSet<T::Tag>>,
    pub(crate) delayed_field_reads: HashSet<DelayedFieldID>,
    module_reads: HashSet<K>,
    pub(crate) incorrect_use: bool,
}

impl<T, K> UnsyncReadSet<T, K>
where
    T: Transaction,
    K: Hash + Eq + Ord + Clone + WithAddress + WithName,
{
    /// 捕获顺序执行路径中的模块读取。
    pub(crate) fn capture_module_read(&mut self, key: K) {
        self.module_reads.insert(key);
    }

    pub(crate) fn get_read_summary(&self) -> HashSet<InputOutputKey<T::Key, T::Tag>> {
        let mut ret = HashSet::new();
        for key in &self.resource_reads {
            ret.insert(InputOutputKey::Resource(key.clone()));
        }

        for (key, group_reads) in &self.group_reads {
            for tag in group_reads {
                ret.insert(InputOutputKey::Group(key.clone(), tag.clone()));
            }
        }

        for key in &self.module_reads {
            let key = T::Key::from_address_and_module_name(key.address(), key.name());
            ret.insert(InputOutputKey::Resource(key));
        }

        for key in &self.delayed_field_reads {
            ret.insert(InputOutputKey::DelayedField(*key));
        }

        ret
    }
}

/// 从已捕获读集快照中取模块的 module storage view。
///
/// trace replay 使用它保证模块解析来自执行时状态，而不是当前 cache 状态；当前 cache 可能已经被
/// 后续交易更新。它避免了这样的竞争：交易 A 在 T1 使用 code state S1 执行并提交，交易 B 随后
/// 发布新模块形成 code state S2，最后 A 的 post-commit replay 在 T3 运行。如果没有该快照 view，
/// replay 会错误地看到 S2，而不是 A 执行时实际使用的 S1。
pub(crate) struct SnapshotModuleView<'a> {
    /// 指向 captured reads 中执行时模块快照的引用。
    captured_module_reads:
        &'a hashbrown::HashMap<ModuleId, ModuleRead<CompiledModule, Module, AptosModuleExtension>>,
    /// 用于访问 VM 配置和共享状态的 runtime environment。
    runtime_environment: &'a RuntimeEnvironment,
}

impl<'a> SnapshotModuleView<'a> {
    pub(crate) fn new<T: Transaction>(
        captured_reads: &'a CapturedReads<
            T,
            ModuleId,
            CompiledModule,
            Module,
            AptosModuleExtension,
        >,
        runtime_environment: &'a RuntimeEnvironment,
    ) -> Self {
        Self {
            captured_module_reads: &captured_reads.module_reads,
            runtime_environment,
        }
    }

    fn get_module_read(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<&ModuleRead<CompiledModule, Module, AptosModuleExtension>> {
        self.captured_module_reads
            .get(&(address, module_name))
            .ok_or_else(|| {
                // 模块必须已经在执行阶段进入读集，否则 replay 无法证明使用的是执行时状态。
                PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                    .with_message(format!(
                        "Module {}::{} does not exist in read-set snapshot",
                        address.to_hex_literal(),
                        module_name,
                    ))
                    .finish(Location::Undefined)
            })
    }
}

impl WithRuntimeEnvironment for SnapshotModuleView<'_> {
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        self.runtime_environment
    }
}

// 空实现：snapshot view 不需要 layout cache。
impl NoOpLayoutCache for SnapshotModuleView<'_> {}

impl ModuleStorage for SnapshotModuleView<'_> {
    fn unmetered_check_module_exists(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<bool> {
        match self.get_module_read(address, module_name)? {
            ModuleRead::GlobalCache(_) => Ok(true),
            ModuleRead::PerBlockCache(code) => Ok(code.is_some()),
        }
    }

    fn unmetered_get_module_bytes(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<Bytes>> {
        match self.get_module_read(address, module_name)? {
            ModuleRead::GlobalCache(code) => Ok(Some(code.extension().bytes().clone())),
            ModuleRead::PerBlockCache(code) => {
                Ok(code.as_ref().map(|(c, _)| c.extension().bytes().clone()))
            },
        }
    }

    fn unmetered_get_module_hash_and_size(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<([u8; 32], usize)>> {
        match self.get_module_read(address, module_name)? {
            ModuleRead::GlobalCache(code) => Ok(Some((
                *code.extension().hash(),
                code.extension().size_in_bytes(),
            ))),
            ModuleRead::PerBlockCache(code) => Ok(code
                .as_ref()
                .map(|(c, _)| (*c.extension().hash(), c.extension().size_in_bytes()))),
        }
    }

    fn unmetered_get_module_size(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<usize>> {
        match self.get_module_read(address, module_name)? {
            ModuleRead::GlobalCache(code) => Ok(Some(code.extension().bytes().len())),
            ModuleRead::PerBlockCache(code) => {
                Ok(code.as_ref().map(|(c, _)| c.extension().bytes().len()))
            },
        }
    }

    fn unmetered_get_deserialized_module(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<Arc<CompiledModule>>> {
        match self.get_module_read(address, module_name)? {
            ModuleRead::GlobalCache(code) => Ok(Some(code.code().deserialized().clone())),
            ModuleRead::PerBlockCache(code) => {
                Ok(code.as_ref().map(|(c, _)| c.code().deserialized().clone()))
            },
        }
    }

    fn unmetered_get_eagerly_verified_module(
        &self,
        _address: &AccountAddress,
        _module_name: &IdentStr,
    ) -> VMResult<Option<Arc<Module>>> {
        // Snapshot module view 只在 lazily verified 路径使用，不需要支持 eagerly verified 加载。
        Err(
            PartialVMError::new_invariant_violation("Eager verification is not supported")
                .finish(Location::Undefined),
        )
    }

    fn unmetered_get_lazily_verified_module(
        &self,
        module_id: &ModuleId,
    ) -> VMResult<Option<Arc<Module>>> {
        let code = match self.get_module_read(module_id.address(), module_id.name())? {
            ModuleRead::GlobalCache(code) => Some(code.code()),
            ModuleRead::PerBlockCache(code) => code.as_ref().map(|(c, _)| c.code()),
        };
        match code {
            None => Ok(None),
            Some(code) => {
                if code.is_verified() {
                    Ok(Some(code.verified().clone()))
                } else {
                    // 正常不会发生：读集会记录执行时的 verification 结果。
                    Err(PartialVMError::new_invariant_violation(format!(
                        "Verified module {}::{} does not exist in read-set",
                        module_id.address(),
                        module_id.name()
                    ))
                    .finish(Location::Undefined))
                }
            },
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::{
        code_cache_global::GlobalModuleCache,
        combinatorial_tests::{
            mock_executor::MockEvent,
            types::{raw_metadata, KeyType, ValueType},
        },
    };
    use aptos_mvhashmap::{types::StorageVersion, MVHashMap};
    use claims::{
        assert_err, assert_matches, assert_none, assert_ok, assert_ok_eq, assert_some_eq,
    };
    use move_vm_types::{
        code::{
            mock_deserialized_code, mock_verified_code, MockDeserializedCode, MockExtension,
            MockVerifiedCode, ModuleCache,
        },
        delayed_values::delayed_field_id::DelayedFieldID,
    };
    use test_case::test_case;

    // 用宏减少 CapturedReads 类型参数重复。
    // TODO(BlockSTMv2): 增加 BlockSTMv2 data read comparator 的测试。
    macro_rules! test_captured_reads {
        (update_entry, $entry:expr, $read:expr) => {
            CapturedReads::<
                TestTransactionType,
                u32,
                MockDeserializedCode,
                MockVerifiedCode,
                MockExtension,
            >::update_entry($entry, $read, &DataReadComparator::new(None))
        };
        (new) => {
            CapturedReads::<
                TestTransactionType,
                u32,
                MockDeserializedCode,
                MockVerifiedCode,
                MockExtension,
            >::new(None)
        };
    }

    #[test_case(false)]
    #[test_case(true)]
    fn test_metadata_size_merge_success(direction: bool) {
        let metadata = Some(raw_metadata(1));
        let size = Some(42u64);
        // 测试 Metadata + ResourceSize 合并为 MetadataAndResourceSize。
        let metadata_read = DataRead::Metadata::<ValueType>(metadata.clone());
        let size_read = DataRead::ResourceSize::<ValueType>(size);

        // 合并应成功。
        let ret = if direction {
            let mut ret = metadata_read.clone();
            assert!(ret.merge_metadata_and_size(&size_read));
            ret
        } else {
            let mut ret = size_read.clone();
            assert!(ret.merge_metadata_and_size(&metadata_read));
            ret
        };

        // 检查结果已经变为 MetadataAndResourceSize。
        if let DataRead::MetadataAndResourceSize(merged_metadata, merged_size) = ret {
            assert_eq!(merged_metadata, metadata);
            assert_eq!(merged_size, size);
        } else {
            panic!("Expected MetadataAndResourceSize after merge");
        }
    }

    #[test]
    fn merge_metadata_and_size() {
        // 构造测试数据。
        let metadata = Some(raw_metadata(1));
        let size = Some(42u64);
        let exists_value = true;

        // 场景 3：self 是 Metadata，但 other 不是 ResourceSize，合并应失败。
        let mut metadata_read = DataRead::Metadata::<ValueType>(metadata.clone());
        let mut size_read = DataRead::ResourceSize::<ValueType>(size);
        let mut exists_read = DataRead::Exists::<ValueType>(exists_value);
        let versioned_read = DataRead::Versioned::<ValueType>(
            Err(StorageVersion),
            TriompheArc::new(ValueType::with_len_and_metadata(
                1,
                StateValueMetadata::none(),
            )),
            None,
        );
        let mut metadata_and_size_read =
            DataRead::MetadataAndResourceSize::<ValueType>(metadata.clone(), size);

        // 合并应失败。
        assert!(!metadata_read.merge_metadata_and_size(&exists_read));
        assert!(!size_read.merge_metadata_and_size(&exists_read));
        assert!(!metadata_read.merge_metadata_and_size(&versioned_read));
        assert!(!size_read.merge_metadata_and_size(&versioned_read));
        assert!(!metadata_read.merge_metadata_and_size(&metadata_and_size_read));
        assert!(!size_read.merge_metadata_and_size(&metadata_and_size_read));

        // metadata_read 应保持不变。
        if let DataRead::Metadata(unchanged_metadata) = &metadata_read {
            assert_eq!(*unchanged_metadata, metadata);
        } else {
            panic!("Expected Metadata to remain unchanged");
        }
        // size_read 应保持不变。
        if let DataRead::ResourceSize(unchanged_size) = &size_read {
            assert_eq!(*unchanged_size, size);
        } else {
            panic!("Expected ResourceSize to remain unchanged");
        }

        // 合并应失败，exists_read 应保持不变。
        assert!(!exists_read.merge_metadata_and_size(&versioned_read));
        if let DataRead::Exists(unchanged_exists) = exists_read {
            assert_eq!(unchanged_exists, exists_value);
        } else {
            panic!("Expected Exists to remain unchanged");
        }

        assert!(!metadata_and_size_read.merge_metadata_and_size(&size_read));
        assert!(!metadata_and_size_read.merge_metadata_and_size(&metadata_read));
    }

    #[test]
    fn data_read_kind() {
        // 测试 get_kind 能为各类 data read 返回正确层级。
        assert_eq!(
            DataRead::Versioned(
                Err(StorageVersion),
                TriompheArc::new(ValueType::with_len_and_metadata(
                    1,
                    StateValueMetadata::none()
                )),
                None,
            )
            .get_kind(),
            ReadKind::Value
        );
        assert_eq!(
            DataRead::Resolved::<ValueType>(200).get_kind(),
            ReadKind::Value
        );
        assert_eq!(
            DataRead::Metadata::<ValueType>(Some(StateValueMetadata::none())).get_kind(),
            ReadKind::Metadata
        );
        assert_eq!(
            DataRead::Metadata::<ValueType>(None).get_kind(),
            ReadKind::Metadata
        );
        assert_eq!(
            DataRead::Exists::<ValueType>(true).get_kind(),
            ReadKind::Exists
        );
        assert_eq!(
            DataRead::Exists::<ValueType>(false).get_kind(),
            ReadKind::Exists
        );
    }

    macro_rules! assert_inconsistent_same_kind {
        ($x:expr, $y:expr) => {{
            let data_read_comparator = DataReadComparator::new(None);
            assert_ne!($x, $y);
            assert_ne!($y, $x);
            assert_matches!(
                data_read_comparator.compare_data_reads(&$x, &$y),
                DataReadComparison::Inconsistent
            );
            assert_matches!(
                data_read_comparator.compare_data_reads(&$y, &$x),
                DataReadComparison::Inconsistent
            );
        }};
    }

    macro_rules! assert_inconsistent_downcast {
        ($x:expr, $y:expr) => {{
            let data_read_comparator = DataReadComparator::new(None);
            assert_ne!($x, $y);
            assert_ne!($y, $x);
            assert_matches!(
                data_read_comparator.compare_data_reads(&$x, &$y),
                DataReadComparison::Inconsistent
            );
            assert_matches!(
                data_read_comparator.compare_data_reads(&$y, &$x),
                DataReadComparison::Insufficient
            );
        }};
    }

    macro_rules! assert_contains {
        ($x:expr, $y:expr) => {{
            let data_read_comparator = DataReadComparator::new(None);
            assert_some_eq!($x.convert_to(&$y.get_kind()), $y);
            assert_matches!(
                data_read_comparator.compare_data_reads(&$x, &$y),
                DataReadComparison::Contains
            );
        }};
    }

    macro_rules! assert_insufficient {
        ($x:expr, $y:expr) => {{
            let data_read_comparator = DataReadComparator::new(None);
            assert_none!($x.convert_to(&$y.get_kind()));
            assert_matches!(
                data_read_comparator.compare_data_reads(&$x, &$y),
                DataReadComparison::Insufficient
            );
        }};
    }

    #[test]
    fn as_contained_kind() {
        // legacy state value 没有 metadata。
        let versioned_legacy = DataRead::Versioned(
            Err(StorageVersion),
            TriompheArc::new(ValueType::with_len_and_metadata(
                1,
                StateValueMetadata::none(),
            )),
            None,
        );
        let versioned_deletion = DataRead::Versioned(
            Ok((5, 1)),
            TriompheArc::new(ValueType::with_len_and_metadata(
                0,
                StateValueMetadata::none(),
            )),
            None,
        );
        let versioned_with_metadata = DataRead::Versioned(
            Ok((7, 0)),
            TriompheArc::new(ValueType::with_len_and_metadata(2, raw_metadata(1))),
            None,
        );
        let resolved = DataRead::Resolved::<ValueType>(200);
        let deletion_metadata = DataRead::Metadata(None);
        let legacy_metadata = DataRead::Metadata(Some(StateValueMetadata::none()));
        let metadata = DataRead::Metadata(Some(raw_metadata(1)));
        let exists = DataRead::Exists(true);
        let not_exists = DataRead::Exists(false);

        // 测试包含关系和向低层级转换。
        assert_contains!(versioned_legacy, legacy_metadata);
        assert_contains!(resolved, legacy_metadata);
        assert_contains!(versioned_legacy, exists);
        assert_contains!(resolved, exists);
        assert_contains!(legacy_metadata, exists);
        // 对删除值做相同检查；Resolved 不可能表示 deletion。
        assert_contains!(versioned_deletion, deletion_metadata);
        assert_contains!(versioned_deletion, not_exists);
        assert_contains!(deletion_metadata, not_exists);
        // 使用真实 metadata 做相同检查。
        assert_contains!(versioned_with_metadata, metadata);
        assert_contains!(versioned_with_metadata, exists);
        assert_contains!(metadata, exists);

        // 测试向高层级转换时信息不足。
        assert_insufficient!(legacy_metadata, versioned_legacy);
        assert_insufficient!(deletion_metadata, versioned_legacy);
        assert_insufficient!(exists, versioned_legacy);
        assert_insufficient!(not_exists, versioned_legacy);
        assert_insufficient!(exists, legacy_metadata);
        assert_insufficient!(not_exists, legacy_metadata);

        // 测试同层级不一致。
        assert_inconsistent_same_kind!(exists, not_exists);
        assert_inconsistent_same_kind!(deletion_metadata, legacy_metadata);
        assert_inconsistent_same_kind!(deletion_metadata, metadata);
        assert_inconsistent_same_kind!(legacy_metadata, metadata);
        assert_inconsistent_same_kind!(versioned_legacy, versioned_with_metadata);
        assert_inconsistent_same_kind!(versioned_legacy, versioned_deletion);
        assert_inconsistent_same_kind!(versioned_legacy, resolved);
        assert_inconsistent_same_kind!(versioned_with_metadata, versioned_deletion);
        assert_inconsistent_same_kind!(versioned_with_metadata, resolved);
        assert_inconsistent_same_kind!(versioned_deletion, resolved);
        // 测试向低层级转换后的不一致。
        assert_inconsistent_downcast!(versioned_legacy, metadata);
        assert_inconsistent_downcast!(versioned_legacy, deletion_metadata);
        assert_inconsistent_downcast!(versioned_legacy, not_exists);
        assert_inconsistent_downcast!(resolved, deletion_metadata);
        assert_inconsistent_downcast!(resolved, metadata);
        assert_inconsistent_downcast!(resolved, not_exists);
        assert_inconsistent_downcast!(versioned_with_metadata, legacy_metadata);
        assert_inconsistent_downcast!(versioned_with_metadata, deletion_metadata);
        assert_inconsistent_downcast!(versioned_with_metadata, not_exists);
        assert_inconsistent_downcast!(versioned_deletion, legacy_metadata);
        assert_inconsistent_downcast!(versioned_deletion, metadata);
        assert_inconsistent_downcast!(versioned_deletion, exists);
        assert_inconsistent_downcast!(metadata, not_exists);
        assert_inconsistent_downcast!(legacy_metadata, not_exists);
        assert_inconsistent_downcast!(deletion_metadata, exists);

        // 测试比较时 V 的值会被忽略，只看 version。
        assert_eq!(
            versioned_legacy,
            DataRead::Versioned(
                Err(StorageVersion),
                TriompheArc::new(ValueType::with_len_and_metadata(
                    10,
                    StateValueMetadata::none()
                )),
                None,
            )
        );
    }

    #[derive(Clone, Debug)]
    struct TestTransactionType {}

    impl Transaction for TestTransactionType {
        type Event = MockEvent;
        type Key = KeyType<u32>;
        type Tag = u32;
        type Value = ValueType;

        fn user_txn_bytes_len(&self) -> usize {
            0
        }
    }

    macro_rules! assert_update_incorrect {
        ($m:expr, $x:expr, $y:expr) => {{
            let original = $m.get(&$x).cloned().unwrap();
            match test_captured_reads!(update_entry, $m.entry($x), $y.clone()) {
                UpdateResult::IncorrectUse(m) => {
                    assert!(m.contains("of same kind"));
                },
                _ => unreachable!("asserting incorrect use"),
            };
            assert_some_eq!($m.get(&$x), &original);
        }};
    }

    macro_rules! assert_update_insufficient {
        ($m:expr, $x:expr, $y:expr) => {{
            let original = $m.get(&$x).cloned().unwrap();
            match test_captured_reads!(update_entry, $m.entry($x), $y.clone()) {
                UpdateResult::IncorrectUse(m) => {
                    assert!(m.contains("of higher kind"));
                },
                _ => unreachable!("asserting insufficient case"),
            };
            assert_some_eq!($m.get(&$x), &original);
        }};
    }

    macro_rules! assert_update_inconsistent {
        ($m:expr, $x:expr, $y:expr) => {{
            let original = $m.get(&$x).cloned().unwrap();

            assert_matches!(
                test_captured_reads!(update_entry, $m.entry($x), $y.clone()),
                UpdateResult::Inconsistency
            );
            assert_some_eq!($m.get(&$x), &original);
        }};
    }

    macro_rules! assert_insert {
        ($m:expr, $x:expr, $y:expr) => {{
            assert_matches!(
                test_captured_reads!(update_entry, $m.entry($x), $y.clone()),
                UpdateResult::Inserted
            );
            assert_some_eq!($m.get(&$x), &$y);
        }};
    }

    macro_rules! assert_update {
        ($m:expr, $x:expr, $y:expr) => {{
            assert_matches!(
                test_captured_reads!(update_entry, $m.entry($x), $y.clone()),
                UpdateResult::Updated
            );
            assert_some_eq!($m.get(&$x), &$y);
        }};
    }

    #[test_case(false)]
    #[test_case(true)]
    fn test_update_entry_metadata_and_size(incorrect_metadata_or_size: bool) {
        let mut map: HashMap<u32, DataRead<ValueType>> = HashMap::new();
        assert_none!(map.get(&0));

        let metadata = DataRead::Metadata(Some(raw_metadata(1)));
        let size = DataRead::ResourceSize(Some(42));
        let metadata_and_size = DataRead::MetadataAndResourceSize(Some(raw_metadata(1)), Some(42));
        let exists = DataRead::Exists(true);
        let not_exists = DataRead::Exists(false);

        assert_insert!(map, 0, metadata);
        assert_matches!(
            test_captured_reads!(update_entry, map.entry(0), size.clone()),
            UpdateResult::Updated
        );
        assert_some_eq!(map.get(&0), &metadata_and_size);
        assert_update_insufficient!(map, 0, metadata);
        assert_update_insufficient!(map, 0, size);
        assert_update_incorrect!(map, 0, metadata_and_size);
        assert_update_insufficient!(map, 0, exists);

        let correct_versioned = DataRead::Versioned(
            Ok((7, 0)),
            TriompheArc::new(ValueType::with_len_and_metadata(42, raw_metadata(1))),
            None,
        );
        assert_update!(map, 0, correct_versioned);

        assert_insert!(map, 1, size);
        assert_matches!(
            test_captured_reads!(update_entry, map.entry(1), metadata.clone()),
            UpdateResult::Updated
        );
        assert_some_eq!(map.get(&1), &metadata_and_size);
        assert_update_insufficient!(map, 1, metadata);
        assert_update_insufficient!(map, 1, size);
        assert_update_incorrect!(map, 1, metadata_and_size);
        assert_update_insufficient!(map, 1, not_exists);

        let incorrect_versioned = DataRead::Versioned(
            Ok((7, 0)),
            TriompheArc::new(ValueType::with_len_and_metadata(
                if incorrect_metadata_or_size { 42 } else { 2 },
                if incorrect_metadata_or_size {
                    raw_metadata(2)
                } else {
                    raw_metadata(1)
                },
            )),
            None,
        );
        assert_update_inconsistent!(map, 1, incorrect_versioned);
    }

    #[test]
    fn test_update_entry() {
        // legacy state value 没有 metadata。
        let versioned_legacy = DataRead::Versioned(
            Err(StorageVersion),
            TriompheArc::new(ValueType::with_len_and_metadata(
                1,
                StateValueMetadata::none(),
            )),
            None,
        );
        let versioned_deletion = DataRead::Versioned(
            Ok((5, 1)),
            TriompheArc::new(ValueType::with_len_and_metadata(
                0,
                StateValueMetadata::none(),
            )),
            None,
        );
        let versioned_with_metadata = DataRead::Versioned(
            Ok((7, 0)),
            TriompheArc::new(ValueType::with_len_and_metadata(2, raw_metadata(1))),
            None,
        );
        let resolved = DataRead::Resolved::<ValueType>(200);
        let deletion_metadata = DataRead::Metadata(None);
        let legacy_metadata = DataRead::Metadata(Some(StateValueMetadata::none()));
        let metadata = DataRead::Metadata(Some(raw_metadata(1)));
        let exists = DataRead::Exists(true);
        let not_exists = DataRead::Exists(false);

        let mut map: HashMap<u32, DataRead<ValueType>> = HashMap::new();
        assert_none!(map.get(&0));

        // 填充空 entry。
        assert_insert!(map, 0, not_exists);
        // 用相同数据更新属于错误用法。
        assert_update_incorrect!(map, 0, not_exists);
        // 当提供的信息层级不高于已捕获层级时，错误用法优先于不一致判断。
        assert_update_incorrect!(map, 0, exists);

        // 更新为一致的更高信息层级。
        assert_update!(map, 0, deletion_metadata);
        // 用一致但更低的信息层级更新时，信息不足。
        assert_update_insufficient!(map, 0, not_exists);

        // 用不同 read kind 继续覆盖上述行为。
        assert_update_incorrect!(map, 0, deletion_metadata);

        assert_update_insufficient!(map, 0, exists);
        assert_update_inconsistent!(map, 0, resolved);
        assert_update_insufficient!(map, 0, exists);
        assert_update_inconsistent!(map, 0, versioned_with_metadata);
        // 最后一次更新 key 0。
        assert_update!(map, 0, versioned_deletion);
        assert_update_insufficient!(map, 0, not_exists);
        assert_update_insufficient!(map, 0, legacy_metadata);
        assert_update_insufficient!(map, 0, metadata);
        assert_update_insufficient!(map, 0, deletion_metadata);
        assert_update_incorrect!(map, 0, versioned_legacy);

        assert_none!(map.get(&1));
        assert_insert!(map, 1, metadata);
        assert_update_incorrect!(map, 1, legacy_metadata);
        assert_update_inconsistent!(map, 1, versioned_legacy);
        assert_update_insufficient!(map, 1, exists);
        assert_update_inconsistent!(map, 1, versioned_deletion);
        assert_update_insufficient!(map, 1, not_exists);
        assert_update_incorrect!(map, 1, metadata);
        assert_update_inconsistent!(map, 1, resolved);
        assert_update!(map, 1, versioned_with_metadata);
        assert_update_insufficient!(map, 1, metadata);
        assert_update_insufficient!(map, 1, not_exists);
        assert_update_insufficient!(map, 1, exists);
        assert_update_insufficient!(map, 1, legacy_metadata);
        assert_update_incorrect!(map, 1, versioned_deletion);

        assert_none!(map.get(&2));
        assert_insert!(map, 2, legacy_metadata);
        assert_update!(map, 2, resolved);
        // Resolved 也属于 Value ReadKind，再用同一 ReadKind 调用是不正确的。
        assert_update_incorrect!(map, 2, versioned_legacy);
        assert_update_insufficient!(map, 2, legacy_metadata);
        assert_update_incorrect!(map, 2, versioned_deletion);
        assert_update_insufficient!(map, 2, not_exists);
        assert_update_insufficient!(map, 2, metadata);
        assert_update_insufficient!(map, 2, exists);
        assert_update_incorrect!(map, 2, versioned_with_metadata);
        assert_update_insufficient!(map, 2, deletion_metadata);
        assert_update_incorrect!(map, 2, resolved);
    }

    fn legacy_reads_by_kind() -> Vec<DataRead<ValueType>> {
        let exists = DataRead::Exists(true);
        let legacy_metadata = DataRead::Metadata(Some(StateValueMetadata::none()));
        let versioned_legacy = DataRead::Versioned(
            Err(StorageVersion),
            TriompheArc::new(ValueType::with_len_and_metadata(
                1,
                StateValueMetadata::none(),
            )),
            None,
        );
        vec![exists, legacy_metadata, versioned_legacy]
    }

    fn deletion_reads_by_kind() -> Vec<DataRead<ValueType>> {
        let versioned_deletion = DataRead::Versioned(
            Ok((5, 1)),
            TriompheArc::new(ValueType::with_len_and_metadata(
                0,
                StateValueMetadata::none(),
            )),
            None,
        );
        let deletion_metadata = DataRead::Metadata(None);
        let not_exists = DataRead::Exists(false);
        vec![not_exists, deletion_metadata, versioned_deletion]
    }

    fn with_metadata_reads_by_kind() -> Vec<DataRead<ValueType>> {
        let versioned_with_metadata = DataRead::Versioned(
            Ok((7, 0)),
            TriompheArc::new(ValueType::with_len_and_metadata(2, raw_metadata(1))),
            None,
        );
        let metadata = DataRead::Metadata(Some(raw_metadata(1)));
        let exists = DataRead::Exists(true);
        vec![exists, metadata, versioned_with_metadata]
    }

    macro_rules! assert_capture_get {
        ($x:expr, $k:expr, $mt:expr, $y:expr) => {{
            let read_kinds = vec![ReadKind::Exists, ReadKind::Metadata, ReadKind::Value];

            for i in 0..3 {
                if $mt.is_none() || i != 1 {
                    // 不请求 group member 的 metadata。
                    assert_none!($x.get_by_kind(&$k, $mt.as_ref(), read_kinds[i].clone()));
                }
            }

            for i in 0..3 {
                assert_ok!($x.capture_read($k.clone(), $mt.clone(), $y[i].clone()));
                for j in 0..i {
                    if $mt.is_none() || j != 1 {
                        // 不请求 group member 的 metadata。
                        assert_some_eq!(
                            $x.get_by_kind(&$k, $mt.as_ref(), read_kinds[j].clone()),
                            $y[j]
                        );
                    }
                }
            }
        }};
    }

    #[test_case(false)]
    #[test_case(true)]
    fn capture_and_get_by_kind(use_tag: bool) {
        let mut captured_reads = test_captured_reads!(new);
        let legacy_reads = legacy_reads_by_kind();
        let deletion_reads = deletion_reads_by_kind();
        let with_metadata_reads = with_metadata_reads_by_kind();

        assert_capture_get!(
            captured_reads,
            KeyType::<u32>(10),
            use_tag.then_some(30),
            legacy_reads
        );
        assert_capture_get!(
            captured_reads,
            KeyType::<u32>(11),
            use_tag.then_some(30),
            deletion_reads
        );
        assert_capture_get!(
            captured_reads,
            KeyType::<u32>(15),
            use_tag.then_some(30),
            with_metadata_reads
        );
    }

    #[should_panic]
    #[test]
    fn metadata_for_group_member() {
        let captured_reads = test_captured_reads!(new);
        captured_reads.get_by_kind(&KeyType::<u32>(21), Some(&10), ReadKind::Metadata);
    }

    macro_rules! assert_incorrect_use {
        ($x:expr, $k:expr, $mt:expr, $y:expr) => {{
            assert!(!$x.incorrect_use);

            for i in 0..3 {
                assert_ok!($x.capture_read($k.clone(), $mt.clone(), $y[i].clone()));
                for j in 0..(i + 1) {
                    assert_err!($x.capture_read($k, $mt.clone(), $y[j].clone()));
                    assert!($x.incorrect_use);
                    $x.incorrect_use = false;
                }
            }
        }};
    }

    #[test_case(false)]
    #[test_case(true)]
    fn incorrect_use_flag(use_tag: bool) {
        let mut captured_reads = test_captured_reads!(new);
        let legacy_reads = legacy_reads_by_kind();
        let deletion_reads = deletion_reads_by_kind();
        let with_metadata_reads = with_metadata_reads_by_kind();

        let resolved = DataRead::Resolved::<ValueType>(200);
        let mixed_reads = [
            deletion_reads[0].clone(),
            with_metadata_reads[1].clone(),
            resolved,
        ];

        assert_incorrect_use!(
            captured_reads,
            KeyType::<u32>(10),
            use_tag.then_some(30),
            legacy_reads
        );
        assert_incorrect_use!(
            captured_reads,
            KeyType::<u32>(11),
            use_tag.then_some(30),
            deletion_reads
        );
        assert_incorrect_use!(
            captured_reads,
            KeyType::<u32>(15),
            use_tag.then_some(30),
            with_metadata_reads
        );

        // 测试不兼容类型导致的错误用法。
        assert!(!captured_reads.incorrect_use);

        for i in 0..3 {
            let key = KeyType::<u32>(20 + i);
            assert_ok!(captured_reads.capture_read(
                key,
                use_tag.then_some(30),
                mixed_reads[i as usize].clone()
            ));
            for j in 0..(i + 1) {
                assert_err!(captured_reads.capture_read(
                    key,
                    use_tag.then_some(30),
                    mixed_reads[j as usize].clone()
                ));
                assert!(captured_reads.incorrect_use);
                captured_reads.incorrect_use = false;
            }
        }
    }

    #[test_case(false)]
    #[test_case(true)]
    fn speculative_failure_flag(use_tag: bool) {
        let mut captured_reads = test_captured_reads!(new);
        let versioned_legacy = DataRead::Versioned(
            Err(StorageVersion),
            TriompheArc::new(ValueType::with_len_and_metadata(
                1,
                StateValueMetadata::none(),
            )),
            None,
        );
        let resolved = DataRead::Resolved::<ValueType>(200);
        let metadata = DataRead::Metadata(Some(raw_metadata(1)));
        let deletion_metadata = DataRead::Metadata(None);
        let exists = DataRead::Exists(true);

        assert!(!captured_reads.non_delayed_field_speculative_failure);
        assert!(!captured_reads.delayed_field_speculative_failure);
        let key = KeyType::<u32>(20);
        assert_ok!(captured_reads.capture_read(key, use_tag.then_some(30), exists));
        assert_err!(captured_reads.capture_read(
            key,
            use_tag.then_some(30),
            deletion_metadata.clone()
        ));
        assert!(captured_reads.non_delayed_field_speculative_failure);
        assert!(!captured_reads.delayed_field_speculative_failure);

        let mvhashmap = MVHashMap::<KeyType<u32>, u32, ValueType, DelayedFieldID>::new();

        captured_reads.incorrect_use = false;
        captured_reads.non_delayed_field_speculative_failure = false;
        captured_reads.delayed_field_speculative_failure = false;
        let key = KeyType::<u32>(21);
        assert_ok!(captured_reads.capture_read(key, use_tag.then_some(30), deletion_metadata));
        assert_err!(captured_reads.capture_read(key, use_tag.then_some(30), resolved));
        assert!(captured_reads.non_delayed_field_speculative_failure);
        assert!(!captured_reads.validate_data_reads(mvhashmap.data(), 0));
        assert!(!captured_reads.validate_group_reads(mvhashmap.group_data(), 0));
        assert!(!captured_reads.delayed_field_speculative_failure);
        assert_ok_eq!(
            captured_reads.validate_delayed_field_reads(mvhashmap.delayed_fields(), 0),
            true
        );

        captured_reads.non_delayed_field_speculative_failure = false;
        captured_reads.delayed_field_speculative_failure = false;
        let key = KeyType::<u32>(22);
        assert_ok!(captured_reads.capture_read(key, use_tag.then_some(30), metadata));
        assert_err!(captured_reads.capture_read(key, use_tag.then_some(30), versioned_legacy));
        assert!(captured_reads.non_delayed_field_speculative_failure);
        assert!(!captured_reads.delayed_field_speculative_failure);

        let mut captured_reads = test_captured_reads!(new);
        captured_reads.non_delayed_field_speculative_failure = false;
        captured_reads.delayed_field_speculative_failure = false;
        captured_reads.mark_failure(true);
        assert!(!captured_reads.non_delayed_field_speculative_failure);
        assert!(captured_reads.validate_data_reads(mvhashmap.data(), 0));
        assert!(captured_reads.validate_group_reads(mvhashmap.group_data(), 0));
        assert!(captured_reads.delayed_field_speculative_failure);
        assert_ok_eq!(
            captured_reads.validate_delayed_field_reads(mvhashmap.delayed_fields(), 0),
            false
        );

        captured_reads.mark_failure(true);
        assert!(!captured_reads.non_delayed_field_speculative_failure);
        assert!(captured_reads.delayed_field_speculative_failure);

        captured_reads.delayed_field_speculative_failure = false;
        captured_reads.mark_failure(false);
        assert!(captured_reads.non_delayed_field_speculative_failure);
        assert!(!captured_reads.delayed_field_speculative_failure);
        captured_reads.mark_failure(true);
        assert!(captured_reads.non_delayed_field_speculative_failure);
        assert!(captured_reads.delayed_field_speculative_failure);
    }

    #[test]
    fn test_speculative_failure_for_module_reads() {
        let mut captured_reads = test_captured_reads!(new);
        let global_module_cache = GlobalModuleCache::empty();
        let per_block_module_cache = SyncModuleCache::empty();

        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));
        captured_reads.mark_failure(true);
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));
        captured_reads.mark_failure(false);
        assert!(!captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));
    }

    #[test]
    fn test_global_cache_module_reads() {
        let mut captured_reads = test_captured_reads!(new);
        let mut global_module_cache = GlobalModuleCache::empty();
        let per_block_module_cache = SyncModuleCache::empty();

        let module_0 = mock_verified_code(0, MockExtension::new(8));
        global_module_cache.insert(0, module_0.clone());
        captured_reads.capture_global_cache_read(0, module_0);

        let module_1 = mock_verified_code(1, MockExtension::new(8));
        global_module_cache.insert(1, module_1.clone());
        captured_reads.capture_global_cache_read(1, module_1);

        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 现在把其中一个条目标记为无效，validation 应失败。
        global_module_cache.mark_overridden(&1);
        let valid = captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None,
        );
        assert!(!valid);

        // 移除无效模块，且读集中不再捕获它后，validation 应通过。
        assert!(global_module_cache.remove(&1));
        captured_reads.module_reads.remove(&1);
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 如果捕获过的跨 block 模块已经不存在，validation 应失败。
        assert!(global_module_cache.remove(&0));
        let valid = captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None,
        );
        assert!(!valid);
    }

    #[test]
    fn test_block_cache_module_reads_are_recorded() {
        let mut captured_reads = test_captured_reads!(new);
        let per_block_module_cache: SyncModuleCache<u32, _, MockVerifiedCode, _, _> =
            SyncModuleCache::empty();

        let a = mock_deserialized_code(0, MockExtension::new(8));
        per_block_module_cache
            .insert_deserialized_module(
                0,
                a.code().deserialized().as_ref().clone(),
                a.extension().clone(),
                Some(2),
            )
            .unwrap();
        captured_reads.capture_per_block_cache_read(0, Some((a, Some(2))));
        assert!(matches!(
            captured_reads.get_module_read(&0),
            CacheRead::Hit(Some(_))
        ));

        captured_reads.capture_per_block_cache_read(1, None);
        assert!(matches!(
            captured_reads.get_module_read(&1),
            CacheRead::Hit(None)
        ));

        assert!(matches!(
            captured_reads.get_module_read(&2),
            CacheRead::Miss
        ));
    }

    #[test]
    fn test_block_cache_module_reads() {
        let mut captured_reads = test_captured_reads!(new);
        let global_module_cache = GlobalModuleCache::empty();
        let per_block_module_cache = SyncModuleCache::empty();

        let a = mock_deserialized_code(0, MockExtension::new(8));
        per_block_module_cache
            .insert_deserialized_module(
                0,
                a.code().deserialized().as_ref().clone(),
                a.extension().clone(),
                Some(10),
            )
            .unwrap();
        captured_reads.capture_per_block_cache_read(0, Some((a, Some(10))));
        captured_reads.capture_per_block_cache_read(1, None);

        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        let b = mock_deserialized_code(1, MockExtension::new(8));
        per_block_module_cache
            .insert_deserialized_module(
                1,
                b.code().deserialized().as_ref().clone(),
                b.extension().clone(),
                Some(12),
            )
            .unwrap();

        // 条目执行时不存在、现在存在，应视为不一致。
        let valid = captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None,
        );
        assert!(!valid);

        captured_reads.module_reads.remove(&1);
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 同一模块以更高交易索引重新发布，validation 应失败。
        let a = mock_deserialized_code(0, MockExtension::new(8));
        per_block_module_cache
            .insert_deserialized_module(
                0,
                a.code().deserialized().as_ref().clone(),
                a.extension().clone(),
                Some(20),
            )
            .unwrap();

        let valid = captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None,
        );
        assert!(!valid);
    }

    #[test]
    fn test_global_and_block_cache_module_reads() {
        let mut captured_reads = test_captured_reads!(new);
        let mut global_module_cache = GlobalModuleCache::empty();
        let per_block_module_cache = SyncModuleCache::empty();

        // 模块存在于 global cache。
        let m = mock_verified_code(0, MockExtension::new(8));
        global_module_cache.insert(0, m.clone());
        captured_reads.capture_global_cache_read(0, m);
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 假设重新发布该模块，validation 必须失败。
        let a = mock_deserialized_code(100, MockExtension::new(8));
        global_module_cache.mark_overridden(&0);
        per_block_module_cache
            .insert_deserialized_module(
                0,
                a.code().deserialized().as_ref().clone(),
                a.extension().clone(),
                Some(10),
            )
            .unwrap();

        let valid = captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None,
        );
        assert!(!valid);

        // 假设重新读取了新的正确版本，validation 应再次通过。
        captured_reads.capture_per_block_cache_read(0, Some((a, Some(10))));
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));
        assert!(!global_module_cache.contains_not_overridden(&0));
    }

    #[test]
    fn test_validate_module_reads_with_maybe_updated_module_keys() {
        let mut captured_reads = test_captured_reads!(new);
        let mut global_module_cache = GlobalModuleCache::empty();
        let per_block_module_cache = SyncModuleCache::empty();

        // 在 captured reads 中准备多个模块。
        let module_0 = mock_verified_code(0, MockExtension::new(8));
        let module_1 = mock_verified_code(1, MockExtension::new(8));
        let module_2 = mock_verified_code(2, MockExtension::new(8));
        let module_3 = mock_verified_code(3, MockExtension::new(8));

        global_module_cache.insert(0, module_0.clone());
        global_module_cache.insert(1, module_1.clone());
        global_module_cache.insert(2, module_2.clone());
        global_module_cache.insert(3, module_3.clone());

        captured_reads.capture_global_cache_read(0, module_0);
        captured_reads.capture_global_cache_read(1, module_1);
        captured_reads.capture_global_cache_read(2, module_2);
        captured_reads.capture_global_cache_read(3, module_3);

        // 传入 None 时应校验全部模块并通过。
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 测试逐步增长的 BTreeSet；module_reads 有 4 个元素（0、1、2、3）。
        let mut test_set = BTreeSet::new();
        for i in 0..6 {
            // 所有模块都有效时应通过。
            assert!(captured_reads.validate_module_reads(
                &global_module_cache,
                &per_block_module_cache,
                Some(&test_set)
            ));
            test_set.insert(i);
        }

        // 现在让 module 1 失效，并用不同集合测试选择性 validation。
        global_module_cache.mark_overridden(&1);

        // None 会校验全部模块，因此应失败。
        assert!(!captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            None
        ));

        // 测试具体场景以覆盖优化分支。
        // 场景 1：小集合（size 2 < 4），触发遍历 BTreeSet 的分支。
        let small_set = BTreeSet::from([0, 2]); // 只包含有效模块。
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            Some(&small_set)
        ));

        // 场景 2：大集合（size 6 > 4），触发遍历 module_reads 的分支。
        let large_set = BTreeSet::from([0, 2, 3, 4, 5, 6]); // 有效已捕获模块 + 未捕获模块。
        assert!(captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            Some(&large_set)
        ));

        // 场景 3：小集合中包含无效模块（size 1 < 4）。
        let invalid_small_set = BTreeSet::from([1]);
        assert!(!captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            Some(&invalid_small_set)
        ));

        // 场景 4：大集合中包含无效模块（size 6 > 4）。
        let invalid_large_set = BTreeSet::from([0, 1, 2, 3, 4, 5]);
        assert!(!captured_reads.validate_module_reads(
            &global_module_cache,
            &per_block_module_cache,
            Some(&invalid_large_set)
        ));
    }
}
