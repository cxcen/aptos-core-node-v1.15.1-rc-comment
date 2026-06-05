// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! delayed field 在 VM 扩展层共享的值类型和推测错误。
//!
//! native 层把 Move 值和 `DelayedFieldID` 交给这里转换：整数 Aggregator/Snapshot
//! 按 `MoveTypeLayout` 和宽度还原为 `u64`/`u128`，Derived string 则保持
//! `bytes + width` 的结构化编码。转换失败使用 `VM_EXTENSION_ERROR`，表示 VM
//! 扩展和 Move layout 不一致；delta 校验失败使用 `DelayedFieldsSpeculativeError`，
//! 供 Block-STM 重新执行或在最终化时转成正确的 VM abort。

use crate::bounded_math::SignedU128;
use aptos_types::error::{code_invariant_error, NonPanic, PanicError, PanicOr};
use move_binary_format::errors::PartialVMError;
use move_core_types::{
    value::{IdentifierMappingKind, MoveTypeLayout},
    vm_status::StatusCode,
};
use move_vm_types::{
    delayed_values::{
        delayed_field_id::{DelayedFieldID, TryFromMoveValue},
        derived_string_snapshot::{
            bytes_and_width_to_derived_string_struct, derived_string_struct_to_bytes_and_length,
            is_derived_string_struct_layout,
        },
    },
    values::{Struct, Value},
};

impl From<DelayedFieldsSpeculativeError> for PartialVMError {
    fn from(err: DelayedFieldsSpeculativeError) -> Self {
        PartialVMError::from(PanicOr::from(err))
    }
}

/// 将 delayed delta 应用到新的起始值时，历史边界不再成立的原因。
/// 这些原因来自推测执行和最终化时的重放校验，不直接等同于 Rust panic。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaApplicationFailureReason {
    /// 成功路径曾达到的最大正 delta 会越过 `max_value`。
    Overflow,
    /// 成功路径曾达到的最大负 delta 会低于 0。
    Underflow,
    /// 执行期观察到的最小 overflow delta 在新基值上不再 overflow。
    ExpectedOverflow,
    /// 执行期观察到的最大 underflow delta 在新基值上不再 underflow。
    ExpectedUnderflow,
}

/// 合并两个带历史的 Delta 时，新 delta 无法按旧 delta 偏移的原因。
/// 这类错误说明两个 speculative 片段的执行结果不能在 Block-STM 最终化边界
/// 合成单个等价 delta，需要作为推测错误传播。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DeltaHistoryMergeOffsetFailureReason {
    /// 偏移成功边界后会超过合法区间。
    AchievedExceedsBounds,
    /// 偏移失败边界后不再触发 overflow/underflow，说明失败历史不等价。
    FailureNotExceedingBoundsAnyMore,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DelayedFieldsSpeculativeError {
    /// 指定 `DelayedFieldID` 在推测视图中找不到，但按当前执行路径必须存在。
    /// 这通常表示并行读写依赖需要重新调度，而不是 Move 代码主动 abort。
    NotFound(DelayedFieldID),
    /// 用新的 storage 起始值应用 delta 时，执行期记录的成功/失败历史不成立。
    DeltaApplication {
        base_value: u128,
        max_value: u128,
        delta: SignedU128,
        reason: DeltaApplicationFailureReason,
    },
    /// 只合并 delta 数值时超出 `[-max_value, max_value]`。
    DeltaMerge {
        base_delta: SignedU128,
        delta: SignedU128,
        max_value: u128,
    },
    /// 合并带历史 Delta 时，新历史不能按旧 delta 偏移。
    DeltaHistoryMergeOffset {
        target: u128,
        delta: SignedU128,
        max_value: u128,
        reason: DeltaHistoryMergeOffsetFailureReason,
    },
    /// 合并带历史 Delta 后，成功边界和失败边界重叠，没有任何基值能同时满足。
    DeltaHistoryMergeAchievedAndFailureOverlap {
        achieved: SignedU128,
        overflow: SignedU128,
    },
    /// 读取依赖在推测执行中不一致，Block-STM 应重新验证或重新执行。
    InconsistentRead,
}

impl NonPanic for DelayedFieldsSpeculativeError {}

/// delayed field 的物化值。
///
/// `Aggregator` 是可继续累加/扣减的整数值，`Snapshot` 是某个时间点的只读整数，
/// `Derived` 保存从 snapshot 派生出的字符串字节。三者共享 `DelayedFieldID`，
/// 但读取时必须通过 `IdentifierMappingKind` 和 `MoveTypeLayout` 区分，避免把
/// Snapshot 当成 Aggregator 继续写入。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelayedFieldValue {
    Aggregator(u128),
    Snapshot(u128),
    // TODO[agg_v2](optimize) probably change to Derived(Arc<Vec<u8>>) to make copying predictably costly
    Derived(Vec<u8>),
}

impl DelayedFieldValue {
    pub fn into_aggregator_value(self) -> Result<u128, PanicError> {
        match self {
            DelayedFieldValue::Aggregator(value) => Ok(value),
            DelayedFieldValue::Snapshot(_) => Err(code_invariant_error(
                "Tried calling into_aggregator_value on Snapshot value",
            )),
            DelayedFieldValue::Derived(_) => Err(code_invariant_error(
                "Tried calling into_aggregator_value on String SnapshotValue",
            )),
        }
    }

    pub fn into_snapshot_value(self) -> Result<u128, PanicError> {
        match self {
            DelayedFieldValue::Snapshot(value) => Ok(value),
            DelayedFieldValue::Aggregator(_) => Err(code_invariant_error(
                "Tried calling into_snapshot_value on Aggregator value",
            )),
            DelayedFieldValue::Derived(_) => Err(code_invariant_error(
                "Tried calling into_snapshot_value on String SnapshotValue",
            )),
        }
    }

    pub fn into_derived_value(self) -> Result<Vec<u8>, PanicError> {
        match self {
            DelayedFieldValue::Derived(value) => Ok(value),
            DelayedFieldValue::Aggregator(_) => Err(code_invariant_error(
                "Tried calling into_derived_value on Aggregator value",
            )),
            DelayedFieldValue::Snapshot(_) => Err(code_invariant_error(
                "Tried calling into_derived_value on Snapshot value",
            )),
        }
    }

    pub fn try_into_move_value(
        self,
        layout: &MoveTypeLayout,
        width: u32,
    ) -> Result<Value, PartialVMError> {
        use DelayedFieldValue::*;
        use MoveTypeLayout::*;

        Ok(match (self, layout) {
            (Aggregator(v) | Snapshot(v), U64) => {
                if width != 8 {
                    return Err(PartialVMError::new(StatusCode::VM_EXTENSION_ERROR)
                        .with_message(format!("Expected width 8 for U64, got {}", width)));
                }
                Value::u64(v as u64)
            },
            (Aggregator(v) | Snapshot(v), U128) => {
                if width != 16 {
                    return Err(PartialVMError::new(StatusCode::VM_EXTENSION_ERROR)
                        .with_message(format!("Expected width 16 for U128, got {}", width)));
                }
                Value::u128(v)
            },
            (Derived(bytes), layout) if is_derived_string_struct_layout(layout) => {
                bytes_and_width_to_derived_string_struct(bytes, width as usize)?
            },
            (value, layout) => {
                return Err(
                    PartialVMError::new(StatusCode::VM_EXTENSION_ERROR).with_message(format!(
                        "Failed to convert {:?} into Move value with {} layout",
                        value, layout
                    )),
                )
            },
        })
    }

    /// 当前 `DelayedFieldValue` 的近似内存占用。
    /// Aggregator/Snapshot 没有额外堆分配；Derived 需要把字符串字节计入成本。
    pub fn get_approximate_memory_size(&self) -> usize {
        // enum 自身大小加上 Derived 字节数组的额外堆内存。
        std::mem::size_of::<DelayedFieldValue>()
            + match &self {
                DelayedFieldValue::Aggregator(_) | DelayedFieldValue::Snapshot(_) => 0,
                // Derived 字符串快照持有额外分配的字节。
                DelayedFieldValue::Derived(v) => v.len(),
            }
    }
}

impl TryFromMoveValue for DelayedFieldValue {
    type Error = PartialVMError;
    // 整数 layout 自身无法区分 Aggregator 和 Snapshot，所以转换时必须额外传入
    // `IdentifierMappingKind`。TODO[agg_v2](cleanup): 当前 enum 实现需要这层
    // 区分，后续可评估是否收敛类型表达。
    type Hint = IdentifierMappingKind;

    fn try_from_move_value(
        layout: &MoveTypeLayout,
        value: Value,
        hint: &Self::Hint,
    ) -> Result<(Self, u32), Self::Error> {
        use DelayedFieldValue::*;
        use IdentifierMappingKind as K;
        use MoveTypeLayout as L;

        Ok(match (hint, layout) {
            (K::Aggregator, L::U64) => (Aggregator(value.value_as::<u64>()? as u128), 8),
            (K::Aggregator, L::U128) => (Aggregator(value.value_as::<u128>()?), 16),
            (K::Snapshot, L::U64) => (Snapshot(value.value_as::<u64>()? as u128), 8),
            (K::Snapshot, L::U128) => (Snapshot(value.value_as::<u128>()?), 16),
            (K::DerivedString, layout) if is_derived_string_struct_layout(layout) => {
                let (bytes, width) =
                    derived_string_struct_to_bytes_and_length(value.value_as::<Struct>()?)?;
                (Derived(bytes), width)
            },
            _ => {
                return Err(
                    PartialVMError::new(StatusCode::VM_EXTENSION_ERROR).with_message(format!(
                        "Failed to convert Move value {:?} with {} layout into AggregatorValue",
                        value, layout
                    )),
                )
            },
        })
    }
}

pub enum ReadPosition {
    /// 读取当前交易开始前的值，用于 SnapshotDelta 的 base aggregator。
    BeforeCurrentTxn,
    /// 读取当前交易应用 delayed change 后的值，用于普通 read 和 Derived。
    AfterCurrentTxn,
}
