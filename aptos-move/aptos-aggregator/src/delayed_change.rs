// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! delayed field change set 的合并模型。
//!
//! 这里的类型描述 VM native 执行后尚未物化的 delayed field 输出。`Create` 表示
//! 本交易直接产生确定值；`Apply` 表示要在 Block-STM 最终化或 delayed value exchange
//! 阶段基于另一个值应用 delta/公式。合并函数必须保留交易顺序，否则 try_add/try_sub
//! 的 overflow、underflow 和 Derived string 结果会和顺序执行不一致。

use crate::{
    delta_change_set::{DeltaOp, DeltaWithMax},
    types::{DelayedFieldValue, DelayedFieldsSpeculativeError},
};
use aptos_types::{
    delayed_fields::SnapshotToStringFormula,
    error::{code_invariant_error, PanicOr},
};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelayedApplyChange<I: Clone> {
    /// 对交易开始前的 aggregator 值应用一个 delta。
    AggregatorDelta {
        /// 需要应用到开始基值上的 delta。
        delta: DeltaWithMax,
    },
    /// 值为：交易开始时 `base_aggregator` 的值加上 `delta`。
    /// Snapshot 捕获的是开始边界，而不是当前交易结束边界。
    SnapshotDelta {
        /// 被 snapshot 捕获的 base aggregator id。
        base_aggregator: I,
        /// 应用于 base aggregator 开始值的 delta。
        delta: DeltaWithMax,
    },
    /// 值为：`formula(交易结束时 base_snapshot 的值)`。
    /// Derived string 必须看到 snapshot 的最终值，因此依赖 `ApplyBase::Current`。
    SnapshotDerived {
        /// 派生字符串读取的 base snapshot id。
        base_snapshot: I,
        /// 把 snapshot 最终值转为字符串的公式。
        formula: SnapshotToStringFormula,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelayedChange<I: Clone> {
    /// 当前交易内直接创建的确定值。
    Create(DelayedFieldValue),
    /// 基于已有 delayed field 或 storage 值延迟应用的变更。
    Apply(DelayedApplyChange<I>),
}

// 指明 `DelayedApplyChange` 应该应用在交易开始前的值，还是当前交易已经应用后的值上。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ApplyBase<I: Clone> {
    // 应用到上一笔交易结束时的值，也就是当前交易开始时的值。
    // 当前交易产生的变化已经编码在 Apply 自身的 delta 中。
    Previous(I),
    // 应用到当前交易结束时的值；若该 id 在本交易中也有变化，必须先应用它。
    Current(I),
}

impl<I: Copy + Clone> DelayedApplyChange<I> {
    pub fn get_apply_base_id_option(&self) -> Option<ApplyBase<I>> {
        use DelayedApplyChange::*;

        match self {
            AggregatorDelta { .. } => None,
            SnapshotDelta {
                base_aggregator, ..
            } => Some(ApplyBase::Previous(*base_aggregator)),
            SnapshotDerived { base_snapshot, .. } => Some(ApplyBase::Current(*base_snapshot)),
        }
    }

    pub fn get_apply_base_id(&self, self_id: &I) -> ApplyBase<I> {
        self.get_apply_base_id_option()
            .unwrap_or(ApplyBase::Previous(*self_id))
    }

    pub fn apply_to_base(
        &self,
        base_value: DelayedFieldValue,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
        use DelayedApplyChange::*;

        Ok(match self {
            AggregatorDelta { delta } => {
                DelayedFieldValue::Aggregator(delta.apply_to(base_value.into_aggregator_value()?)?)
            },
            SnapshotDelta { delta, .. } => {
                DelayedFieldValue::Snapshot(delta.apply_to(base_value.into_aggregator_value()?)?)
            },
            SnapshotDerived { formula, .. } => {
                DelayedFieldValue::Derived(formula.apply_to(base_value.into_snapshot_value()?))
            },
        })
    }
}

impl<I: Copy + Clone> DelayedChange<I> {
    // 把新的 change 压到旧 change 上时，有些场景需要查看另一个 AggregatorID 的旧变化。
    // `SnapshotDelta` 捕获交易开始时的 base aggregator；若压缩多个 change set，需要先把
    // base aggregator 在更早 change set 中的 delta 合进去。
    //
    // 例子：
    // change1: agg1 -> Delta(+3)
    // change2: agg1 -> Delta(+6), snap1 -> (base=agg1, Delta(+2))
    // 正确合并为：
    // agg1 -> Delta(+9), snap(base=agg1, Delta(+5))
    pub fn get_merge_dependent_id(&self) -> Option<I> {
        use DelayedApplyChange::*;
        use DelayedChange::*;

        match self {
            // 只有 SnapshotDelta 的合并需要依赖 base aggregator 的旧变化。
            Apply(SnapshotDelta {
                base_aggregator, ..
            }) => Some(*base_aggregator),
            Create(_) | Apply(AggregatorDelta { .. } | SnapshotDerived { .. }) => None,
        }
    }

    /// 将 `next_change` 按顺序应用到 `prev_change` 之后。
    ///
    /// 若 `get_merge_dependent_id()` 返回某个 id，`prev_change` 必须是该依赖 id 的
    /// 旧变化；否则 `prev_change` 必须和 `next_change` 属于同一个 delayed field。
    /// 合并失败返回 `DelayedFieldsSpeculativeError` 或 invariant error，供执行器决定
    /// 重试、回退或终止。
    pub fn merge_two_changes(
        prev_change: Option<&DelayedChange<I>>,
        next_change: &DelayedChange<I>,
    ) -> Result<DelayedChange<I>, PanicOr<DelayedFieldsSpeculativeError>> {
        use DelayedApplyChange::*;
        use DelayedChange::*;
        use DelayedFieldValue::*;

        // 合法合并只有少数情况：
        // - `next_change` 是 AggregatorDelta，旧变化是 aggregator 创建值或 delta。
        // - `next_change` 是 SnapshotDelta，依赖的旧变化是 aggregator 创建值或 delta。
        // Snapshot/Derived 本身不可变，其它组合说明 VM 输出顺序或依赖关系不合法。
        match (&prev_change, next_change) {
            (None, v) => Ok(v.clone()),
            (_, Create(_)) => Err(PanicOr::from(code_invariant_error(
                "Trying to merge Create with an older change. Create should always be the first change.",
            ))),

            // Aggregator：确定值加 delta 可直接物化，delta 加 delta 则保留为 delta。
            (Some(Create(Aggregator(prev_value))), Apply(AggregatorDelta { delta: next_delta })) => {
                let new_data = next_delta.apply_to(*prev_value)?;
                Ok(Create(Aggregator(new_data)))
            },
            (Some(Apply(AggregatorDelta { delta: prev_delta })), Apply(AggregatorDelta { delta: next_delta })) => {
                let new_delta = DeltaWithMax::create_merged_delta(prev_delta, next_delta)?;
                Ok(Apply(AggregatorDelta { delta: new_delta }))
            },

            // Snapshot/Derived：一旦创建就是不可变值，不能再被旧 snapshot 变化覆盖。
            (Some(Create(Snapshot(_) | Derived(_)) | Apply(SnapshotDelta {..} | SnapshotDerived { .. })), _) => Err(PanicOr::from(code_invariant_error(
                "Snapshots are immutable, previous change cannot be any of the snapshots type",
            ))),
            (_, Apply(SnapshotDerived { .. })) => Err(PanicOr::from(code_invariant_error(
                "Trying to merge SnapshotDerived with an older change. Snapshots are immutable, should only ever have one change.",
            ))),
            (Some(Create(Aggregator(prev_value))), Apply(SnapshotDelta { delta: next_delta, .. })) => {
                let new_data = next_delta.apply_to(*prev_value)?;
                Ok(Create(Snapshot(new_data)))
            },
            (Some(Apply(AggregatorDelta { delta: prev_delta })), Apply(SnapshotDelta { delta: next_delta, base_aggregator })) => {
                let new_delta = DeltaWithMax::create_merged_delta(prev_delta, next_delta)?;
                Ok(Apply(SnapshotDelta { delta: new_delta, base_aggregator: *base_aggregator }))
            },
        }
    }

    pub fn into_entry_no_additional_history(self) -> DelayedEntry<I> {
        match self {
            DelayedChange::Create(value) => DelayedEntry::Create(value),
            DelayedChange::Apply(DelayedApplyChange::AggregatorDelta { delta }) => {
                DelayedEntry::Apply(DelayedApplyEntry::AggregatorDelta {
                    delta: delta.into_op_no_additional_history(),
                })
            },
            DelayedChange::Apply(DelayedApplyChange::SnapshotDelta {
                delta,
                base_aggregator,
            }) => DelayedEntry::Apply(DelayedApplyEntry::SnapshotDelta {
                delta: delta.into_op_no_additional_history(),
                base_aggregator,
            }),
            DelayedChange::Apply(DelayedApplyChange::SnapshotDerived {
                base_snapshot,
                formula,
            }) => DelayedEntry::Apply(DelayedApplyEntry::SnapshotDerived {
                base_snapshot,
                formula,
            }),
        }
    }
}

// TODO[agg_v2](cleanup): 评估是否仍需要这组和 `DelayedChange` 分离的输出类型。
// `DelayedEntry` 去掉额外 history，适合写入最终 delayed change set；此时 Block-STM
// 已经完成必要的 delta merge，后续只需要在 exchange 阶段应用到确定基值。

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelayedApplyEntry<I: Clone> {
    /// 对交易开始前的 aggregator 值应用一个 delta。
    AggregatorDelta {
        /// 无额外 history 的 delta op。
        delta: DeltaOp,
    },
    /// 值为：交易开始时 `base_aggregator` 的值加上 `delta`。
    SnapshotDelta {
        /// 被 snapshot 捕获的 base aggregator id。
        base_aggregator: I,
        /// 无额外 history 的 delta op。
        delta: DeltaOp,
    },
    /// 值为：`formula(交易结束时 base_snapshot 的值)`。
    SnapshotDerived {
        /// 派生字符串读取的 base snapshot id。
        base_snapshot: I,
        /// 把 snapshot 最终值转为字符串的公式。
        formula: SnapshotToStringFormula,
    },
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DelayedEntry<I: Clone> {
    Create(DelayedFieldValue),
    Apply(DelayedApplyEntry<I>),
}

impl<I: Copy + Clone> DelayedApplyEntry<I> {
    pub fn get_apply_base_id_option(&self) -> Option<ApplyBase<I>> {
        use DelayedApplyEntry::*;

        match self {
            AggregatorDelta { .. } => None,
            SnapshotDelta {
                base_aggregator, ..
            } => Some(ApplyBase::Previous(*base_aggregator)),
            SnapshotDerived { base_snapshot, .. } => Some(ApplyBase::Current(*base_snapshot)),
        }
    }

    pub fn get_apply_base_id(&self, self_id: &I) -> ApplyBase<I> {
        self.get_apply_base_id_option()
            .unwrap_or(ApplyBase::Previous(*self_id))
    }

    pub fn apply_to_base(
        &self,
        base_value: DelayedFieldValue,
    ) -> Result<DelayedFieldValue, PanicOr<DelayedFieldsSpeculativeError>> {
        use DelayedApplyEntry::*;

        Ok(match self {
            AggregatorDelta { delta } => {
                DelayedFieldValue::Aggregator(delta.apply_to(base_value.into_aggregator_value()?)?)
            },
            SnapshotDelta { delta, .. } => {
                DelayedFieldValue::Snapshot(delta.apply_to(base_value.into_aggregator_value()?)?)
            },
            SnapshotDerived { formula, .. } => {
                DelayedFieldValue::Derived(formula.apply_to(base_value.into_snapshot_value()?))
            },
        })
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::bounded_math::SignedU128;
    use claims::{assert_err, assert_ok};
    use move_vm_types::delayed_values::delayed_field_id::DelayedFieldID;
    use DelayedApplyChange::*;
    use DelayedChange::*;
    use DelayedFieldValue::*;

    #[test]
    fn test_merge_aggregator_data_into_delta() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Create(Aggregator(20));

        let aggregator_change2 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(10), 100),
        });
        let aggregator_change3 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(10), 100),
        });

        let result =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &aggregator_change2);
        assert_ok!(&result);
        let merged = result.unwrap();

        assert_eq!(merged, Create(Aggregator(30)));
        assert_eq!(
            DelayedChange::merge_two_changes(Some(&merged), &aggregator_change3).unwrap(),
            Create(Aggregator(40))
        );
    }

    #[test]
    fn test_merge_data_into_data() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Create(Aggregator(20));
        let aggregator_change2 = Create(Aggregator(50));
        let aggregator_change3 = Create(Aggregator(70));

        assert_err!(DelayedChange::merge_two_changes(
            Some(&aggregator_change1),
            &aggregator_change2
        ));
        assert_err!(DelayedChange::merge_two_changes(
            Some(&aggregator_change2),
            &aggregator_change3
        ));
    }

    #[test]
    fn test_merge_delta_into_delta() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(10), 100),
        });
        let aggregator_change2 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(20), 100),
        });

        let result =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &aggregator_change2);
        assert_ok!(&result);

        assert_eq!(
            result.unwrap(),
            Apply(AggregatorDelta {
                delta: DeltaWithMax::new(SignedU128::Positive(30), 100)
            })
        );
    }

    #[test]
    fn test_merge_delta_into_delta2() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Negative(40), 100),
        });
        let aggregator_change2 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Negative(20), 100),
        });

        let result_1 =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &aggregator_change2);
        assert_ok!(&result_1);
        let merged_1 = result_1.unwrap();

        assert_eq!(
            merged_1,
            Apply(AggregatorDelta {
                delta: DeltaWithMax::new(SignedU128::Negative(60), 100)
            })
        );
        let aggregator_change3 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(5), 100),
        });

        let result_2 = DelayedChange::merge_two_changes(Some(&merged_1), &aggregator_change3);
        assert_ok!(&result_2);

        assert_eq!(
            result_2.unwrap(),
            Apply(AggregatorDelta {
                delta: DeltaWithMax::new(SignedU128::Negative(55), 100)
            })
        );
    }

    #[test]
    fn test_merge_delta_into_delta3() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(20), 100),
        });
        let aggregator_change2 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Negative(5), 100),
        });
        let result =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &aggregator_change2);
        assert_ok!(&result);

        assert_eq!(
            result.unwrap(),
            Apply(AggregatorDelta {
                delta: DeltaWithMax::new(SignedU128::Positive(15), 100)
            })
        );
    }

    #[test]
    fn test_merge_delta_into_delta4() {
        let aggregator_change1: DelayedChange<DelayedFieldID> = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Negative(20), 100),
        });
        let aggregator_change2 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(5), 100),
        });
        let result =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &aggregator_change2);
        assert_ok!(&result);

        assert_eq!(
            result.unwrap(),
            Apply(AggregatorDelta {
                delta: DeltaWithMax::new(SignedU128::Negative(15), 100)
            })
        );
    }

    #[test]
    fn test_merge_two_changes_with_dependent_change() {
        let aggregator_change1 = Apply(AggregatorDelta {
            delta: DeltaWithMax::new(SignedU128::Positive(3), 100),
        });
        let snapshot_change_2 = Apply(SnapshotDelta {
            base_aggregator: DelayedFieldID::new_for_test_for_u64(1),
            delta: DeltaWithMax::new(SignedU128::Positive(2), 100),
        });

        let result =
            DelayedChange::merge_two_changes(Some(&aggregator_change1), &snapshot_change_2);
        assert_ok!(&result);

        assert_eq!(
            result.unwrap(),
            Apply(SnapshotDelta {
                base_aggregator: DelayedFieldID::new_for_test_for_u64(1),
                delta: DeltaWithMax::new(SignedU128::Positive(5), 100)
            })
        );
    }
}
