// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    bounded_math::{ok_overflow, ok_underflow, BoundedMath, SignedU128},
    types::{
        DelayedFieldsSpeculativeError, DeltaApplicationFailureReason,
        DeltaHistoryMergeOffsetFailureReason,
    },
};
use aptos_types::error::{expect_ok, PanicOr};

/// 记录 aggregator 在 VM 执行期间见过的 delta 边界。
///
/// 这里保存两类信息：成功应用过的最大正 delta / 最大负 delta，以及曾失败的最小
/// overflow 正 delta / 最大 underflow 负 delta。执行器在 Block-STM 最终化边界用
/// 它检查“最终 storage 起始值”是否会产生与推测执行相同的 try_add/try_sub 结果；
/// 若不同，就需要重新执行或返回 speculative error。它同时让加减操作可交换合并，
/// 因为最终净 delta 之外仍保留中间边界。
///
/// 示例：
///
///
/// 下图展示单笔交易中 aggregator delta 的变化：
///
/// ```text
///                   X
///         X         :
/// +C ===========================================>
///         :         :
/// +A ===========================================>
///         :  ||     :
///         :||||     :                         +Z
///         |||||  ||||||                    ||||
///      |||||||||||||||||||||||||          |||||
/// +0 ===========================================> time
///            :          ||||||
///            :            ||
///            :            ||
/// -B ===========================================>
///            :             :
///            :             :
/// -D ===========================================>
///            X             :
///                          :
///                          X
/// ```
///
/// 如果 +A 和 -B 成功，且 +C 和 -D 失败，则 +Z 的成功才与执行期一致。因此
/// 每次 delta 校验要确认：
///   1. +A 没有 overflow；
///   2. -B 没有低于 0；
///   3. +C 仍然 overflow；
///   4. -D 仍然 underflow。
///
/// +X 不需要额外保存，因为 +A >= +Z，成功边界已经覆盖它。
#[derive(Clone, Hash, Copy, Default, PartialOrd, Ord, PartialEq, Eq)]
pub struct DeltaHistory {
    pub max_achieved_positive_delta: u128,
    pub min_achieved_negative_delta: u128,
    // `min_overflow_positive_delta` 为 None 有两种情况：
    // 1. 本交易 try_add/try_sub 执行期间从未发生 overflow。
    // 2. 发生 overflow 的输入 delta 自身已超过 limit，不需要依赖基值判断。
    pub min_overflow_positive_delta: Option<u128>,
    // `max_underflow_negative_delta` 为 None 有两种情况：
    // 1. 本交易 try_add/try_sub 执行期间从未发生 underflow。
    // 2. 发生 underflow 的输入 delta 自身已低于 -limit，不需要依赖基值判断。
    pub max_underflow_negative_delta: Option<u128>,
}

impl std::fmt::Debug for DeltaHistory {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "history: (")?;
        if let Some(underflow) = self.max_underflow_negative_delta {
            write!(f, "underflow: -{}, ", underflow)?;
        };
        write!(
            f,
            "achieved: [-{}, {}]",
            self.min_achieved_negative_delta, self.max_achieved_positive_delta
        )?;
        if let Some(overflow) = self.min_overflow_positive_delta {
            write!(f, ", overflow: {}", overflow)?;
        };
        Ok(())
    }
}

impl DeltaHistory {
    pub fn new() -> Self {
        DeltaHistory {
            max_achieved_positive_delta: 0,
            min_achieved_negative_delta: 0,
            min_overflow_positive_delta: None,
            max_underflow_negative_delta: None,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.max_achieved_positive_delta == 0
            && self.min_achieved_negative_delta == 0
            && self.min_overflow_positive_delta.is_none()
            && self.max_underflow_negative_delta.is_none()
    }

    /// 记录成功加减后的累计 delta。
    pub fn record_success(&mut self, delta: SignedU128) {
        match delta {
            SignedU128::Positive(value) => {
                self.max_achieved_positive_delta =
                    u128::max(self.max_achieved_positive_delta, value)
            },
            SignedU128::Negative(value) => {
                self.min_achieved_negative_delta =
                    u128::max(self.min_achieved_negative_delta, value)
            },
        }
    }

    fn record_failure(field: &mut Option<u128>, delta: u128) {
        *field = (*field).map_or(Some(delta), |min| Some(u128::min(min, delta)));
    }

    /// 记录一次加法失败产生的 overflow 边界。
    pub fn record_overflow(&mut self, delta: u128) {
        Self::record_failure(&mut self.min_overflow_positive_delta, delta);
    }

    /// 记录一次减法失败产生的 underflow 边界。
    pub fn record_underflow(&mut self, delta: u128) {
        Self::record_failure(&mut self.max_underflow_negative_delta, delta);
    }

    /// 用 `base_value` 校验 aggregator 历史是否仍正确。
    ///
    /// 例如历史曾观察到 `+100`，且 `max_value == 150`，则基值 60 会失败
    /// (`60 + 100 > 150`)，基值 30 会成功。该校验保证如果 `base_value` 是交易前
    /// 起始值，之前所有 try_add/try_sub 的返回值都和执行期一致。
    pub fn validate_against_base_value(
        &self,
        base_value: u128,
        max_value: u128,
    ) -> Result<(), DelayedFieldsSpeculativeError> {
        let math = BoundedMath::new(max_value);
        // 需要同时满足四个条件：
        //     base_value + max_achieved_positive_delta <= self.max_value
        //     base_value >= min_achieved_negative_delta
        //     base_value + min_overflow_positive_delta > self.max_value
        //     base_value < max_underflow_negative_delta
        math.unsigned_add(base_value, self.max_achieved_positive_delta)
            .map_err(|_e| DelayedFieldsSpeculativeError::DeltaApplication {
                base_value,
                max_value,
                delta: SignedU128::Positive(self.max_achieved_positive_delta),
                reason: DeltaApplicationFailureReason::Overflow,
            })?;
        math.unsigned_subtract(base_value, self.min_achieved_negative_delta)
            .map_err(|_e| DelayedFieldsSpeculativeError::DeltaApplication {
                base_value,
                max_value,
                delta: SignedU128::Negative(self.min_achieved_negative_delta),
                reason: DeltaApplicationFailureReason::Underflow,
            })?;

        if let Some(min_overflow_positive_delta) = self.min_overflow_positive_delta {
            if base_value <= max_value - min_overflow_positive_delta {
                return Err(DelayedFieldsSpeculativeError::DeltaApplication {
                    base_value,
                    max_value,
                    delta: SignedU128::Positive(min_overflow_positive_delta),
                    reason: DeltaApplicationFailureReason::ExpectedOverflow,
                });
            }
        }

        if let Some(max_underflow_negative_delta) = self.max_underflow_negative_delta {
            if base_value >= max_underflow_negative_delta {
                return Err(DelayedFieldsSpeculativeError::DeltaApplication {
                    base_value,
                    max_value,
                    delta: SignedU128::Negative(max_underflow_negative_delta),
                    reason: DeltaApplicationFailureReason::ExpectedUnderflow,
                });
            }
        }

        Ok(())
    }

    fn offset_and_merge_min_overflow(
        min_overflow: &Option<u128>,
        prev_delta: &SignedU128,
        prev_min_overflow: &Option<u128>,
        math: &BoundedMath,
    ) -> Result<Option<u128>, DelayedFieldsSpeculativeError> {
        let adjusted_min_overflow = min_overflow.map_or(
            Ok(None),
            // 返回 Result<Option<u128>>：overflow 表示该失败边界可被前序 delta 覆盖，
            // 用 None 表达；underflow 则说明偏移后历史不等价，合并失败。
            |min_overflow| {
                ok_overflow(math.unsigned_add_delta(min_overflow, prev_delta)).map_err(|_| {
                    DelayedFieldsSpeculativeError::DeltaHistoryMergeOffset {
                        target: min_overflow,
                        delta: *prev_delta,
                        max_value: math.get_max_value(),
                        reason:
                            DeltaHistoryMergeOffsetFailureReason::FailureNotExceedingBoundsAnyMore,
                    }
                })
            },
        )?;

        Ok(match (adjusted_min_overflow, prev_min_overflow) {
            (Some(a), Some(b)) => Some(u128::min(a, *b)),
            (a, b) => a.or(*b),
        })
    }

    fn offset_and_merge_max_achieved(
        max_achieved: u128,
        prev_delta: &SignedU128,
        prev_max_achieved: u128,
        math: &BoundedMath,
    ) -> Result<u128, DelayedFieldsSpeculativeError> {
        Ok(
            ok_underflow(math.unsigned_add_delta(max_achieved, prev_delta))
                .map_err(|_| DelayedFieldsSpeculativeError::DeltaHistoryMergeOffset {
                    target: max_achieved,
                    delta: *prev_delta,
                    max_value: math.get_max_value(),
                    reason: DeltaHistoryMergeOffsetFailureReason::AchievedExceedsBounds,
                })?
                .map_or(prev_max_achieved, |value| {
                    u128::max(prev_max_achieved, value)
                }),
        )
    }

    pub fn offset_and_merge_history(
        &self,
        prev_delta: &SignedU128,
        prev_history: &Self,
        max_value: u128,
    ) -> Result<DeltaHistory, DelayedFieldsSpeculativeError> {
        let math = BoundedMath::new(max_value);

        let new_min_overflow = Self::offset_and_merge_min_overflow(
            &self.min_overflow_positive_delta,
            prev_delta,
            &prev_history.min_overflow_positive_delta,
            &math,
        )?;
        // max_underflow 与 min_overflow 对称，只是按相反方向偏移。
        let new_max_underflow = Self::offset_and_merge_min_overflow(
            &self.max_underflow_negative_delta,
            &prev_delta.minus(),
            &prev_history.max_underflow_negative_delta,
            &math,
        )?;

        // new_max_achieved = max(prev_max_achieved, max_achieved + prev_delta)。
        // 调整 max_achieved 时，underflow 表示旧边界更大；overflow 表示成功边界
        // 超过 max_value，合并不能保持顺序语义。
        let new_max_achieved = Self::offset_and_merge_max_achieved(
            self.max_achieved_positive_delta,
            prev_delta,
            prev_history.max_achieved_positive_delta,
            &math,
        )?;

        // new_min_achieved = max(prev_min_achieved, min_achieved - prev_delta)，
        // 与上方逻辑对称，只是偏移方向相反。
        let new_min_achieved = Self::offset_and_merge_max_achieved(
            self.min_achieved_negative_delta,
            &prev_delta.minus(),
            prev_history.min_achieved_negative_delta,
            &math,
        )?;

        if new_min_overflow.is_some_and(|v| v <= new_max_achieved) {
            return Err(
                DelayedFieldsSpeculativeError::DeltaHistoryMergeAchievedAndFailureOverlap {
                    achieved: SignedU128::Positive(new_max_achieved),
                    overflow: SignedU128::Positive(new_min_overflow.unwrap()),
                },
            );
        }
        if new_max_underflow.is_some_and(|v| v <= new_min_achieved) {
            return Err(
                DelayedFieldsSpeculativeError::DeltaHistoryMergeAchievedAndFailureOverlap {
                    achieved: SignedU128::Negative(new_min_achieved),
                    overflow: SignedU128::Negative(new_max_underflow.unwrap()),
                },
            );
        }

        Ok(Self {
            max_achieved_positive_delta: new_max_achieved,
            min_achieved_negative_delta: new_min_achieved,
            min_overflow_positive_delta: new_min_overflow,
            max_underflow_negative_delta: new_max_underflow,
        })
    }

    pub fn stricter_than(&self, other: &DeltaHistory) -> bool {
        self.max_achieved_positive_delta >= other.max_achieved_positive_delta
            && self.min_achieved_negative_delta >= other.min_achieved_negative_delta
            && other.min_overflow_positive_delta.is_none_or(|other_v| {
                self.min_overflow_positive_delta
                    .is_some_and(|self_v| self_v <= other_v)
            })
            && other.max_underflow_negative_delta.is_none_or(|other_v| {
                self.max_underflow_negative_delta
                    .is_some_and(|self_v| self_v <= other_v)
            })
    }
}

pub fn merge_data_and_delta(
    prev_value: u128,
    delta: &SignedU128,
    history: &DeltaHistory,
    max_value: u128,
) -> Result<u128, PanicOr<DelayedFieldsSpeculativeError>> {
    // 先校验当前 delta 历史能否应用到最终基值。
    history.validate_against_base_value(prev_value, max_value)?;
    // 历史校验通过后再应用净 delta；这里失败就是内部不变量问题。
    Ok(expect_ok(
        BoundedMath::new(max_value).unsigned_add_delta(prev_value, delta),
    )?)
}

pub fn merge_two_deltas(
    prev_delta: &SignedU128,
    prev_history: &DeltaHistory,
    next_delta: &SignedU128,
    next_history: &DeltaHistory,
    max_value: u128,
) -> Result<(SignedU128, DeltaHistory), PanicOr<DelayedFieldsSpeculativeError>> {
    let new_history = next_history.offset_and_merge_history(prev_delta, prev_history, max_value)?;
    let new_delta = expect_ok(BoundedMath::new(max_value).signed_add(prev_delta, next_delta))?;
    Ok((new_delta, new_history))
}

#[cfg(test)]
mod test {
    use crate::delta_math::DeltaHistory;
    use claims::{assert_err, assert_ok};

    #[test]
    fn test_change_in_base_value_1() {
        let history = DeltaHistory {
            max_achieved_positive_delta: 300,
            min_achieved_negative_delta: 200,
            min_overflow_positive_delta: None,
            max_underflow_negative_delta: None,
        };
        let max_value = 600;
        assert_ok!(history.validate_against_base_value(200, max_value));
        assert_err!(history.validate_against_base_value(199, max_value));
        assert_ok!(history.validate_against_base_value(300, max_value));
        assert_err!(history.validate_against_base_value(301, max_value));
    }

    #[test]
    fn test_change_in_base_value_2() {
        let history = DeltaHistory {
            max_achieved_positive_delta: 300,
            min_achieved_negative_delta: 0,
            min_overflow_positive_delta: Some(401),
            max_underflow_negative_delta: None,
        };
        let max_value = 600;
        assert_err!(history.validate_against_base_value(199, max_value));
        assert_ok!(history.validate_against_base_value(200, max_value));
        assert_ok!(history.validate_against_base_value(300, max_value));
        assert_err!(history.validate_against_base_value(301, max_value));
    }

    #[test]
    fn test_change_in_base_value_3() {
        let history = DeltaHistory {
            max_achieved_positive_delta: 200,
            min_achieved_negative_delta: 100,
            min_overflow_positive_delta: None,
            max_underflow_negative_delta: Some(201),
        };
        let max_value = 600;
        assert_ok!(history.validate_against_base_value(100, max_value));
        assert_ok!(history.validate_against_base_value(199, max_value));
        assert_ok!(history.validate_against_base_value(200, max_value));
        assert_err!(history.validate_against_base_value(201, max_value));
        assert_err!(history.validate_against_base_value(400, max_value));
    }
}
