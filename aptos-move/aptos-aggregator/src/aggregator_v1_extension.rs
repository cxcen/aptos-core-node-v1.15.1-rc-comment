// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aggregator V1 的交易内扩展状态。
//!
//! V1 aggregator 的真实值存在 table item 里；native 执行 `add`/`sub` 时通常只记录
//! 正负 delta 和 `DeltaHistory`，直到 Move 代码显式读取或执行器把交易输出最终化时
//! 才从 resolver 读取 storage 基值并物化。overflow/underflow 会映射成 Move VM abort
//! sub-status（`EADD_OVERFLOW`/`ESUB_UNDERFLOW`）；找不到 storage 值或历史不变量破坏
//! 则是 VM extension error / invariant violation，不能当作用户级 abort。

use crate::{
    bounded_math::{BoundedMath, SignedU128},
    delta_math::DeltaHistory,
    resolver::AggregatorV1Resolver,
    types::{DelayedFieldsSpeculativeError, DeltaApplicationFailureReason},
};
use aptos_types::{
    error::expect_ok,
    state_store::{state_key::StateKey, table::TableHandle},
    PeerId,
};
use move_binary_format::errors::{PartialVMError, PartialVMResult};
use move_core_types::vm_status::StatusCode;
use std::collections::{BTreeMap, BTreeSet};

/// `Addition` 超过 aggregator `limit` 时返回给 Move 的 abort code。
pub(crate) const EADD_OVERFLOW: u64 = 0x02_0001;

/// `Subtraction` 低于 0 时返回给 Move 的 abort code。
pub(crate) const ESUB_UNDERFLOW: u64 = 0x02_0002;

#[derive(Debug, Clone, Hash, Eq, PartialEq, Ord, PartialOrd)]
pub struct AggregatorID(pub StateKey);

impl AggregatorID {
    pub fn new(handle: TableHandle, key: PeerId) -> Self {
        let state_key = StateKey::table_item(&handle, key.as_ref());
        AggregatorID(state_key)
    }

    pub fn as_state_key(&self) -> &StateKey {
        &self.0
    }

    pub fn into_state_key(self) -> StateKey {
        self.0
    }
}

/// 交易内每个 aggregator 实例的状态。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AggregatorState {
    // 已物化出确定值，后续读写不再依赖 storage 基值。
    Data,
    // 只记录相对 storage 基值的非负 delta。
    PositiveDelta,
    // 只记录相对 storage 基值的负 delta。
    NegativeDelta,
}

/// 单个 V1 aggregator 在当前交易内的内部表示。
#[derive(Debug)]
pub struct Aggregator {
    // `state == Data` 时是确定值；delta 状态时是 delta 的绝对值。
    value: u128,
    // 标记 `value` 应按确定值、正 delta 还是负 delta 解释。
    state: AggregatorState,
    // aggregator 的上界；应用到基值后超过它时必须产生 overflow abort。
    // TODO: 当前下界固定为 0，所以只需要一个 `u128` 上界。若以后支持自定义下界
    // 或更复杂的后置条件，应抽出独立结构表达。
    max_value: u128,
    // delta 状态下记录执行期见过的成功/失败边界；已知确定值时不需要历史。
    history: Option<DeltaHistory>,
}

impl Aggregator {
    /// 在一次 `add`/`sub` 成功后记录当前累计 delta。
    /// 历史用于最终化时验证换成真实 storage 基值后，所有 try_add/try_sub 的
    /// 成功/失败结果仍和推测执行一致。
    fn record(&mut self) {
        if let Some(history) = self.history.as_mut() {
            match self.state {
                AggregatorState::PositiveDelta => {
                    history.record_success(SignedU128::Positive(self.value))
                },
                AggregatorState::NegativeDelta => {
                    history.record_success(SignedU128::Negative(self.value))
                },
                AggregatorState::Data => {
                    unreachable!("history is not tracked when aggregator knows its value")
                },
            }
        }
    }

    /// 用 storage 中读取到的 `base_value` 校验历史边界。
    ///
    /// 例如历史曾成功达到 `+100` 且 `max_value == 150`，则基值 60 会变成
    /// `60 + 100 > 150` 并触发 overflow abort，而基值 30 可以通过。这里返回的
    /// `ABORTED` 是 Move VM abort；其它推测错误会继续作为 VM extension 层错误传播。
    fn validate_history(&self, base_value: u128) -> PartialVMResult<()> {
        let history = self
            .history
            .as_ref()
            .expect("History should be set for validation");

        // 通过重放历史边界来确认后置条件没有变化：曾成功的加减仍必须成功，
        // 曾失败的 overflow/underflow 仍必须失败。

        if let Err(e) = history.validate_against_base_value(base_value, self.max_value) {
            match e {
                DelayedFieldsSpeculativeError::DeltaApplication {
                    reason: DeltaApplicationFailureReason::Overflow,
                    ..
                } => {
                    return Err(abort_error("overflow", EADD_OVERFLOW));
                },
                DelayedFieldsSpeculativeError::DeltaApplication {
                    reason: DeltaApplicationFailureReason::Underflow,
                    ..
                } => {
                    return Err(abort_error("underflow", ESUB_UNDERFLOW));
                },
                _ => Err(e)?,
            }
        }

        Ok(())
    }

    /// 执行 V1 aggregator 加法。
    ///
    /// native 已经从 Move 栈按逆序弹出参数并扣 gas；这里只处理数值和历史。
    /// 若确定值或 delta 越界，调用者会收到 `EADD_OVERFLOW` 对应的 VM abort。
    pub fn add(&mut self, value: u128) -> PartialVMResult<()> {
        let math = BoundedMath::new(self.max_value);
        match self.state {
            AggregatorState::Data => {
                // 已知确定值时直接加，不需要记录 delta history。
                self.value = math
                    .unsigned_add(self.value, value)
                    .map_err(addition_v1_error)?;
                return Ok(());
            },
            AggregatorState::PositiveDelta => {
                // 正 delta 上继续加，成功后要记录执行期达到的新边界。
                self.value = math
                    .unsigned_add(self.value, value)
                    .map_err(addition_v1_error)?;
            },
            AggregatorState::NegativeDelta => {
                // 负 delta 加正数可能跨过 0：若当前是 -X、输入 +Y，
                // X <= Y 时转成 +(Y-X)，否则仍是 -(X-Y)。
                if self.value <= value {
                    self.value = expect_ok(math.unsigned_subtract(value, self.value))?;
                    self.state = AggregatorState::PositiveDelta;
                } else {
                    self.value = expect_ok(math.unsigned_subtract(self.value, value))?;
                }
            },
        }

        // 记录本次加法对累计 delta 历史的影响。
        self.record();
        Ok(())
    }

    /// 执行 V1 aggregator 减法。
    ///
    /// 这里保持下界 0 和上界 `max_value` 的语义。低于 0 会映射为
    /// `ESUB_UNDERFLOW` VM abort；内部状态组合不可能发生时才是 invariant violation。
    pub fn sub(&mut self, value: u128) -> PartialVMResult<()> {
        let math = BoundedMath::new(self.max_value);
        match self.state {
            AggregatorState::Data => {
                // 已知确定值时直接减并检查不低于 0；确定值状态不需要历史。
                self.value = math
                    .unsigned_subtract(self.value, value)
                    .map_err(subtraction_v1_error)?;
                return Ok(());
            },
            AggregatorState::PositiveDelta => {
                // 正 delta 减数可能跨过 0：若当前是 +X、输入 -Y，
                // X >= Y 时仍为 +(X-Y)，否则转成 -(Y-X)。
                if self.value >= value {
                    self.value = math
                        .unsigned_subtract(self.value, value)
                        .map_err(subtraction_v1_error)?;
                } else {
                    // 先检查负 delta 的绝对值不超过上界，避免 max_value=10 时记录 -10000。
                    // TODO: 可评估是否让 `subtraction` 也直接理解 `max_value`。
                    math.unsigned_subtract(self.max_value, value)
                        .map_err(subtraction_v1_error)?;

                    self.value = math
                        .unsigned_subtract(value, self.value)
                        .map_err(subtraction_v1_error)?;
                    self.state = AggregatorState::NegativeDelta;
                }
            },
            AggregatorState::NegativeDelta => {
                // 负 delta 再减数等价于增加绝对值；若超过 `max_value`，返回 underflow。
                self.value = math
                    .unsigned_add(self.value, value)
                    .map_err(subtraction_v1_error)?;
            },
        }

        // 记录本次减法对累计 delta 历史的影响。
        self.record();
        Ok(())
    }

    /// 读取并物化 aggregator 当前值。
    ///
    /// 读取会把 delta 状态转成 `Data`：先通过 resolver 读取 storage 基值，再用
    /// `DeltaHistory` 校验推测路径，最后应用正/负 delta。storage 缺失是 VM
    /// extension error；历史校验失败可能转成 Move abort；已验证后仍失败则说明
    /// 内部不变量损坏。
    pub fn read_and_materialize(
        &mut self,
        resolver: &dyn AggregatorV1Resolver,
        id: &AggregatorID,
    ) -> PartialVMResult<u128> {
        // 已经物化过则直接返回，避免重复读取 storage。
        if self.state == AggregatorState::Data {
            return Ok(self.value);
        }

        // delta 状态必须读取 storage 基值再应用；若读取不到，说明推测执行路径
        // 和状态视图不一致，用 VM_EXTENSION_ERROR 中止本次执行。
        let value_from_storage = resolver
            .get_aggregator_v1_value(&id.0)
            .map_err(|e| {
                extension_error(format!("Could not find the value of the aggregator: {}", e))
            })?
            .ok_or_else(|| {
                extension_error(format!(
                    "Could not read from deleted aggregator at {:?}",
                    id
                ))
            })?;

        // 先校验历史，再应用 delta；校验通过后这里的加减不应再失败。
        self.validate_history(value_from_storage)?;
        let math = BoundedMath::new(self.max_value);
        match self.state {
            AggregatorState::PositiveDelta => {
                self.value = math
                    .unsigned_add(value_from_storage, self.value)
                    .expect("Validated delta cannot overflow");
            },
            AggregatorState::NegativeDelta => {
                self.value = math
                    .unsigned_subtract(value_from_storage, self.value)
                    .expect("Validated delta cannot underflow");
            },
            AggregatorState::Data => {
                unreachable!("Materialization only happens in Delta state")
            },
        }

        // 物化后切换到确定值状态，并丢弃 delta history。
        self.state = AggregatorState::Data;
        self.history = None;
        Ok(self.value)
    }

    /// 拆出内部字段，供交易输出构造和测试检查使用。
    pub fn into(self) -> (u128, AggregatorState, u128, Option<DeltaHistory>) {
        (self.value, self.state, self.max_value, self.history)
    }
}

/// 单笔交易内所有 V1 aggregator 的扩展状态。
///
/// 这里区分本交易新建、销毁和已访问的 aggregator。执行器最终化时会根据这些集合
/// 生成对应的 write op 或删除操作；在此之前 VM native 不直接提交 storage。
#[derive(Default)]
pub struct AggregatorData {
    // 当前交易新建的 aggregator id；若同一交易内又销毁，可据此消除无效输出。
    new_aggregators: BTreeSet<AggregatorID>,
    // 当前交易销毁的旧 aggregator id。
    destroyed_aggregators: BTreeSet<AggregatorID>,
    // 当前交易访问过或新建的 aggregator 实例。
    aggregators: BTreeMap<AggregatorID, Aggregator>,
}

impl AggregatorData {
    /// 返回指定 `id` 和 `max_value` 的交易内 aggregator。
    ///
    /// 若当前交易尚未初始化该 Rust 扩展对象，会创建一个 `PositiveDelta(+0)`，
    /// 表示后续操作先以 delta 形式累积；这里的“实例”指 Rust 结构，不是 Move 资源本身。
    pub fn get_aggregator(
        &mut self,
        id: AggregatorID,
        max_value: u128,
    ) -> PartialVMResult<&mut Aggregator> {
        let aggregator = self.aggregators.entry(id).or_insert(Aggregator {
            value: 0,
            state: AggregatorState::PositiveDelta,
            max_value,
            history: Some(DeltaHistory::new()),
        });
        Ok(aggregator)
    }

    /// 返回当前交易触达的 aggregator 数量，供 gas/限制逻辑读取。
    pub fn num_aggregators(&self) -> u128 {
        self.aggregators.len() as u128
    }

    /// 在当前交易内创建新的 aggregator。
    ///
    /// 新建值从 0 开始且确定存在，因此直接进入 `Data` 状态，不需要 resolver 基值。
    pub fn create_new_aggregator(&mut self, id: AggregatorID, max_value: u128) {
        let aggregator = Aggregator {
            value: 0,
            state: AggregatorState::Data,
            max_value,
            history: None,
        };
        self.aggregators.insert(id.clone(), aggregator);
        self.new_aggregators.insert(id);
    }

    /// 删除当前交易中的 aggregator。
    ///
    /// 若同一交易内新建又删除，不生成 storage 副作用；否则记录为最终输出中的删除。
    pub fn remove_aggregator(&mut self, id: AggregatorID) {
        // 从交易内访问表移除，后续不再使用该扩展对象。
        self.aggregators.remove(&id);

        if self.new_aggregators.contains(&id) {
            // 本交易内新建又销毁，最终 change set 中不需要写入或删除。
            self.new_aggregators.remove(&id);
        } else {
            // 旧 aggregator 被删除，最终输出阶段需要生成删除。
            self.destroyed_aggregators.insert(id);
        }
    }

    /// 拆出交易内 aggregator 状态，交给 VM 输出构造阶段。
    pub fn into(
        self,
    ) -> (
        BTreeSet<AggregatorID>,
        BTreeSet<AggregatorID>,
        BTreeMap<AggregatorID, Aggregator>,
    ) {
        (
            self.new_aggregators,
            self.destroyed_aggregators,
            self.aggregators,
        )
    }
}

pub(crate) fn addition_v1_error<T>(_err: T) -> PartialVMError {
    abort_error("overflow", EADD_OVERFLOW)
}

pub(crate) fn subtraction_v1_error<T>(_err: T) -> PartialVMError {
    abort_error("underflow", ESUB_UNDERFLOW)
}

/// 构造 Move 级 VM abort。
///
/// V1 加减法的 overflow/underflow 属于 Move native 的用户可见 abort，需要携带
/// sub-status；这和 `VM_EXTENSION_ERROR` 或 `code_invariant_error` 的内部错误不同。
fn abort_error(message: impl ToString, code: u64) -> PartialVMError {
    PartialVMError::new(StatusCode::ABORTED)
        .with_message(message.to_string())
        .with_sub_status(code)
}

/// 构造 VM 扩展错误。
///
/// 这类错误表示 resolver/storage/扩展状态不满足 native 执行前提，不是 Move abort code。
pub fn extension_error(message: impl ToString) -> PartialVMError {
    PartialVMError::new(StatusCode::VM_EXTENSION_ERROR).with_message(message.to_string())
}

// ================================= Tests =================================

#[cfg(test)]
mod test {
    use super::*;
    use crate::{aggregator_v1_id_for_test, FakeAggregatorView};
    use claims::{assert_err, assert_ok};

    #[test]
    fn test_materialize_not_in_storage() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();

        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(300), 700)
            .expect("Get aggregator failed");
        assert_err!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(700)));
    }

    #[test]
    fn test_materialize_known() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();
        aggregator_data.create_new_aggregator(aggregator_v1_id_for_test(200), 200);

        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(200), 200)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.add(100));
        assert_ok!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(200)));
        assert_eq!(aggregator.value, 100);
    }

    #[test]
    fn test_materialize_overflow() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();

        // +0 to +400 satisfies <= 600 and is ok, but materialization fails
        // with 300 + 400 > 600!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.add(400));
        assert_err!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(600)));
    }

    #[test]
    fn test_materialize_underflow() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();

        // +0 to -400 is ok, but materialization fails with 300 - 400 < 0!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.add(400));
        assert_err!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(600)));
    }

    #[test]
    fn test_materialize_non_monotonic_1() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();

        // +0 to +400 to +0 is ok, but materialization fails since we had 300 + 400 > 600!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.add(400));
        assert_ok!(aggregator.sub(300));
        assert_eq!(aggregator.value, 100);
        assert_eq!(aggregator.state, AggregatorState::PositiveDelta);
        assert_err!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(600)));
    }

    #[test]
    fn test_materialize_non_monotonic_2() {
        let resolver = FakeAggregatorView::default();
        let mut aggregator_data = AggregatorData::default();

        // +0 to -301 to -300 is ok, but materialization fails since we had 300 - 301 < 0!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.sub(301));
        assert_ok!(aggregator.add(1));
        assert_eq!(aggregator.value, 300);
        assert_eq!(aggregator.state, AggregatorState::NegativeDelta);
        assert_err!(aggregator.read_and_materialize(&resolver, &aggregator_v1_id_for_test(600)));
    }

    #[test]
    fn test_add_overflow() {
        let mut aggregator_data = AggregatorData::default();

        // +0 to +800 > 600!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_err!(aggregator.add(800));

        // 0 + 300 > 200!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(200), 200)
            .expect("Get aggregator failed");
        assert_err!(aggregator.add(300));
    }

    #[test]
    fn test_sub_underflow() {
        let mut aggregator_data = AggregatorData::default();
        aggregator_data.create_new_aggregator(aggregator_v1_id_for_test(200), 200);

        // +0 to -601 is impossible!
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_err!(aggregator.sub(601));

        // Similarly, we cannot subtract anything from 0...
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(200), 200)
            .expect("Get aggregator failed");
        assert_err!(aggregator.sub(2));
    }

    #[test]
    fn test_commutative() {
        let mut aggregator_data = AggregatorData::default();

        // +200 -300 +50 +300 -25 +375 -600.
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(600), 600)
            .expect("Get aggregator failed");
        assert_ok!(aggregator.add(200));
        assert_ok!(aggregator.sub(300));

        assert_eq!(aggregator.value, 100);
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .max_achieved_positive_delta,
            200
        );
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .min_achieved_negative_delta,
            100
        );
        assert_eq!(aggregator.state, AggregatorState::NegativeDelta);

        assert_ok!(aggregator.add(50));
        assert_ok!(aggregator.add(300));
        assert_ok!(aggregator.sub(25));

        assert_eq!(aggregator.value, 225);
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .max_achieved_positive_delta,
            250
        );
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .min_achieved_negative_delta,
            100
        );
        assert_eq!(aggregator.state, AggregatorState::PositiveDelta);

        assert_ok!(aggregator.add(375));
        assert_ok!(aggregator.sub(600));

        assert_eq!(aggregator.value, 0);
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .max_achieved_positive_delta,
            600
        );
        assert_eq!(
            aggregator
                .history
                .as_ref()
                .unwrap()
                .min_achieved_negative_delta,
            100
        );
        assert_eq!(aggregator.state, AggregatorState::PositiveDelta);
    }

    #[test]
    #[should_panic]
    fn test_history_validation_in_data_state() {
        let mut aggregator_data = AggregatorData::default();

        // Validation panics if history is not set. This is an invariant
        // violation and should never happen.
        aggregator_data.create_new_aggregator(aggregator_v1_id_for_test(200), 200);
        let aggregator = aggregator_data
            .get_aggregator(aggregator_v1_id_for_test(200), 200)
            .expect("Getting an aggregator should succeed");
        aggregator
            .validate_history(0)
            .expect("Should not be called because validation panics");
    }

    #[test]
    fn test_history_validation_in_delta_state() {
        let mut aggregator_data = AggregatorData::default();

        // Some aggregator with a max_value of 100 in a delta state.
        let id = aggregator_v1_id_for_test(100);
        let aggregator = aggregator_data
            .get_aggregator(id, 100)
            .expect("Getting an aggregator should succeed");

        // Aggregator of +0 with minimum of -50 and maximum of +50.
        aggregator.add(50).unwrap();
        aggregator.sub(100).unwrap();
        aggregator.add(50).unwrap();

        // Valid history: 50+50-100+50.
        assert_ok!(aggregator.validate_history(50));

        // Underflow and overflow are unvalidated.
        assert_err!(aggregator.validate_history(49));
        assert_err!(aggregator.validate_history(51));
    }
}
