// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `MVHashMap` 公开给执行器和 VM 视图的基础类型。
//!
//! 这些类型描述版本号、读取错误、资源组错误以及存储值是否已经完成 delayed field identifier
//! 交换。它们不拥有调度状态，但错误中的 `TxnIndex` 会反馈给 scheduler，用于等待依赖或触发 abort。

use aptos_aggregator::{delta_change_set::DeltaOp, types::DelayedFieldsSpeculativeError};
use aptos_types::{
    error::PanicOr,
    write_set::{TransactionWrite, WriteOpKind},
};
use fail::fail_point;
use move_core_types::value::MoveTypeLayout;
use std::sync::atomic::AtomicU32;
use triomphe::Arc;

pub type AtomicTxnIndex = AtomicU32;
pub type TxnIndex = u32;
pub type Incarnation = u32;

/// 表示区块前存储版本的哨兵错误类型。
///
/// 因此 `Result<Index, StorageVersion>` 可同时表示块内版本 index，或基础存储中的 pre-block 状态。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageVersion;

// TODO：为 `Version` 和 `TxnIndex` 寻找更明确的表示，减少 `Result` 语义上的绕行。
pub type Version = Result<(TxnIndex, Incarnation), StorageVersion>;

#[derive(Debug, PartialEq, Eq)]
pub enum MVGroupError {
    /// 资源组基础内容尚未初始化。
    Uninitialized,
    /// 资源组已初始化，但指定 tag 对应成员不存在。
    TagNotFound,
    /// 读取时发现对其他交易的依赖，需要等待或重试。
    Dependency(TxnIndex),
}

/// 从普通多版本数据读取失败时返回的错误。
#[derive(Debug, PartialEq, Eq)]
pub enum MVDataError {
    /// 没有找到当前交易可见的更早版本。
    Uninitialized,
    /// 读取遇到尚无法解析的 delta。
    Unresolved(DeltaOp),
    /// 读取时发现对其他交易的依赖，需要等待或重试。
    Dependency(TxnIndex),
    /// 应用 delta 失败，当前交易推测执行应失败。
    DeltaApplicationFailure,
}

/// 从普通多版本数据成功读取时返回的结果。
#[derive(Debug, PartialEq, Eq)]
pub enum MVDataOutput<V> {
    /// 已解析 delta 的结果，始终是 `u128`。
    ///
    /// 与普通 `Versioned` 不同，这里直接返回值：`u128` 拷贝便宜，且对值做校验不会遇到 ABA 问题。
    Resolved(u128),
    /// 最后一次可见版本写入的信息。
    ///
    /// 返回版本和带 layout 的值封装，避免在校验路径中无谓拷贝大对象。
    Versioned(Version, ValueWithLayout<V>),
}

// TODO[agg_v2](cleanup)：当 `VersionedAggregators` 从 `MVHashMap` 中拆出后，
// `MVDataError` 与模块相关错误有机会统一并简化。
#[derive(Debug, PartialEq, Eq)]
pub enum MVDelayedFieldsError {
    /// 没有找到当前交易可见的更早 delayed field 条目。
    ///
    /// 典型原因是更早交易创建 aggregator 后 abort，并在重执行时没有重新创建；否则读取 API 本身也无法
    /// 获得该 aggregator ID。后续可记录更多上下文返回给调用方，以减少额外校验。
    NotFound,
    /// 读取时发现对另一笔交易的依赖，返回其 index。
    Dependency(TxnIndex),
    /// 读取过程中在某个交易 index 处应用 delta 失败。
    ///
    /// 失败可能是本应满足限制却越界，也可能是预期越界却未越界。后续可返回受影响 index 帮助调用方优化
    /// invalidation 范围。
    DeltaApplicationFailure,
}

impl MVDelayedFieldsError {
    pub fn from_panic_or(
        err: PanicOr<DelayedFieldsSpeculativeError>,
    ) -> PanicOr<MVDelayedFieldsError> {
        match err {
            PanicOr::CodeInvariantError(e) => PanicOr::CodeInvariantError(e),
            PanicOr::Or(DelayedFieldsSpeculativeError::NotFound(_)) => {
                PanicOr::Or(MVDelayedFieldsError::NotFound)
            },
            PanicOr::Or(_) => PanicOr::Or(MVDelayedFieldsError::DeltaApplicationFailure),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum UnsyncGroupError {
    /// 资源组基础内容尚未初始化。
    Uninitialized,
    /// 资源组已初始化，但指定 tag 对应成员不存在。
    TagNotFound,
}

// 为了把 base value 放在最低 index，同时不与真实交易 index 0 冲突，内部存储时把真实 index 加 1。
// `zero_idx()` 则专门表示 storage/pre-block 版本。
#[derive(PartialEq, Eq, PartialOrd, Ord, Clone, Debug)]
pub(crate) struct ShiftedTxnIndex {
    idx: TxnIndex,
}

impl ShiftedTxnIndex {
    pub fn new(real_idx: TxnIndex) -> Self {
        Self { idx: real_idx + 1 }
    }

    pub(crate) fn idx(&self) -> Result<TxnIndex, StorageVersion> {
        if self.idx > 0 {
            Ok(self.idx - 1)
        } else {
            Err(StorageVersion)
        }
    }

    pub(crate) fn zero_idx() -> Self {
        Self { idx: 0 }
    }
}

// TODO[agg_v2](cleanup)：考虑增加 `DoesntExist` 变体。当前“不存在的值”用 `Deletion` 表示。
#[derive(Debug, PartialEq, Eq)]
pub enum ValueWithLayout<V> {
    // 从存储读取但尚未拿到 layout 时，只能保存原始值。在完成 delayed field identifier 交换前，
    // 该变体不应返回给 VM 用户。
    RawFromStorage(Arc<V>),
    // 已根据可选 layout 对存储值完成交换。`Some(layout)` 表示资源中包含 delayed field；
    // `None` 表示资源没有 delayed field，值本身已经可直接使用。
    Exchanged(Arc<V>, Option<Arc<MoveTypeLayout>>),
}

impl<T> Clone for ValueWithLayout<T> {
    fn clone(&self) -> Self {
        match self {
            ValueWithLayout::RawFromStorage(value) => {
                ValueWithLayout::RawFromStorage(value.clone())
            },
            ValueWithLayout::Exchanged(value, layout) => {
                ValueWithLayout::Exchanged(value.clone(), layout.clone())
            },
        }
    }
}

impl<V: TransactionWrite> ValueWithLayout<V> {
    pub fn write_op_kind(&self) -> WriteOpKind {
        match self {
            ValueWithLayout::RawFromStorage(value) => value.write_op_kind(),
            ValueWithLayout::Exchanged(value, _) => value.write_op_kind(),
        }
    }

    pub fn bytes_len(&self) -> Option<usize> {
        fail_point!("value_with_layout_bytes_len", |_| { Some(10) });
        match self {
            ValueWithLayout::RawFromStorage(value) | ValueWithLayout::Exchanged(value, _) => {
                value.bytes().map(|b| b.len())
            },
        }
    }

    pub fn extract_value_no_layout(&self) -> &V {
        match self {
            ValueWithLayout::RawFromStorage(value) => value.as_ref(),
            ValueWithLayout::Exchanged(value, None) => value.as_ref(),
            ValueWithLayout::Exchanged(_, Some(_)) => panic!("Unexpected layout"),
        }
    }

    /// 返回底层值引用，不关心是否携带 layout。
    ///
    /// 与 `extract_value_no_layout()` 不同，存在 layout 时该方法不会 panic。
    pub fn extract_value(&self) -> &V {
        match self {
            ValueWithLayout::RawFromStorage(value) => value.as_ref(),
            ValueWithLayout::Exchanged(value, _) => value.as_ref(),
        }
    }

    /// 判断该值是否携带 layout，也就是是否包含 delayed field。
    pub fn has_layout(&self) -> bool {
        matches!(self, ValueWithLayout::Exchanged(_, Some(_)))
    }
}

#[derive(Clone, Debug)]
pub enum UnknownOrLayout<'a> {
    Unknown,
    // TODO：改成 `Arc<MoveTypeLayout>`，避免深拷贝 layout。
    Known(Option<&'a MoveTypeLayout>),
}

#[cfg(test)]
pub(crate) mod test {
    use super::*;
    use aptos_aggregator::delta_change_set::serialize;
    use aptos_types::{
        executable::ModulePath,
        state_store::state_value::StateValue,
        write_set::{TransactionWrite, WriteOpKind},
    };
    use bytes::Bytes;
    use claims::{assert_err, assert_ok_eq};
    use move_core_types::{account_address::AccountAddress, identifier::IdentStr};
    use std::{fmt::Debug, hash::Hash};

    #[derive(Clone, Eq, Hash, PartialEq, Debug)]
    pub(crate) struct KeyType<K: Hash + Clone + Debug + Eq>(
        /// 包装测试类型，以便补充 `ModulePath` trait 实现。
        pub K,
    );

    impl<K: Hash + Clone + Eq + Debug> ModulePath for KeyType<K> {
        fn is_module_path(&self) -> bool {
            false
        }

        fn from_address_and_module_name(
            _address: &AccountAddress,
            _module_name: &IdentStr,
        ) -> Self {
            unreachable!("Irrelevant for test")
        }
    }

    #[test]
    fn test_shifted_idx() {
        let zero = ShiftedTxnIndex::zero_idx();
        let shifted_indices: Vec<_> = (0..20).map(ShiftedTxnIndex::new).collect();
        for (i, shifted_idx) in shifted_indices.iter().enumerate() {
            assert_ne!(zero, *shifted_idx);
            for j in 0..i {
                assert_ne!(ShiftedTxnIndex::new(j as TxnIndex), *shifted_idx);
            }
            assert_eq!(ShiftedTxnIndex::new(i as TxnIndex), *shifted_idx);
        }
        assert_eq!(ShiftedTxnIndex::zero_idx(), zero);
        assert_err!(zero.idx());

        for (i, shifted_idx) in shifted_indices.into_iter().enumerate() {
            assert_ok_eq!(shifted_idx.idx(), i as TxnIndex);
        }
    }

    // 默认 kind 为 `Creation`，因为测试中提供资源组 base value 时该语义最自然，且多数测试不关心 kind。
    // 需要覆盖并行资源组提交逻辑的测试可使用专门构造函数设置 kind。
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(crate) struct TestValue {
        bytes: Bytes,
        kind: WriteOpKind,
    }

    impl TestValue {
        pub(crate) fn deletion() -> Self {
            Self {
                bytes: Bytes::new(),
                kind: WriteOpKind::Deletion,
            }
        }

        pub(crate) fn with_kind(value: usize, is_creation: bool) -> Self {
            let mut s = Self::from_u128(value as u128);
            s.kind = if is_creation {
                WriteOpKind::Creation
            } else {
                WriteOpKind::Modification
            };
            s
        }

        pub(crate) fn new(mut seed: Vec<u32>) -> Self {
            seed.resize(4, 0);
            Self {
                bytes: seed.into_iter().flat_map(|v| v.to_be_bytes()).collect(),
                kind: WriteOpKind::Creation,
            }
        }

        pub(crate) fn from_u128(value: u128) -> Self {
            Self {
                bytes: serialize(&value).into(),
                kind: WriteOpKind::Creation,
            }
        }

        pub(crate) fn creation_with_len(len: usize) -> Self {
            Self {
                bytes: vec![100_u8; len].into(),
                kind: WriteOpKind::Creation,
            }
        }

        pub(crate) fn modification_with_len(len: usize) -> Self {
            Self {
                bytes: vec![100_u8; len].into(),
                kind: WriteOpKind::Modification,
            }
        }
    }

    impl TransactionWrite for TestValue {
        fn bytes(&self) -> Option<&Bytes> {
            (!self.bytes.is_empty()).then_some(&self.bytes)
        }

        fn write_op_kind(&self) -> WriteOpKind {
            self.kind.clone()
        }

        fn from_state_value(_maybe_state_value: Option<StateValue>) -> Self {
            unimplemented!("Irrelevant for the test")
        }

        fn as_state_value(&self) -> Option<StateValue> {
            unimplemented!("Irrelevant for the test")
        }

        fn set_bytes(&mut self, bytes: Bytes) {
            self.bytes = bytes;
        }
    }

    // 基于 `txn_idx` 和 incarnation 确定性生成值。
    fn value_for(txn_idx: TxnIndex, incarnation: Incarnation) -> TestValue {
        TestValue::new(vec![txn_idx * 5, txn_idx + incarnation, incarnation * 5])
    }

    // 生成 `value_for(txn_idx, incarnation)` 并包入 `Arc`。
    pub(crate) fn arc_value_for(txn_idx: TxnIndex, incarnation: Incarnation) -> Arc<TestValue> {
        // 基于 `txn_idx` 和 incarnation 确定性生成值。
        Arc::new(value_for(txn_idx, incarnation))
    }

    // 将 `txn_idx` 和 incarnation 对应的测试值转换为 `u128`。
    pub(crate) fn u128_for(txn_idx: TxnIndex, incarnation: Incarnation) -> u128 {
        value_for(txn_idx, incarnation).as_u128().unwrap().unwrap()
    }
}
