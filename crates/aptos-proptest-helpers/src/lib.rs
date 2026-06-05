// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]
//! Aptos 测试中复用的 proptest 辅助结构。
//!
//! 该 crate 只服务测试、benchmark 和语料生成。这里的随机选择来自 proptest 的 `Index` 或
//! `TestRunner`，不应被视为生产路径的安全随机数或协议正确性来源。

#[cfg(test)]
mod unit_tests;

mod growing_subset;
mod repeat_vec;
mod value_generator;

pub use crate::{
    growing_subset::GrowingSubset, repeat_vec::RepeatVec, value_generator::ValueGenerator,
};
use crossbeam::thread;
use proptest::sample::Index as PropIndex;
use proptest_derive::Arbitrary;
use std::{
    any::Any,
    collections::BTreeSet,
    ops::{Deref, Index as OpsIndex},
};

/// 使用更大的栈创建一个临时线程并在其中执行闭包。
///
/// 某些复杂 proptest value tree 在生成或 shrink 时可能消耗大量栈空间。该 helper 让测试作者
/// 能够局部放大栈，而不改变整个测试进程的线程配置。
///
/// 典型用法是包裹 closure 风格的 proptest 调用：
///
/// ```
/// use proptest::prelude::*;
/// use aptos_proptest_helpers::with_stack_size;
///
/// with_stack_size(4 * 1024 * 1024, || proptest!(|(x in 0usize..128)| {
///     // 在这里写断言。
///     prop_assert!(x >= 0 && x < 128);
/// }));
/// ```
pub fn with_stack_size<'a, F, T>(size: usize, f: F) -> Result<T, Box<dyn Any + 'static + Send>>
where
    F: FnOnce() -> T + Send + 'a,
    T: Send + 'a,
{
    thread::scope(|s| {
        let handle = s.builder().stack_size(size).spawn(|_| f()).map_err(|err| {
            let any: Box<dyn Any + 'static + Send> = Box::new(err);
            any
        })?;
        handle.join()
    })?
}

/// 给定上界 `max` 和一组 [`Index`](proptest::sample::Index)，从 `[0, max)` 中均匀地选取
/// 不重复整数。
///
/// 如果 `indexes_len` 大于 `max`，最多返回所有合法 index。
///
/// 该函数实现 Robert Floyd F2 algorithm 的 0-based 变体，用于无放回采样。
pub fn pick_idxs<T, P>(max: usize, indexes: &T, indexes_len: usize) -> Vec<usize>
where
    T: OpsIndex<usize, Output = P> + ?Sized,
    P: AsRef<PropIndex>,
{
    // 这里是 Robert Floyd F2 algorithm 的 0-based 版本。
    let mut selected = BTreeSet::new();
    let to_select = indexes_len.min(max);
    for (iter_idx, choice) in ((max - to_select)..max).enumerate() {
        // 原算法中的 RandInt(1, J) 表示闭区间 [1, choice]；PropIndex::index 选择的是
        // [0, upper) 中的值，因此传入 choice + 1 才覆盖相同数量的候选，并避免 choice 为 0 时 panic。
        let idx = indexes[iter_idx].as_ref().index(choice + 1);
        if !selected.insert(idx) {
            selected.insert(choice);
        }
    }
    selected.into_iter().collect()
}

/// 给定上界 `max` 和一段 [`Index`](proptest::sample::Index)，从 `[0, max)` 中均匀地选取
/// 不重复整数。
///
/// 如果 `Index` 数量大于 `max`，最多返回所有合法 index。
///
/// 该函数实现 Robert Floyd F2 algorithm 的 0-based 变体，用于无放回采样。
#[inline]
pub fn pick_slice_idxs(max: usize, indexes: &[impl AsRef<PropIndex>]) -> Vec<usize> {
    pick_idxs(max, indexes, indexes.len())
}

/// 对 `proptest` [`Index`][proptest::sample::Index] 的薄包装，使其可以通过 `AsRef` 传入 helper。
///
/// Rust 标准库没有 `impl<T> AsRef<T> for T` 的 blanket impl，因此 `&[PropIndex]` 不能直接匹配
/// `&[impl AsRef<PropIndex>]`。该包装只解决类型适配问题，不改变 proptest 的随机选择语义。
#[derive(Arbitrary, Clone, Copy, Debug)]
pub struct Index(PropIndex);

impl AsRef<PropIndex> for Index {
    fn as_ref(&self) -> &PropIndex {
        &self.0
    }
}

impl Deref for Index {
    type Target = PropIndex;

    fn deref(&self) -> &PropIndex {
        &self.0
    }
}
