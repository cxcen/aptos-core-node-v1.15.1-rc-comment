// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use proptest::sample::Index;
use std::iter::FromIterator;

/// 随索引单调增长的测试用子集视图。
///
/// 创建时调用方一次性提供全集，每个元素带一个排序 key。`advance_to` 会把所有 key 小于目标值的
/// 元素纳入当前子集；子集只能增长，不能回退或删除。该结构用于构造 proptest 场景中的阶段性可选项，
/// 不代表生产数据结构中的权限或状态过滤。
///
/// `GrowingSubset` 通过 [`pick_item`][GrowingSubset::pick_item] 和
/// [`pick_value`][GrowingSubset::pick_value] 使用 proptest 的 `Index` 从当前子集中选取元素。
///
/// # Examples
///
/// ```
/// use aptos_proptest_helpers::GrowingSubset;
/// let items = vec![(1, "a"), (3, "c"), (2, "b"), (2, "d")];
/// let mut subset: GrowingSubset<_, _> = items.into_iter().collect();
///
/// assert_eq!(subset.total_len(), 4);
/// assert_eq!(subset.len(), 0);
/// assert_eq!(subset.current(), &[]);
///
/// subset.advance_to(&2);
/// assert_eq!(subset.len(), 1);
/// assert_eq!(subset.current(), &[(1, "a")]);
///
/// subset.advance_to(&4);
/// assert_eq!(subset.len(), 4);
/// assert_eq!(subset.current(), &[(1, "a"), (2, "b"), (2, "d"), (3, "c")]);
///
/// subset.advance_to(&5);
/// assert_eq!(subset.len(), 4);
/// assert_eq!(subset.current(), &[(1, "a"), (2, "b"), (2, "d"), (3, "c")]);
/// ```
#[derive(Clone, Debug)]
pub struct GrowingSubset<Ix, T> {
    // items 必须按 index 升序排列；构造函数负责排序，advance_to 依赖该不变量线性推进。
    items: Vec<(Ix, T)>,
    current_pos: usize,
}

/// 从 `(index, value)` 迭代器构造 `GrowingSubset`。
///
/// 输入不需要预排序；构造过程会按 index 升序排列，重复 index 保留原有相对顺序不作去重。
impl<Ix, T> FromIterator<(Ix, T)> for GrowingSubset<Ix, T>
where
    Ix: Ord,
{
    fn from_iter<I>(iter: I) -> Self
    where
        I: IntoIterator<Item = (Ix, T)>,
    {
        let mut items: Vec<_> = iter.into_iter().collect();
        // 排序是 current_pos 能用单个游标表示当前子集边界的前提。
        items.sort_by(|x, y| x.0.cmp(&y.0));
        Self {
            items,
            current_pos: 0,
        }
    }
}

impl<Ix, T> GrowingSubset<Ix, T>
where
    Ix: Ord,
{
    /// 返回当前子集中的元素数量。
    ///
    /// 全集大小见 [`total_len`](GrowingSubset::total_len)。
    pub fn len(&self) -> usize {
        self.current_pos
    }

    /// 当前子集没有元素时返回 true。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 返回全集中的元素数量。
    ///
    /// 该值在 `GrowingSubset` 创建后保持不变。
    pub fn total_len(&self) -> usize {
        self.items.len()
    }

    /// 返回当前子集的切片视图。
    pub fn current(&self) -> &[(Ix, T)] {
        &self.items[0..self.current_pos]
    }

    /// 使用给定 [`Index`](proptest::sample::Index) 从当前子集中选取一个 `(index, value)`。
    pub fn pick_item(&self, index: &Index) -> &(Ix, T) {
        index.get(self.current())
    }

    /// 使用给定 [`Index`](proptest::sample::Index) 从当前子集中选取一个 value。
    pub fn pick_value(&self, index: &Index) -> &T {
        &self.pick_item(index).1
    }

    /// 将当前子集推进到给定 index。
    ///
    /// 调用结束后，当前子集包含所有 index 小于 `to_idx` 的元素。重复 index 会一起纳入。
    ///
    /// 该方法预期随时间使用更大的 index 调用；如果传入更小的 index，已经纳入的元素不会被移除。
    pub fn advance_to(&mut self, to_idx: &Ix) {
        let len = self.items.len();
        while self.current_pos < len {
            let (idx, _) = &self.items[self.current_pos];
            if idx >= to_idx {
                break;
            }
            self.current_pos += 1;
        }
    }
}
