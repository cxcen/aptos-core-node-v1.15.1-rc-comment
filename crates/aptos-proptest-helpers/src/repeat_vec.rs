// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pick_slice_idxs;
use proptest::sample::Index;
use std::iter;

/// 高效表示“重复元素逻辑向量”的测试辅助结构。
///
/// 内部只保存每次插入的元素一份，以及该元素在逻辑向量中的起始位置。这样可以把很大的逻辑候选集
/// 暴露给 proptest 的 index 选择，而不用实际复制大量相同元素。
///
/// 该结构不做去重，也不是 set 或 multiset；相等的元素如果多次插入，会作为不同物理条目处理。
///
/// 该类型只服务测试数据生成，不应作为生产路径的压缩容器或持久化格式使用。
///
/// # Examples
///
/// ```
/// use aptos_proptest_helpers::RepeatVec;
///
/// let mut repeat_vec = RepeatVec::new();
/// repeat_vec.extend("a", 10); // 逻辑上插入 10 个 "a"。
/// repeat_vec.extend("b", 20); // 逻辑上插入 20 个 "b"。
/// assert_eq!(repeat_vec.get(0), Some((&"a", 0))); // 返回逻辑位置 0 的 "a"。
/// assert_eq!(repeat_vec.get(5), Some((&"a", 5))); // 返回逻辑位置 5 的 "a"。
/// assert_eq!(repeat_vec.get(10), Some((&"b", 0))); // 返回逻辑位置 10 的 "b"，offset 为 0。
/// assert_eq!(repeat_vec.get(20), Some((&"b", 10))); // 返回逻辑位置 20 的 "b"，offset 为 10。
/// assert_eq!(repeat_vec.get(30), None); // 超出逻辑数组末尾。
/// ```
///
/// 该结构不关心插入项是否相等。
///
/// ```
/// use aptos_proptest_helpers::RepeatVec;
///
/// let mut repeat_vec = RepeatVec::new();
/// repeat_vec.extend("a", 10); // 逻辑上插入 10 个 "a"。
/// repeat_vec.extend("a", 20); // 逻辑上再插入 20 个 "a"。
/// assert_eq!(repeat_vec.get(0), Some((&"a", 0)));
/// assert_eq!(repeat_vec.get(5), Some((&"a", 5)));
/// assert_eq!(repeat_vec.get(10), Some((&"a", 0))); // 这里指向第二次插入的 "a"。
/// ```
#[derive(Clone, Debug, Default, Eq, Hash, PartialEq)]
pub struct RepeatVec<T> {
    // tuple 的第一个元素是该物理条目在逻辑向量中的起始位置；items 中不保存零长度条目。
    items: Vec<(usize, T)>,
    len: usize,
}

impl<T> RepeatVec<T> {
    /// 创建空的 `RepeatVec`。
    pub fn new() -> Self {
        Self {
            items: vec![],
            len: 0,
        }
    }

    /// 创建空的 `RepeatVec`，并为物理条目预留容量。
    pub fn with_capacity(capacity: usize) -> Self {
        Self {
            items: Vec::with_capacity(capacity),
            len: 0,
        }
    }

    /// 返回逻辑元素数量，而不是物理条目数量。
    #[inline]
    pub fn len(&self) -> usize {
        self.len
    }

    /// 如果没有逻辑元素，返回 true。
    ///
    /// # Examples
    ///
    /// ```
    /// use aptos_proptest_helpers::RepeatVec;
    ///
    /// let mut repeat_vec = RepeatVec::new();
    ///
    /// // 此时 RepeatVec 没有逻辑元素。
    /// assert!(repeat_vec.is_empty());
    ///
    /// // 添加 0 个逻辑副本后仍然为空。
    /// repeat_vec.extend("a", 0);
    /// assert!(repeat_vec.is_empty());
    ///
    /// // 添加非零个逻辑副本后不再为空。
    /// repeat_vec.extend("b", 1);
    /// assert!(!repeat_vec.is_empty());
    /// ```
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// 在逻辑尾部追加 `size` 个 `item` 副本。
    pub fn extend(&mut self, item: T, size: usize) {
        // 跳过零长度条目，维持 items 中不存在零长度物理条目的不变量。
        if size > 0 {
            self.items.push((self.len, item));
            self.len += size;
        }
    }

    /// 删除给定逻辑 index 指向的一个元素，并通过更新起始位置把后续元素左移。
    ///
    /// 越界 index 不产生效果。
    pub fn remove(&mut self, index: usize) {
        self.remove_all(iter::once(index))
    }

    /// 删除给定逻辑 index 集合指向的元素，并通过更新起始位置把后续元素左移。
    ///
    /// 越界 index 会被忽略；重复 index 会先去重。
    pub fn remove_all(&mut self, logical_indexes: impl IntoIterator<Item = usize>) {
        let mut logical_indexes: Vec<_> = logical_indexes.into_iter().collect();
        logical_indexes.sort_unstable();
        logical_indexes.dedup();
        self.remove_all_impl(logical_indexes)
    }

    fn remove_all_impl(&mut self, logical_indexes: Vec<usize>) {
        // # 说明
        //
        // * 这里显得较长，是因为删除逻辑需要同时维护物理条目和逻辑 index 的映射。
        // * 复杂度不可避免地与物理条目数线性相关。若要降低常数，可以实现类似 skip-list 的
        //   ChunkedRepeatVec<T>，例如用 RepeatVec<RepeatVec<T>> 加胶水逻辑分层。

        // 单独拆出实现，减少泛型单态化代码量。
        let first = match logical_indexes.first() {
            Some(first) => *first,
            None => {
                // 没有要删除的 index。
                return;
            },
        };
        if first >= self.len() {
            // 最小 index 已经越界，后续 index 也都越界。
            return;
        }

        let first_idx = match self.binary_search(first) {
            Ok(exact_idx) => {
                // 正好落在某个物理条目的第 0 个逻辑副本。
                exact_idx
            },
            Err(start_idx) => {
                // binary_search 返回的是逻辑元素之后的物理 index；从前一个物理条目开始处理。
                start_idx - 1
            },
        };

        // decrease 同时表示已经删除的逻辑元素数，以及 logical_indexes 中当前扫描位置。
        let mut decrease = 0;

        let new_items = {
            let mut items = self.items.drain(first_idx..).peekable();
            let mut new_items = vec![];

            while let Some((current_logical_idx_old, current_elem)) = items.next() {
                let current_logical_idx_new = current_logical_idx_old - decrease;

                let next_logical_idx_old = items.peek().map_or(self.len, |&(idx, _)| idx);

                // 删除直到下一个物理条目起点前的所有逻辑 index，或直到待删 index 耗尽。
                while let Some(remove_idx) = logical_indexes.get(decrease) {
                    if *remove_idx < next_logical_idx_old {
                        decrease += 1;
                    } else {
                        break;
                    }
                }

                let next_logical_idx_new = next_logical_idx_old - decrease;
                assert!(
                    next_logical_idx_new >= current_logical_idx_new,
                    "too many items removed from next"
                );

                // 丢弃零长度物理条目，维持 items 不保存零长度元素的不变量。
                if next_logical_idx_new > current_logical_idx_new {
                    new_items.push((current_logical_idx_new, current_elem));
                }
            }
            new_items
        };

        self.items.extend(new_items);
        self.len -= decrease;
    }

    /// 返回逻辑位置 `at` 对应的物理元素引用，以及相对该物理条目起点的 offset。
    pub fn get(&self, at: usize) -> Option<(&T, usize)> {
        if at >= self.len {
            return None;
        }
        match self.binary_search(at) {
            Ok(exact_idx) => Some((&self.items[exact_idx].1, 0)),
            Err(start_idx) => {
                // start_idx 不可能为 0：逻辑 index 从 0 开始，且 items[0].0 总是 0。
                let start_val = &self.items[start_idx - 1];
                let offset = at - start_val.0;
                Some((&start_val.1, offset))
            },
        }
    }

    /// 使用给定 [`Index`](proptest::sample::Index) 从逻辑向量中均匀选取不重复 index。
    pub fn pick_uniform_indexes(&self, indexes: &[impl AsRef<Index>]) -> Vec<usize> {
        pick_slice_idxs(self.len(), indexes)
    }

    /// 使用给定 [`Index`](proptest::sample::Index) 从逻辑向量中均匀选取元素和 offset。
    pub fn pick_uniform(&self, indexes: &[impl AsRef<Index>]) -> Vec<(&T, usize)> {
        pick_slice_idxs(self.len(), indexes)
            .into_iter()
            .map(|idx| {
                self.get(idx)
                    .expect("indexes picked should always be in range")
            })
            .collect()
    }

    #[inline]
    fn binary_search(&self, at: usize) -> Result<usize, usize> {
        self.items.binary_search_by_key(&at, |(start, _)| *start)
    }

    /// 检查并断言 `RepeatVec` 的内部不变量，仅用于测试。
    #[cfg(test)]
    pub(crate) fn assert_invariants(&self) {
        for window in self.items.windows(2) {
            let (idx1, idx2) = match window {
                [(idx1, _), (idx2, _)] => (*idx1, *idx2),
                _ => panic!("wrong window size"),
            };
            assert!(idx1 < idx2, "no zero-length elements");
        }
        match self.items.last() {
            Some(&(idx, _)) => {
                assert!(
                    idx < self.len,
                    "length must be greater than last element's start"
                );
            },
            None => {
                assert_eq!(self.len, 0, "empty RepeatVec");
            },
        }
    }
}

// RepeatVec 不能实现 std::ops::Index<usize>：Index 的返回类型必须是引用，而这里的 get()
// 动态计算得到的是 (&T, usize)，不是内部直接存放的 &(T, usize)。
