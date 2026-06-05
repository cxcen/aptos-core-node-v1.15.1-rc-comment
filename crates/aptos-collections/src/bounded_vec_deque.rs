// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::collections::{
    vec_deque::{IntoIter, Iter},
    VecDeque,
};

/// 有固定容量上限的 `VecDeque` 包装。
///
/// 该结构只在单线程所有权下维护内存队列容量。容量满时，新的 push 会从相反方向丢弃一个旧元素，
/// 并通过返回值交给调用方决定是否记录、释放或继续处理；这里不会做 backpressure、阻塞等待或
/// metrics 统计。
#[derive(Clone)]
pub struct BoundedVecDeque<T> {
    inner: VecDeque<T>,
    capacity: usize,
}

impl<T> BoundedVecDeque<T> {
    /// 创建指定容量的队列；容量必须大于 0。
    pub fn new(capacity: usize) -> Self {
        assert!(capacity > 0);
        Self {
            inner: VecDeque::with_capacity(capacity),
            capacity,
        }
    }

    /// 队列长度等于容量时返回 true。
    pub fn is_full(&self) -> bool {
        self.inner.len() == self.capacity
    }

    /// 从尾部插入元素；如果队列已满，会弹出并返回头部最旧元素。
    pub fn push_back(&mut self, item: T) -> Option<T> {
        let oldest = if self.is_full() {
            self.inner.pop_front()
        } else {
            None
        };

        self.inner.push_back(item);
        assert!(self.inner.len() <= self.capacity);
        oldest
    }

    /// 从头部插入元素；如果队列已满，会弹出并返回尾部最旧元素。
    pub fn push_front(&mut self, item: T) -> Option<T> {
        let oldest = if self.is_full() {
            self.inner.pop_back()
        } else {
            None
        };

        self.inner.push_front(item);
        assert!(self.inner.len() <= self.capacity);
        oldest
    }

    /// 按当前队列顺序迭代元素。
    pub fn iter(&self) -> Iter<'_, T> {
        self.inner.iter()
    }

    /// 返回当前元素数量。
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// 队列当前没有元素时返回 true。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

impl<T> IntoIterator for BoundedVecDeque<T> {
    type IntoIter = IntoIter<T>;
    type Item = T;

    fn into_iter(self) -> Self::IntoIter {
        self.inner.into_iter()
    }
}

#[cfg(test)]
mod tests {
    use super::BoundedVecDeque;

    #[test]
    fn test_bounded_vec_deque_capacity() {
        let capacity = 10;
        let mut queue = BoundedVecDeque::new(capacity);
        for i in 0..capacity {
            queue.push_back(i);
        }

        assert!(queue.is_full());

        assert_eq!(queue.push_back(capacity), Some(0));

        assert_eq!(queue.push_front(0), Some(capacity));
    }

    #[test]
    fn test_bounded_vec_deque_iter() {
        let capacity = 10;
        let mut queue = BoundedVecDeque::new(capacity);
        for i in 0..capacity {
            queue.push_back(i);
        }

        for (i, item) in queue.iter().enumerate() {
            assert_eq!(i, *item);
        }

        for (i, item) in queue.into_iter().enumerate() {
            assert_eq!(i, item);
        }
    }
}
