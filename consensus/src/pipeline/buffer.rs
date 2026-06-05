// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::pipeline::hashable::Hashable;
use aptos_crypto::HashValue;
use std::collections::HashMap;

pub struct LinkedItem<T: Hashable> {
    // 用 Option 暂存元素，`take()` 时无需 T: Clone；cursor 仍留在 map 中直到 pop/remove 路径处理。
    elem: Option<T>,
    // 单调递增序号用于判断 key 是否位于给定 cursor 之后，避免从头扫描。
    index: u64,
    next: Option<HashValue>,
}

pub type Cursor = Option<HashValue>;

/// Buffer 实现了有序字典。
///
/// 它同时维护 FIFO 链和 HashValue 索引：链决定 pipeline 顺序，map 允许阶段响应按 block id
/// 找回对应 item。cursor 只是 key，不拥有元素；调用方必须确认 cursor 仍存在，reset 或 head 推进后旧
/// cursor 可能失效。
pub struct Buffer<T: Hashable> {
    map: HashMap<HashValue, LinkedItem<T>>,
    count: u64,
    head: Cursor,
    tail: Cursor,
}

impl<T: Hashable> Buffer<T> {
    pub fn new() -> Self {
        Self {
            map: HashMap::new(),
            count: 0,
            head: None,
            tail: None,
        }
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn head_cursor(&self) -> &Cursor {
        &self.head
    }

    #[cfg(test)]
    pub fn tail_cursor(&self) -> &Cursor {
        &self.tail
    }

    #[allow(clippy::unwrap_used)]
    pub fn push_back(&mut self, elem: T) {
        self.count = self.count.checked_add(1).unwrap();
        let t_hash = elem.hash();
        // 不支持同一 hash 重复入队；重复插入会覆盖 map 项并破坏链表不变量，调用方需保证 block id 唯一。
        self.map.insert(t_hash, LinkedItem {
            elem: Some(elem),
            index: self.count,
            next: None,
        });
        if let Some(tail) = self.tail {
            self.map.get_mut(&tail).unwrap().next = Some(t_hash);
        }
        self.tail = Some(t_hash);
        self.head.get_or_insert(t_hash);
    }

    #[allow(clippy::unwrap_used)]
    pub fn pop_front(&mut self) -> Option<T> {
        self.head.take().map(|head| {
            let mut item = self.map.remove(&head).unwrap();
            let elem = item.elem.take();
            self.head = item.next;
            if self.head.is_none() {
                // 队列清空时必须同时清 tail，否则下一次 push_back 会把新节点接到旧 tail 上。
                self.tail = None;
            }
            elem.unwrap()
        })
    }

    // 工具函数假设 cursor 非空且仍存在于 map 中；这是 buffer manager 在 reset/head 推进后要维护的前置条件。
    #[allow(clippy::unwrap_used)]
    pub fn get_next(&self, cursor: &Cursor) -> Cursor {
        self.map.get(cursor.as_ref().unwrap()).unwrap().next
    }

    #[allow(clippy::unwrap_used)]
    pub fn get(&self, cursor: &Cursor) -> &T {
        self.map
            .get(cursor.as_ref().unwrap())
            .unwrap()
            .elem
            .as_ref()
            .unwrap()
    }

    #[allow(clippy::unwrap_used)]
    pub fn set(&mut self, cursor: &Cursor, new_val: T) {
        self.map
            .get_mut(cursor.as_ref().unwrap())
            .unwrap()
            .elem
            .replace(new_val);
    }

    #[allow(clippy::unwrap_used)]
    pub fn take(&mut self, cursor: &Cursor) -> T {
        self.map
            .get_mut(cursor.as_ref().unwrap())
            .unwrap()
            .elem
            .take()
            .unwrap()
    }

    pub fn exist(&self, cursor: &Cursor) -> bool {
        cursor.is_some_and(|key| self.map.contains_key(&key))
    }

    /// 返回从 `cursor` 开始第一个满足 `compare(item)` 的 item。
    ///
    /// 搜索从 cursor 开始而不是从 head 开始，用于限制阶段推进只能影响当前 root 之后的 item。
    /// 如果 cursor 已因 reset 或 pop 失效，直接返回 None。
    pub fn find_elem_from<F: Fn(&T) -> bool>(&self, cursor: Cursor, compare: F) -> Cursor {
        let mut current = cursor;
        if !self.exist(&cursor) {
            return None;
        }
        while current.is_some() {
            if compare(self.get(&current)) {
                return current;
            }
            current = self.get_next(&current);
        }
        None
    }

    /// 确保通过 key 找到的元素位于 `cursor` 之后。
    ///
    /// `index` 检查保证旧阶段响应不会匹配到 root 之前已经完成/丢弃的 item。
    /// 如果 `cursor` 为 None，该函数返回 None，语义与 `find_elem` 一致。
    pub fn find_elem_by_key(&self, cursor: Cursor, key: HashValue) -> Cursor {
        let cursor_order = self.map.get(cursor.as_ref()?)?.index;
        let item = self.map.get(&key)?;
        if item.index >= cursor_order {
            Some(key)
        } else {
            None
        }
    }
}

// tests
#[cfg(test)]
mod test {
    use super::Buffer;
    use crate::pipeline::hashable::Hashable;
    use aptos_crypto::HashValue;
    use std::fmt::{Debug, Formatter};

    #[derive(PartialEq, Eq)]
    pub struct HashWrapper {
        inner: HashValue,
    }

    impl Debug for HashWrapper {
        fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
            write!(f, "HashWrapper: [{}]", self.inner)
        }
    }

    impl From<u64> for HashWrapper {
        fn from(val: u64) -> Self {
            Self {
                inner: HashValue::from_u64(val),
            }
        }
    }

    impl Hashable for HashWrapper {
        fn hash(&self) -> HashValue {
            self.inner
        }
    }

    #[test]
    fn basics() {
        let mut buffer = Buffer::<HashWrapper>::new();

        // Check empty list behaves right
        assert_eq!(buffer.pop_front(), None);

        // Populate list
        buffer.push_back(HashWrapper::from(1));
        buffer.push_back(HashWrapper::from(2));
        buffer.push_back(HashWrapper::from(3));

        // Check normal removal
        assert_eq!(buffer.pop_front(), Some(HashWrapper::from(1)));
        assert_eq!(buffer.pop_front(), Some(HashWrapper::from(2)));

        // Push some more just to make sure nothing's corrupted
        buffer.push_back(HashWrapper::from(4));
        buffer.push_back(HashWrapper::from(5));

        // Check normal removal
        assert_eq!(buffer.pop_front(), Some(HashWrapper::from(3)));
        assert_eq!(buffer.pop_front(), Some(HashWrapper::from(4)));

        // Check exhaustion
        assert_eq!(buffer.pop_front(), Some(HashWrapper::from(5)));
        assert_eq!(buffer.pop_front(), None);
    }

    #[test]
    fn find() {
        let mut buffer = Buffer::<HashWrapper>::new();
        buffer.push_back(HashWrapper::from(1));
        buffer.push_back(HashWrapper::from(2));
        buffer.push_back(HashWrapper::from(3));

        // look for 1 (succeed)
        let res_1 = buffer.find_elem_by_key(*buffer.head_cursor(), HashValue::from_u64(1));
        assert_eq!(buffer.get(&res_1), &HashWrapper::from(1));
        // look for 4 (fail)
        let res_no_4 = buffer.find_elem_by_key(*buffer.head_cursor(), HashValue::from_u64(4));
        assert!(res_no_4.is_none());
        // look for 1 after (or on) the tail (fail)
        let res_no_1 = buffer.find_elem_by_key(*buffer.tail_cursor(), HashValue::from_u64(1));
        assert!(res_no_1.is_none());

        // look for 2 (succeed)
        let res_2 =
            buffer.find_elem_from(*buffer.head_cursor(), |item| item == &HashWrapper::from(2));
        assert_eq!(buffer.get(&res_2), &HashWrapper::from(2));
        // look for 5 (fail)
        let res_no_5 =
            buffer.find_elem_from(*buffer.head_cursor(), |item| item == &HashWrapper::from(5));
        assert!(res_no_5.is_none());
        // look for 2 after (or on) the tail (fail)
        let res_no_2 =
            buffer.find_elem_from(*buffer.tail_cursor(), |item| item == &HashWrapper::from(2));
        assert!(res_no_2.is_none());
    }

    #[test]
    fn get_set_take() {
        let mut buffer = Buffer::<HashWrapper>::new();
        buffer.push_back(HashWrapper::from(1));
        buffer.push_back(HashWrapper::from(2));
        buffer.push_back(HashWrapper::from(3));

        // test get
        assert_eq!(buffer.get(buffer.head_cursor()), &HashWrapper::from(1));
        assert_eq!(buffer.get(buffer.tail_cursor()), &HashWrapper::from(3));

        // test set
        let tail = *buffer.tail_cursor();
        buffer.set(&tail, HashWrapper::from(5));
        assert_eq!(buffer.get(buffer.tail_cursor()), &HashWrapper::from(5));

        // test take
        let head = *buffer.head_cursor();
        assert_eq!(buffer.take(&head), HashWrapper::from(1));
    }
}
