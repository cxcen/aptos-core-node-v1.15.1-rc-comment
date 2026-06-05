// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{SizedCache, SizedCacheEntry};
use parking_lot::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

type CacheEntry<T> = SizedCacheEntry<usize, T>;
type CacheEntryLock<T> = Mutex<Option<CacheEntry<T>>>;

const DEFAULT_MAX_NUM_CACHE_ITEMS: usize = 1_000_000;

/// 使用 mutex 同步访问 entry 的 in-memory cache。
///
/// 该 cache 面向 indexing 场景设计，底层是固定大小数组；key 会通过 `key % capacity`
/// 映射到槽位，因此不同 key 可能覆盖同一槽位。它只提供缓存能力，不保证上层状态的完整性或
/// 正确性。
///
/// ## 示例
///
/// 该 in-memory cache 可作为支持乱序插入的基础结构，并配合确定性的外部淘汰策略使用，例如
/// 淘汰最小值。行为如下：
///
/// 1. 用容量 9、淘汰阈值 5 初始化 cache。
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// |   |   |   |   |   |   |   |   |   |
/// +---+---+---+---+---+---+---+---+---+
/// ```
///
/// 2. 插入 5 → `5 % 9 = 5` → `cache[5] = 5`
/// * 当前占用为 1
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// |   |   |   |   |   | 5 |   |   |   |
/// +---+---+---+---+---+---+---+---+---+
/// ```
///
/// 3. 插入 6、7、8
/// * 当前占用为 4
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// |   |   |   |   |   | 5 | 6 | 7 | 8 |
/// +---+---+---+---+---+---+---+---+---+
/// ```
///
/// 4. 插入 9 → `9 % 9 = 0` → `cache[0] = 9`
/// * 当前占用为 5，达到阈值
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// | 9 |   |   |   |   | 5 | 6 | 7 | 8 |
/// +---+---+---+---+---+---+---+---+---+
/// ```
///
/// 5. 插入 11 → `11 % 9 = 2` → `cache[2] = 11`
///    淘汰 5 → `5 % 9 = 5` → `cache[5] = None`
/// * 当前占用为 5
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// | 9 |   | 11|   |   |   | 6 | 7 | 8 |
/// +---+---+---+---+---+---+---+---+---+
/// ```
///
/// 6. 插入 10 → `10 % 9 = 1` → `cache[1] = 10`
///    淘汰 6 → `6 % 9 = 6` → `cache[6] = None`
/// * 当前占用为 5
/// ```text
/// +---+---+---+---+---+---+---+---+---+
/// | 9 | 10| 11|   |   |   |   | 7 | 8 |
/// +---+---+---+---+---+---+---+---+---+
/// ```
#[derive(Debug)]
pub struct SyncMutexCache<T: Send + Sync + Clone> {
    cache: Box<[CacheEntryLock<T>]>,
    capacity: usize,
    size: AtomicUsize,
}

impl<T> SyncMutexCache<T>
where
    T: Send + Sync + Clone,
{
    /// 使用给定容量初始化 [`SyncMutexCache`]。
    pub fn with_capacity(capacity: usize) -> Self {
        let mut buffer = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            buffer.push(Mutex::new(None));
        }

        Self {
            cache: buffer.into_boxed_slice(),
            capacity,
            size: AtomicUsize::new(0),
        }
    }
}

impl<T> Default for SyncMutexCache<T>
where
    T: Send + Sync + Clone,
{
    fn default() -> Self {
        Self::with_capacity(DEFAULT_MAX_NUM_CACHE_ITEMS)
    }
}

impl<T> SizedCache<usize, T> for SyncMutexCache<T>
where
    T: Send + Sync + Clone,
{
    fn get(&self, key: &usize) -> Option<CacheEntry<T>> {
        let index = *key % self.capacity;
        let lock = self.cache[index].lock();
        lock.clone()
    }

    fn insert_with_size(&self, key: usize, value: T, size_in_bytes: usize) -> usize {
        let index = key % self.capacity;
        let mut lock = self.cache[index].lock();

        // 先移除被覆盖 entry 的大小，再计入新 entry 大小。
        if let Some(prev) = &*lock {
            self.size.fetch_sub(prev.size_in_bytes, Ordering::Relaxed);
        }

        // 更新该 index 上的 cache entry。
        self.size.fetch_add(size_in_bytes, Ordering::Relaxed);
        *lock = Some(SizedCacheEntry {
            key,
            value,
            size_in_bytes,
        });

        index
    }

    fn evict(&self, key: &usize) -> Option<CacheEntry<T>> {
        let index = *key % self.capacity;
        let mut lock = self.cache[index].lock();

        // 更新 cache size，并清空该 index 上的 entry。
        if let Some(prev) = lock.take() {
            self.size.fetch_sub(prev.size_in_bytes, Ordering::Relaxed);
            return Some(prev);
        }
        None
    }

    fn total_size(&self) -> usize {
        self.size.load(Ordering::Relaxed)
    }

    fn capacity(&self) -> usize {
        self.capacity
    }
}
