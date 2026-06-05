// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::hash::Hash;

pub mod caches;

/// 单个 cache entry，包含 key、value 以及按字节估算的大小。
#[derive(Clone, Debug)]
pub struct SizedCacheEntry<K, V> {
    pub key: K,
    pub value: V,
    pub size_in_bytes: usize,
}

/// 固定容量 cache 的 trait，并跟踪 entry 大小。
///
/// cache 只是性能辅助层；命中、淘汰或覆盖都不应改变调用方对上层数据正确性的判断。
pub trait SizedCache<K, V>: Send + Sync {
    /// 获取指定 key 的 entry；未命中时返回 [`None`]。
    fn get(&self, key: &K) -> Option<SizedCacheEntry<K, V>>;

    /// 插入给定 key-value 及其大小，并返回实际写入的 cache index。
    fn insert_with_size(&self, key: K, value: V, size_in_bytes: usize) -> usize;

    /// 淘汰指定 key 对应槽位中的 value。
    fn evict(&self, key: &K) -> Option<SizedCacheEntry<K, V>>;

    /// 返回当前 cache 中 entry 的总大小。
    fn total_size(&self) -> usize;

    /// 返回 cache 一次最多可容纳的 item 数。
    fn capacity(&self) -> usize;
}

/// 存储 key-value pair 的 cache helper trait。
pub trait Cache<K, V>: Send + Sync
where
    K: Eq + Hash + Clone + Send + Sync,
    V: Clone + Send + Sync,
{
    /// 获取指定 key 的 value；未命中时返回 [`None`]。
    fn get(&self, key: &K) -> Option<V>;

    /// 插入给定 key-value pair；如果底层插入失败则 panic。
    fn insert(&self, key: K, value: V);

    /// 返回当前 cache 的总大小。
    fn total_size(&self) -> usize;
}
