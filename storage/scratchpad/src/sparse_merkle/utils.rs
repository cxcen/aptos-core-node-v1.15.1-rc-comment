// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::sparse_merkle::HashValueRef;
use aptos_crypto::HashValue;

/// 返回 hashed state key 所属 shard。
///
/// 当前 scratchpad/JMT shard 以第一个 nibble 划分，因此 shard id 是 key hash 的第 0 个
/// nibble。
pub fn get_state_shard_id(key: &HashValue) -> u8 {
    key.nibble(0)
}

/// `cond=true` 时交换两个泛型值，常用于按某一 bit 决定左右子树参数。
pub(crate) fn swap_if<T>(first: T, second: T, cond: bool) -> (T, T) {
    if cond {
        (second, first)
    } else {
        (first, second)
    }
}

/// 在已按 key hash 字典序排序的 updates 中，返回给定 depth 上第一个 bit 为 1 的下标。
///
/// 返回值可直接作为左右子树更新切分点：`[..idx]` 进入左子树，`[idx..]` 进入右子树。
pub(crate) fn partition<T>(updates: &[(impl HashValueRef, T)], depth: usize) -> usize {
    if let Some(first) = updates.first() {
        updates.iter().skip(1).for_each(|u| {
            debug_assert!(
                u.0.hash_ref().common_prefix_bits_len(*first.0.hash_ref()) >= depth,
                "The first {depth} bits must be the same."
            );
        });
    }
    // 找到第一个在当前 depth 上走右子树的 update。
    updates.partition_point(|u| !u.0.hash_ref().bit(depth))
}
