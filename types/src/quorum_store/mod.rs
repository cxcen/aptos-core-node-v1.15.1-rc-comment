// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Quorum Store 公共类型。
//!
//! 这里的类型会出现在共识 payload 传播、持久化和恢复路径中。`BatchId` 只负责
//! 在一个 epoch/本地 DB nonce 下标识交易 batch；它不是交易内容哈希，也不能
//! 单独作为 batch 有效性的证明。

use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    fmt::{Display, Formatter},
};

/// Quorum Store 中交易 batch 的唯一标识。
#[derive(
    Copy, Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash, CryptoHasher, BCSCryptoHash,
)]
pub struct BatchId {
    pub id: u64,
    /// 存在 DB 中的 nonce，仅在值不存在时更新：例如 epoch 开始或 DB 被清空。
    /// nonce 更新后 `id` 从 0 重新开始。当前实现使用系统时间，使新 nonce 在排序上
    /// 通常晚于旧 nonce。
    pub nonce: u64,
}

impl BatchId {
    pub fn new(nonce: u64) -> Self {
        Self { id: 0, nonce }
    }

    pub fn new_for_test(id: u64) -> Self {
        Self { id, nonce: 0 }
    }

    pub fn increment(&mut self) {
        self.id += 1;
    }
}

impl PartialOrd<Self> for BatchId {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for BatchId {
    fn cmp(&self, other: &Self) -> Ordering {
        match self.nonce.cmp(&other.nonce) {
            Ordering::Equal => {},
            ordering => return ordering,
        }
        self.id.cmp(&other.id)
    }
}

impl Display for BatchId {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "({}, {})", self.id, self.nonce)
    }
}
