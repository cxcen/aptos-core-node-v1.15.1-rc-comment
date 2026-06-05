// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    state_store::{
        state_slot::{StateSlot, StateSlotKind},
        state_value::StateValue,
    },
    transaction::Version,
};
use aptos_crypto::{
    hash::{CryptoHash, CryptoHasher},
    HashValue,
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq)]
/// 热状态 LRU 链表中的相邻指针。
pub struct LRUEntry<K> {
    /// 比当前条目略新的 key；最新条目为 `None`。
    pub prev: Option<K>,
    /// 比当前条目略旧的 key；最旧条目为 `None`。
    pub next: Option<K>,
}

impl<K> LRUEntry<K> {
    pub fn uninitialized() -> Self {
        Self {
            prev: None,
            next: None,
        }
    }
}

pub trait THotStateSlot {
    type Key;

    /// 返回热状态中比当前条目略新的 key。
    fn prev(&self) -> Option<&Self::Key>;
    /// 返回热状态中比当前条目略旧的 key。
    fn next(&self) -> Option<&Self::Key>;

    fn set_prev(&mut self, prev: Option<Self::Key>);
    fn set_next(&mut self, next: Option<Self::Key>);
}

/// 会被哈希进热状态 Merkle tree 的值。
///
/// `hot_since_version` 决定热状态淘汰顺序；`value` 为 `None` 表示热状态中缓存的是空槽。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, BCSCryptoHash, CryptoHasher)]
pub struct HotStateValue {
    /// `Some` 表示已占用，`None` 表示空槽。
    value: Option<StateValue>,
    hot_since_version: Version,
}

impl HotStateValue {
    pub fn new(value: Option<StateValue>, hot_since_version: Version) -> Self {
        Self {
            value,
            hot_since_version,
        }
    }

    pub fn hot_since_version(&self) -> Version {
        self.hot_since_version
    }

    pub fn value_opt(&self) -> Option<&StateValue> {
        self.value.as_ref()
    }

    pub fn clone_from_slot(slot: &StateSlot) -> Self {
        match slot.kind() {
            StateSlotKind::HotOccupied {
                value,
                hot_since_version,
                ..
            } => Self::new(Some(value.clone()), *hot_since_version),
            StateSlotKind::HotVacant {
                hot_since_version, ..
            } => Self::new(None, *hot_since_version),
            _ => panic!("Must be hot slot"),
        }
    }
}

/// 基于引用的 `HotStateValue` 版本，用于避免 clone `StateValue`。
///
/// 其哈希结果与等价的 `HotStateValue` 完全一致，确保 owned/borrowed 两条路径不会改变热状态
/// Merkle tree 的哈希边界。
#[derive(Serialize)]
pub struct HotStateValueRef<'a> {
    value: Option<&'a StateValue>,
    hot_since_version: Version,
}

impl<'a> HotStateValueRef<'a> {
    pub fn new(value: Option<&'a StateValue>, hot_since_version: Version) -> Self {
        Self {
            value,
            hot_since_version,
        }
    }

    pub fn from_slot(slot: &'a StateSlot) -> Self {
        match slot.kind() {
            StateSlotKind::HotOccupied {
                value,
                hot_since_version,
                ..
            } => Self::new(Some(value), *hot_since_version),
            StateSlotKind::HotVacant {
                hot_since_version, ..
            } => Self::new(None, *hot_since_version),
            _ => panic!("Must be hot slot"),
        }
    }
}

impl CryptoHash for HotStateValueRef<'_> {
    type Hasher = HotStateValueHasher;

    fn hash(&self) -> HashValue {
        let mut state = Self::Hasher::default();
        bcs::serialize_into(&mut state, &self)
            .expect("BCS serialization of HotStateValueRef should not fail");
        state.finish()
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        state_store::{
            hot_state::{HotStateValue, HotStateValueRef},
            state_value::StateValue,
        },
        transaction::Version,
    };
    use aptos_crypto::hash::CryptoHash;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn test_hot_state_value_ref_hash(
            state_value in any::<StateValue>(),
            hot_since_version in any::<Version>(),
        ) {
            let owned = HotStateValue::new(Some(state_value.clone()), hot_since_version);
            let borrowed = HotStateValueRef::new(Some(&state_value), hot_since_version);
            assert_eq!(owned.hash(), borrowed.hash());

            let owned_none = HotStateValue::new(None, hot_since_version);
            let borrowed_none = HotStateValueRef::new(None, hot_since_version);
            assert_eq!(owned_none.hash(), borrowed_none.hash());
        }
    }
}
