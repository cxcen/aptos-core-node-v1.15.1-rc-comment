// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    state_store::{
        hot_state::{LRUEntry, THotStateSlot},
        state_key::StateKey,
        state_value::StateValue,
    },
    transaction::Version,
};
use aptos_crypto::{hash::CryptoHash, HashValue};
use StateSlotKind::*;

/// 表示 state slot 的内容、对应 key，以及该 slot 是否存在于 cold state 和/或 hot state 中。
///
/// 当 slot 从已持久化的 hot state KV DB 加载时，`state_key` 为 `None`，因为该 DB 只存 key hash，
/// 不存完整 key。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct StateSlot {
    state_key: Option<StateKey>,
    kind: StateSlotKind,
}

/// state slot 的变体。
///
/// `value_version` 表示非空值在该版本发生变更。
/// `hot_since_version` 表示热状态中热值/空槽的时间戳，用于决定淘汰顺序。
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum StateSlotKind {
    ColdVacant,
    HotVacant {
        hot_since_version: Version,
        lru_info: LRUEntry<HashValue>,
    },
    ColdOccupied {
        value_version: Version,
        value: StateValue,
    },
    HotOccupied {
        value_version: Version,
        value: StateValue,
        hot_since_version: Version,
        lru_info: LRUEntry<HashValue>,
    },
}

impl StateSlotKind {
    /// 返回替换了 LRU 信息的变体副本。对 cold 变体调用会 panic。
    pub fn with_lru_info(self, lru_info: LRUEntry<HashValue>) -> Self {
        match self {
            StateSlotKind::HotOccupied {
                value_version,
                value,
                hot_since_version,
                ..
            } => StateSlotKind::HotOccupied {
                value_version,
                value,
                hot_since_version,
                lru_info,
            },
            StateSlotKind::HotVacant {
                hot_since_version, ..
            } => StateSlotKind::HotVacant {
                hot_since_version,
                lru_info,
            },
            _ => panic!("with_lru_info called on cold variant"),
        }
    }
}

impl StateSlot {
    pub fn new(state_key: StateKey, kind: StateSlotKind) -> Self {
        Self {
            state_key: Some(state_key),
            kind,
        }
    }

    /// 创建不带 `StateKey` 的 `StateSlot`。
    ///
    /// 该构造用于从 hot state KV DB 加载数据；该 DB 只存 key hash，不存完整 key。
    pub fn new_without_state_key(kind: StateSlotKind) -> Self {
        Self {
            state_key: None,
            kind,
        }
    }

    pub fn state_key(&self) -> Option<&StateKey> {
        self.state_key.as_ref()
    }

    pub fn set_state_key(&mut self, state_key: StateKey) {
        self.state_key = Some(state_key);
    }

    pub fn expect_state_key(&self) -> &StateKey {
        self.state_key
            .as_ref()
            .expect("StateSlot: state_key is None (loaded from DB without key)")
    }

    pub fn kind(&self) -> &StateSlotKind {
        &self.kind
    }

    fn maybe_update_cold_state(&self, min_version: Version) -> Option<Option<&StateValue>> {
        match &self.kind {
            ColdVacant => Some(None),
            HotVacant {
                hot_since_version, ..
            } => {
                if *hot_since_version >= min_version {
                    // TODO(HotState): 在 hot state 与 cold state 完全互斥后重新审视。
                    // 这里无法判断 cold state 是否确实发生删除；即使额外发出一次删除也影响不大。
                    // TODO(HotState): 执行 JMT 更新前查询 base version，用于过滤“空删除”。
                    Some(None)
                } else {
                    None
                }
            },
            ColdOccupied {
                value_version,
                value,
            }
            | HotOccupied {
                value_version,
                value,
                ..
            } => {
                if *value_version >= min_version {
                    // min_version 或之后发生了更新，需要写入。
                    Some(Some(value))
                } else {
                    // min_version 之前缓存的值，忽略。
                    None
                }
            },
        }
    }

    /// 提交 speculative state 到 DB 时，判断是否需要修改 cold JMT。
    pub fn maybe_update_jmt(
        &self,
        min_version: Version,
    ) -> Option<(HashValue, Option<(HashValue, StateKey)>)> {
        // 过滤不携带 cold JMT 变化的 slot，包括那些只因为 LRU 指针更新而变化的 slot。
        let value_opt = self.maybe_update_cold_state(min_version)?;
        let state_key = self.expect_state_key();
        Some((
            *state_key.crypto_hash_ref(),
            value_opt.map(|v| (CryptoHash::hash(v), state_key.clone())),
        ))
    }

    // TODO(HotState): DB 直接返回 cold slot。
    pub fn from_db_get(state_key: StateKey, tuple_opt: Option<(Version, StateValue)>) -> Self {
        let kind = match tuple_opt {
            None => ColdVacant,
            Some((value_version, value)) => ColdOccupied {
                value_version,
                value,
            },
        };
        Self {
            state_key: Some(state_key),
            kind,
        }
    }

    pub fn into_state_value_and_version_opt(self) -> Option<(Version, StateValue)> {
        match self.kind {
            ColdVacant | HotVacant { .. } => None,
            ColdOccupied {
                value_version,
                value,
            }
            | HotOccupied {
                value_version,
                value,
                ..
            } => Some((value_version, value)),
        }
    }

    pub fn into_state_value_opt(self) -> Option<StateValue> {
        match self.kind {
            ColdVacant | HotVacant { .. } => None,
            ColdOccupied { value, .. } | HotOccupied { value, .. } => Some(value),
        }
    }

    pub fn as_state_value_opt(&self) -> Option<&StateValue> {
        match &self.kind {
            ColdVacant | HotVacant { .. } => None,
            ColdOccupied { value, .. } | HotOccupied { value, .. } => Some(value),
        }
    }

    pub fn is_hot(&self) -> bool {
        !self.is_cold()
    }

    pub fn is_cold(&self) -> bool {
        matches!(self.kind, ColdVacant | ColdOccupied { .. })
    }

    pub fn is_occupied(&self) -> bool {
        matches!(self.kind, ColdOccupied { .. } | HotOccupied { .. })
    }

    pub fn size(&self) -> usize {
        match &self.kind {
            ColdVacant | HotVacant { .. } => 0,
            ColdOccupied { value, .. } | HotOccupied { value, .. } => value.size(),
        }
    }

    pub fn hot_since_version_opt(&self) -> Option<Version> {
        match &self.kind {
            ColdVacant | ColdOccupied { .. } => None,
            HotVacant {
                hot_since_version, ..
            }
            | HotOccupied {
                hot_since_version, ..
            } => Some(*hot_since_version),
        }
    }

    pub fn expect_hot_since_version(&self) -> Version {
        self.hot_since_version_opt().expect("expecting hot")
    }

    pub fn refresh(&mut self, version: Version) {
        match &mut self.kind {
            HotOccupied {
                hot_since_version, ..
            }
            | HotVacant {
                hot_since_version, ..
            } => *hot_since_version = version,
            _ => panic!("Should not be called on cold slots."),
        }
    }

    pub fn value_version_opt(&self) -> Option<Version> {
        match &self.kind {
            ColdVacant | HotVacant { .. } => None,
            ColdOccupied { value_version, .. } | HotOccupied { value_version, .. } => {
                Some(*value_version)
            },
        }
    }

    pub fn expect_value_version(&self) -> Version {
        self.value_version_opt().expect("expecting occupied")
    }

    pub fn to_hot(self, hot_since_version: Version) -> Self {
        let kind = match self.kind {
            ColdOccupied {
                value_version,
                value,
            } => HotOccupied {
                value_version,
                value,
                hot_since_version,
                lru_info: LRUEntry::uninitialized(),
            },
            ColdVacant => HotVacant {
                hot_since_version,
                lru_info: LRUEntry::uninitialized(),
            },
            _ => panic!("Should not be called on hot slots."),
        };
        Self {
            state_key: self.state_key,
            kind,
        }
    }

    pub fn to_cold(self) -> Self {
        let kind = match self.kind {
            HotOccupied {
                value_version,
                value,
                ..
            } => ColdOccupied {
                value_version,
                value,
            },
            HotVacant { .. } => ColdVacant,
            _ => panic!("Should not be called on cold slots."),
        };
        Self {
            state_key: self.state_key,
            kind,
        }
    }
}

impl THotStateSlot for StateSlot {
    type Key = HashValue;

    fn prev(&self) -> Option<&Self::Key> {
        match &self.kind {
            HotOccupied { lru_info, .. } | HotVacant { lru_info, .. } => lru_info.prev.as_ref(),
            _ => panic!("Should not be called on cold slots."),
        }
    }

    fn next(&self) -> Option<&Self::Key> {
        match &self.kind {
            HotOccupied { lru_info, .. } | HotVacant { lru_info, .. } => lru_info.next.as_ref(),
            _ => panic!("Should not be called on cold slots."),
        }
    }

    fn set_prev(&mut self, prev: Option<Self::Key>) {
        match &mut self.kind {
            HotOccupied { lru_info, .. } | HotVacant { lru_info, .. } => lru_info.prev = prev,
            _ => panic!("Should not be called on cold slots."),
        }
    }

    fn set_next(&mut self, next: Option<Self::Key>) {
        match &mut self.kind {
            HotOccupied { lru_info, .. } | HotVacant { lru_info, .. } => lru_info.next = next,
            _ => panic!("Should not be called on cold slots."),
        }
    }
}
