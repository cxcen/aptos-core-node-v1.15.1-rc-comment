// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::{
    state_store::{
        hot_state::LRUEntry,
        state_key::StateKey,
        state_slot::{StateSlot, StateSlotKind},
    },
    transaction::Version,
    write_set::BaseStateOp,
};

#[derive(Clone, Debug)]
pub struct StateUpdateRef<'kv> {
    /// key 被更新的版本；删除也算一次更新。
    pub version: Version,
    pub state_op: &'kv BaseStateOp,
}

impl StateUpdateRef<'_> {
    /// 把状态更新转换成 hot LRU 可插入的结果 slot。
    ///
    /// 注意：返回值中的 `lru_info` 尚未初始化，调用方必须在插入 LRU 链时补齐 prev/next。
    pub fn to_result_slot(&self, state_key: StateKey) -> Option<StateSlot> {
        match self.state_op.clone() {
            BaseStateOp::Creation(value) | BaseStateOp::Modification(value) => {
                Some(StateSlot::new(state_key, StateSlotKind::HotOccupied {
                    value_version: self.version,
                    value,
                    hot_since_version: self.version,
                    lru_info: LRUEntry::uninitialized(),
                }))
            },
            BaseStateOp::Deletion(_) => Some(StateSlot::new(state_key, StateSlotKind::HotVacant {
                hot_since_version: self.version,
                lru_info: LRUEntry::uninitialized(),
            })),
            BaseStateOp::MakeHot => None,
        }
    }
}
