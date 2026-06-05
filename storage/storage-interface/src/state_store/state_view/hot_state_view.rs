// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::HashValue;
use aptos_types::state_store::state_slot::StateSlot;

/// hot state store 的读取视图。
///
/// hot state 是 cold state 之上的覆盖层，用 key hash 索引。调用方读取 state 时通常先查
/// speculative delta，再查 hot state，最后才在固定版本的 cold DB 中读取。
pub trait HotStateView: Send + Sync {
    fn get_state_slot(&self, key_hash: &HashValue) -> Option<StateSlot>;
}

pub struct EmptyHotState;

impl HotStateView for EmptyHotState {
    fn get_state_slot(&self, _key_hash: &HashValue) -> Option<StateSlot> {
        None
    }
}
