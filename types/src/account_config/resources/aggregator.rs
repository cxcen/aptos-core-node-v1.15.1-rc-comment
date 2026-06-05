// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::{state_key::StateKey, table::TableHandle};
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
/// 当前 aggregator 资源的 Rust 表示。
pub struct AggregatorResource<T> {
    value: T,
    max_value: T,
}

impl<T> AggregatorResource<T> {
    pub fn new(value: T, max_value: T) -> Self {
        Self { value, max_value }
    }

    pub fn get(&self) -> &T {
        &self.value
    }

    pub fn set(&mut self, value: T) {
        self.value = value;
    }
}

#[derive(Debug, Serialize, Deserialize)]
/// 表示 aggregator snapshot 资源的 Rust 映射。
pub struct AggregatorSnapshotResource<T> {
    pub value: T,
}

#[derive(Debug, Serialize, Deserialize)]
/// 派生字符串 snapshot 资源的 Rust 表示。
pub struct DerivedStringSnapshotResource {
    value: String,
    padding: Vec<u8>,
}

/// 已废弃：Aggregator Move 结构的 Rust 表示。
#[derive(Debug, Serialize, Deserialize)]
pub struct AggregatorV1Resource {
    handle: AccountAddress,
    key: AccountAddress,
    limit: u128,
}

impl AggregatorV1Resource {
    pub fn new(handle: AccountAddress, key: AccountAddress, limit: u128) -> Self {
        Self { handle, key, limit }
    }

    /// 返回实际值存储位置的 state key。
    pub fn state_key(&self) -> StateKey {
        StateKey::table_item(&TableHandle(self.handle), self.key.as_ref())
    }
}

/// 表示 Integer Move 结构的 Rust 映射。
#[derive(Debug, Serialize, Deserialize)]
pub struct IntegerResource {
    pub value: u128,
    limit: u128,
}

/// 表示 OptionalAggregator Move 结构的 Rust 映射。
#[derive(Debug, Serialize, Deserialize)]
pub struct OptionalAggregatorV1Resource {
    pub aggregator: Option<AggregatorV1Resource>,
    pub integer: Option<IntegerResource>,
}
