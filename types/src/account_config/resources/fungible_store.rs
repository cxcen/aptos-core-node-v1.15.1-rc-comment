// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::aggregator::AggregatorResource;
use crate::account_address::create_derived_object_address;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::IdentStr,
    move_resource::{MoveResource, MoveStructType},
};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};

pub fn primary_apt_store(address: AccountAddress) -> AccountAddress {
    create_derived_object_address(address, AccountAddress::TEN)
}

/// 账户下保存的 fungible asset 余额资源。
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct FungibleStoreResource {
    pub metadata: AccountAddress,
    pub balance: u64,
    pub frozen: bool,
}

impl FungibleStoreResource {
    pub fn new(metadata: AccountAddress, balance: u64, frozen: bool) -> Self {
        Self {
            metadata,
            balance,
            frozen,
        }
    }

    pub fn new_apt(balance: u64, frozen: bool) -> Self {
        Self::new(AccountAddress::TEN, balance, frozen)
    }

    pub fn metadata(&self) -> AccountAddress {
        self.metadata
    }

    pub fn balance(&self) -> u64 {
        self.balance
    }

    pub fn frozen(&self) -> bool {
        self.frozen
    }
}

impl MoveStructType for FungibleStoreResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("fungible_asset");
    const STRUCT_NAME: &'static IdentStr = ident_str!("FungibleStore");
}

impl MoveResource for FungibleStoreResource {}

/// 并发 fungible balance 资源的 Rust 表示。
#[derive(Debug, Serialize, Deserialize)]
pub struct ConcurrentFungibleBalanceResource {
    /// 表示 fungible metadata 对应的余额。
    balance: AggregatorResource<u64>,
}

impl ConcurrentFungibleBalanceResource {
    pub fn new(balance: u64) -> Self {
        Self {
            balance: AggregatorResource::new(balance, u64::MAX),
        }
    }

    pub fn balance(&self) -> u64 {
        *self.balance.get()
    }
}

impl MoveStructType for ConcurrentFungibleBalanceResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("fungible_asset");
    const STRUCT_NAME: &'static IdentStr = ident_str!("ConcurrentFungibleBalance");
}

impl MoveResource for ConcurrentFungibleBalanceResource {}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, Default)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 表示 coin 到 fungible asset 的迁移标记资源。
pub struct MigrationFlag {
    // 受 1 字节空结构体这一“特性”影响，这里用 dummy 字段保持布局。
    dummy: bool,
}

impl MoveStructType for MigrationFlag {
    const MODULE_NAME: &'static IdentStr = ident_str!("coin");
    const STRUCT_NAME: &'static IdentStr = ident_str!("MigrationFlag");
}

impl MoveResource for MigrationFlag {}
