// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{event::EventHandle, CoinType};
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    language_storage::TypeTag,
    move_resource::{MoveResource, MoveStructType},
};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::marker::PhantomData;

/// 账户下保存的余额资源，不绑定具体 `CoinType`。
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct CoinStoreResourceUntyped {
    coin: u64,
    frozen: bool,
    deposit_events: EventHandle,
    withdraw_events: EventHandle,
}

impl CoinStoreResourceUntyped {
    pub fn coin(&self) -> u64 {
        self.coin
    }

    pub fn frozen(&self) -> bool {
        self.frozen
    }

    pub fn deposit_events(&self) -> &EventHandle {
        &self.deposit_events
    }

    pub fn withdraw_events(&self) -> &EventHandle {
        &self.withdraw_events
    }
}

// 将和 "key" 相关的类型信息拆出，避免在不需要时要求 CoinInfoResource 带类型。
#[derive(Debug, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// `0x1::coin::CoinStore<C>` Move 资源的 Rust 表示。
///
/// 类型参数 `C` 决定 Move type tag；字段布局保持与链上 BCS、API 和 indexer 读取兼容。
pub struct CoinStoreResource<C: CoinType> {
    coin: u64,
    frozen: bool,
    deposit_events: EventHandle,
    withdraw_events: EventHandle,
    #[serde(skip)]
    phantom_data: PhantomData<C>,
}

impl<C: CoinType> CoinStoreResource<C> {
    pub fn new(
        coin: u64,
        frozen: bool,
        deposit_events: EventHandle,
        withdraw_events: EventHandle,
    ) -> Self {
        Self {
            coin,
            frozen,
            deposit_events,
            withdraw_events,
            phantom_data: PhantomData,
        }
    }

    pub fn coin(&self) -> u64 {
        self.coin
    }

    pub fn set_coin(&mut self, coin: u64) {
        self.coin = coin;
    }

    pub fn frozen(&self) -> bool {
        self.frozen
    }

    pub fn deposit_events(&self) -> &EventHandle {
        &self.deposit_events
    }

    pub fn deposit_events_mut(&mut self) -> &mut EventHandle {
        &mut self.deposit_events
    }

    pub fn withdraw_events(&self) -> &EventHandle {
        &self.withdraw_events
    }

    pub fn withdraw_events_mut(&mut self) -> &mut EventHandle {
        &mut self.withdraw_events
    }
}

impl<C: CoinType> MoveStructType for CoinStoreResource<C> {
    const MODULE_NAME: &'static IdentStr = ident_str!("coin");
    const STRUCT_NAME: &'static IdentStr = ident_str!("CoinStore");

    fn type_args() -> Vec<TypeTag> {
        vec![C::type_tag()]
    }
}

impl<C: CoinType> MoveResource for CoinStoreResource<C> {}
