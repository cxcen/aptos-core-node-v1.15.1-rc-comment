// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::aggregator::{AggregatorV1Resource, OptionalAggregatorV1Resource};
use crate::{
    state_store::state_key::StateKey,
    write_set::{WriteOp, WriteSet, WriteSetMut},
    CoinType,
};
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::IdentStr,
    language_storage::TypeTag,
    move_resource::{MoveResource, MoveStructType},
};
use serde::{Deserialize, Serialize};
use std::{marker::PhantomData, string::FromUtf8Error};

#[derive(Debug, Serialize, Deserialize)]
/// `0x1::coin::CoinInfo<C>` Move 资源的 Rust 表示。
///
/// 类型参数 `C` 决定 Move type tag；供应量可能由独立 aggregator state key 存储，因此测试和
/// 在 API/indexer 读取时需要同时保留 CoinInfo 与 aggregator 值的 BCS 兼容布局。
pub struct CoinInfoResource<C: CoinType> {
    name: Vec<u8>,
    symbol: Vec<u8>,
    decimals: u8,
    supply: Option<OptionalAggregatorV1Resource>,
    #[serde(skip)]
    phantom_data: PhantomData<C>,
}

impl<C: CoinType> MoveStructType for CoinInfoResource<C> {
    const MODULE_NAME: &'static IdentStr = ident_str!("coin");
    const STRUCT_NAME: &'static IdentStr = ident_str!("CoinInfo");

    fn type_args() -> Vec<TypeTag> {
        vec![C::type_tag()]
    }
}

impl<C: CoinType> MoveResource for CoinInfoResource<C> {}

impl<C: CoinType> CoinInfoResource<C> {
    pub fn symbol(&self) -> Result<String, FromUtf8Error> {
        String::from_utf8(self.symbol.clone())
    }

    pub fn decimals(&self) -> u8 {
        self.decimals
    }

    pub fn supply(&self) -> &Option<OptionalAggregatorV1Resource> {
        &self.supply
    }

    /// 返回新的 CoinInfo 实例。
    ///
    /// 跟踪供应量的 aggregator 会用随机 handle/key 初始化；向 fake data store 添加 CoinInfo 时可用。
    pub fn random(limit: u128) -> Self {
        let handle = AccountAddress::random();
        let key = AccountAddress::random();
        Self::new(handle, key, limit)
    }

    /// 返回新的 CoinInfo 实例；向 fake data store 添加 CoinInfo 时可用。
    pub fn new(handle: AccountAddress, key: AccountAddress, limit: u128) -> Self {
        let aggregator = OptionalAggregatorV1Resource {
            aggregator: Some(AggregatorV1Resource::new(handle, key, limit)),
            integer: None,
        };
        Self {
            name: "AptosCoin".to_string().into_bytes(),
            symbol: "APT".to_string().into_bytes(),
            decimals: 8,
            supply: Some(aggregator),
            phantom_data: PhantomData,
        }
    }

    pub fn supply_aggregator_state_key(&self) -> StateKey {
        self.supply
            .as_ref()
            .unwrap()
            .aggregator
            .as_ref()
            .unwrap()
            .state_key()
    }

    /// 返回与 Move 中创建 CoinInfo 对应的 writeset。
    /// 可传给 data store 以测试 total supply。
    pub fn to_writeset(&self, supply: u128) -> anyhow::Result<WriteSet> {
        let value_state_key = self.supply_aggregator_state_key();
        // 这里将 CoinInfo 和 aggregatable value 分开存储。
        let write_set = vec![
            (
                StateKey::resource_typed::<Self>(&C::coin_info_address())?,
                WriteOp::legacy_modification(bcs::to_bytes(&self).unwrap().into()),
            ),
            (
                value_state_key,
                WriteOp::legacy_modification(bcs::to_bytes(&supply).unwrap().into()),
            ),
        ];
        Ok(WriteSetMut::new(write_set).freeze().unwrap())
    }
}
