// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::aggregator::AggregatorResource;
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    move_resource::{MoveResource, MoveStructType},
};
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize)]
/// `0x1::fungible_asset::ConcurrentSupply` Move 资源的 Rust 表示。
pub struct ConcurrentSupplyResource {
    pub current: AggregatorResource<u128>,
}

impl MoveStructType for ConcurrentSupplyResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("fungible_asset");
    const STRUCT_NAME: &'static IdentStr = ident_str!("ConcurrentSupply");
}

impl MoveResource for ConcurrentSupplyResource {}
