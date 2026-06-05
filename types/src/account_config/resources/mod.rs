// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! account_config 下 Move 资源类型的 Rust 映射。
//!
//! 这些类型通过 `MoveStructType`/`MoveResource` 绑定 Move type tag，并保持与链上 BCS 布局、
//! REST/API 响应和 indexer 解码兼容。注释可以解释边界，但不能改变字段顺序、type tag 或
//! 原始字节含义。

pub mod aggregator;
pub mod any;
pub mod chain_id;
pub mod challenge;
pub mod coin_info;
pub mod coin_store;
pub mod collection;
pub mod collections;
pub mod core_account;
pub mod fixed_supply;
pub mod fungible_asset_metadata;
pub mod fungible_store;
pub mod object;
pub mod pending_claims;
pub mod token;
pub mod token_event_store_v1;
pub mod token_store;
pub mod type_info;
pub mod unlimited_supply;

pub use aggregator::*;
pub use any::*;
pub use chain_id::*;
pub use challenge::*;
pub use coin_info::*;
pub use coin_store::*;
pub use collection::*;
pub use collections::*;
pub use core_account::*;
pub use fixed_supply::*;
pub use fungible_asset_metadata::*;
pub use fungible_store::*;
pub use object::*;
pub use pending_claims::*;
pub use token::*;
pub use token_event_store_v1::*;
pub use token_store::*;
pub use type_info::*;
pub use unlimited_supply::*;
