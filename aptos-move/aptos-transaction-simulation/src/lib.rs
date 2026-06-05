// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 交易模拟的统一基础设施。
//!
//! ## 概览
//! 当前 crate 定义了 [`SimulationStateStore`] 这一组状态读写接口，并提供面向不同模拟场景的
//! 轻量实现。它复用 Aptos 的 `StateKey`、`StateValue`、`WriteSet` 和链上配置类型，
//! 但不会把结果提交到生产节点的 AptosDB。
//!
//! 后续如果需要接入 executor，可以在这个边界继续扩展；调用方仍应把这里的状态修改理解为本地
//! overlay，而不是共识确认的 ledger 结果。
//!
//! ## 可用实现
//! - 只读 State View
//!   - [`EmptyStateView`]
//!   - [`EitherStateView`]
//! - 可读写 State Store
//!   - [`InMemoryStateStore`]
//!   - [`DeltaStateStore`]
//!
//! ## 用法
//! 基于交易的模拟建议依赖 [`SimulationStateStore`]：
//! - 调用方可以在本地状态、远端 fork 状态和叠加 delta 之间切换。
//! - 内建的 resource、module 和 on-chain config helper 保持与 VM 使用的状态编码一致。

mod account;
mod genesis;
mod state_store;

pub use account::{
    Account, AccountData, AccountPublicKey, CoinStore, FungibleStore, TransactionBuilder,
};
pub use genesis::GENESIS_CHANGE_SET_HEAD;
pub use state_store::{
    DeltaStateStore, EitherStateView, EmptyStateView, InMemoryStateStore, SimulationStateStore,
};
