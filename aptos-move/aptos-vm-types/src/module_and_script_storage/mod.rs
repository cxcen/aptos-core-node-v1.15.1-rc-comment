// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos 对 Move VM code storage 的适配。
//!
//! Move VM loader 需要同时解析 modules 和 scripts，并依赖 runtime environment、state view
//! 以及本地 verified-code cache。该模块把 Aptos 的 `StateView` 包装成 Move VM 可用的
//! module/script storage，同时保留 module metadata 的不计量读取入口，供 execution output
//! 和 storage pricing 使用。

pub mod code_storage;
pub mod module_storage;

mod state_view_adapter;
pub use state_view_adapter::{AptosCodeStorageAdapter, AsAptosCodeStorage};
