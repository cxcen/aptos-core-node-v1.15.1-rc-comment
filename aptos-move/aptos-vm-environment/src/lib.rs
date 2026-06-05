// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos VM runtime environment 的装配入口。
//!
//! 本 crate 把链上 `StateView` 中的 feature flags、timed features、gas schedule、storage gas
//! parameters、native function table 和 production `VMConfig` 组合成可复用的执行环境。

pub mod environment;
pub mod gas;
pub mod natives;
pub mod prod_configs;
