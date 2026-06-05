// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本 crate 定义 Aptos VM 扩展 native function 所需的接口。
//!
//! native function 用于实现普通 Move 程序无法表达的语义，或把高成本操作交给 Rust/native code
//! 执行，例如 cryptographic hash、signature verification、aggregator、table 等。
//!
//! 所有 safe native 都应通过 `SafeNativeContext` 扣 gas、读取 feature flags，并用
//! `SafeNativeError` 明确区分 user abort、limit exceeded、invariant violation 和 control-flow
//! dispatch。native 返回的错误只是 VM 执行结果，不表示 storage 已经 commit 失败。

mod builder;
mod context;
mod errors;
mod native;
mod rayon_pool;

#[macro_use]
mod helpers;

#[doc(hidden)]
pub mod reexports;

pub use builder::SafeNativeBuilder;
pub use context::SafeNativeContext;
pub use errors::{SafeNativeError, SafeNativeResult};
pub use native::RawSafeNative;
pub use rayon_pool::{init_native_rayon_pool, with_native_rayon};
