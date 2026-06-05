// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 线上诊断和系统工具的共享 helper。
//!
//! 该 crate 主要供 admin/inspection 类 HTTP 服务调用。Linux-only 模块会触发 CPU profiling
//! 或 thread dump 等本机诊断动作；这些工具只生成排障数据，不改变节点共识、执行或存储状态。

#[cfg(target_os = "linux")]
pub mod profiling;
#[cfg(target_os = "linux")]
pub mod thread_dump;
pub mod utils;
