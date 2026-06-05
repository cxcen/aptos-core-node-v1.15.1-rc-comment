// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! executor 内部在 workflow 和 chunk commit 阶段传递的结果类型。
//!
//! 这些类型不直接定义 storage 格式，而是表达“执行输出、状态 checkpoint、ledger update、
//! LedgerInfo 是否已经全部准备好”的内存所有权边界。state sync 失败恢复时，调用方会从
//! DB 的 pre-committed summary 重新构造这些对象，而不是复用崩溃前的内存队列。

pub mod executed_chunk;

pub mod partial_state_compute_result;
