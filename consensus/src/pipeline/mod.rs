// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/*
 *         ┌──────────────────┐
 *         │ 2. Signing Phase │
 *         └──────────────▲─┬─┘
 *                        │ │
 * ┌────────────────────┐ │ │ ┌─────────────────────┐
 * │ 1. Execution Phase │ │ │ │ 4. Persisting Phase │
 * └─────────────────▲─┬┘ │ │ └┬─▲──────────────────┘
 *                   │ │  │ │  │ │
 *     0. Ordered  ┌─┴─▼──┴─▼──▼─┴────┐ 3. Commit Vote  ┌─────────┐
 *        Blocks   │                  ├─────────────────►         │
 *       ┌─────────►  Buffer Manager  │                 │ Network │
 *       │         │                  ◄─────────────────┤         │
 *  ┌────┴─────┐   └─────────▲────────┘    Commit Vote  └─────────┘
 *  │ Ordering │             │
 *  │ State    │   Sync Req  │
 *  │ Computer ├─────────────┘
 *  └──────────┘
 */
//! Decoupled execution pipeline 的模块入口。
//!
//! Ordered blocks 先进入 buffer manager，再依次驱动 execution schedule/wait、signing 和 persisting。
//! commit vote 是执行结果签名，commit decision/proof 是 quorum 聚合结果；reset 会切断旧请求，避免 state
//! sync 后的旧阶段响应继续推进新 epoch/root。
#![allow(dead_code)]

pub mod buffer;
pub mod buffer_item;
pub mod buffer_manager;
pub mod commit_reliable_broadcast;
pub mod decoupled_execution_utils;
pub mod errors;
pub mod execution_schedule_phase;
pub mod execution_wait_phase;
pub mod hashable;
pub mod persisting_phase;
pub mod pipeline_phase;
pub mod signing_phase;

pub mod decryption_pipeline_builder;
pub mod execution_client;
pub mod pipeline_builder;
#[cfg(test)]
mod tests;
