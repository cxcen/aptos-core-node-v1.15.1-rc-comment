// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! WVUF 随机数生成路径。
//!
//! 模块内 store/manager 处理 share 聚合、augmented data 认证、持久化恢复和 block 队列解锁。

#[cfg(test)]
pub(crate) mod test_utils;

pub mod block_queue;
pub mod network_messages;
pub mod rand_store;
pub mod types;

pub mod aug_data_store;
pub mod rand_manager;
pub mod reliable_broadcast_state;
pub mod storage;
