// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus observer 主状态机和缓存。
//!
//! observer 子模块维护订阅集合、pending/ordered blocks、payload store、epoch state 和
//! state sync fallback。核心不变量是：只有来自活跃订阅且 proof/payload 校验通过的
//! 数据才能进入执行 pipeline；进度停滞或落后时清理本地缓存并切换到 state sync。

pub mod block_data;
pub mod consensus_observer;
pub mod epoch_state;
pub mod execution_pool;
pub mod fallback_manager;
pub mod ordered_blocks;
pub mod payload_store;
pub mod pending_blocks;
pub mod state_sync_manager;
pub mod subscription;
pub mod subscription_manager;
pub mod subscription_utils;
