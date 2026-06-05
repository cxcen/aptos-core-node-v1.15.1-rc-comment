// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 加密交易 secret sharing 路径。
//!
//! manager 等待 ordered block 的 self-share 派生结果，store 聚合远端 share，verifier 负责结构和
//! 密码学校验边界，block queue 在所有相关 round 就绪后释放前缀。

pub mod block_queue;
pub mod network_messages;
pub mod reliable_broadcast_state;
pub mod secret_share_manager;
pub mod secret_share_store;
#[cfg(test)]
pub(crate) mod test_utils;
pub mod types;
pub mod verifier;
