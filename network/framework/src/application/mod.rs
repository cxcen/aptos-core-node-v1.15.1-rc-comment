// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 网络 framework 暴露给上层应用的入口。
//!
//! `interface` 提供 direct-send/RPC client 与事件流，`metadata` 和 `storage` 维护 peer
//! 连接状态、协议支持和 trusted peer set。该层不负责拨号或握手，只消费 PeerManager
//! 更新后的元数据，并把应用请求路由到对应网络 sender。

pub mod error;
pub mod interface;
pub mod metadata;
pub mod storage;

#[cfg(test)]
mod tests;
