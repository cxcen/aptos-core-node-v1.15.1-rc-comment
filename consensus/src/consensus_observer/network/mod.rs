// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! consensus observer 网络适配层。
//!
//! 该模块只负责把 Aptos network 的 direct send/RPC 事件转换成 observer/publisher 内部
//! channel 消息，以及提供发送客户端和 wire message 类型。消息可信性不在网络层
//! 决定，必须由 observer 的订阅和 proof 校验继续收敛。

pub mod network_events;
pub mod network_handler;
pub mod observer_client;
pub mod observer_message;
