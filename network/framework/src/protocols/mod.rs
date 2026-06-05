// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! network 模块对外 API 和内部流程使用的协议集合。
//!
//! 每个协议对应一组有序消息或请求/响应流程。
pub mod direct_send;
pub mod health_checker;
pub mod identity;
pub mod network;
pub mod rpc;
pub mod stream;
pub mod wire;
