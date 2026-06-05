// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! wire 模块集中定义 AptosNet handshake 和 messaging 协议的线路格式。handshake 决定
//! 后续使用哪个消息协议版本以及哪些应用协议可用；messaging 则在已认证连接上承载
//! RPC、DirectSend、stream fragment 和错误帧。

pub mod handshake;
pub mod messaging;
