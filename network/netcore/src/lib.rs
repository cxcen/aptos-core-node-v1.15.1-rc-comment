// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 构建 Peer to Peer 网络所需的核心类型与 trait。
//!
//! `netcore` crate 提供底层连接抽象：从创建 `Transport`、组合连接升级步骤，
//! 到在 socket 上协商协议。上层网络框架会在这些原语之上叠加 Noise、
//! handshake、PeerManager 和应用协议通道。

pub mod framing;
pub mod transport;
