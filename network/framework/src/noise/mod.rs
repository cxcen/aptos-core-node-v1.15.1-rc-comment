// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Noise 模块负责把普通套接字升级为已认证、已加密的 `NoiseStream`。本地节点持有
//! x25519 私钥所有权，握手期间用它证明身份，并把远端公钥绑定到可信对端集合中的
//! `PeerId`/`PeerRole`。
//! 双向认证模式要求远端密钥已经存在于对应网络的可信对端集合；仅服务端认证模式只认证
//! 服务端身份。握手失败不会返回半初始化连接，调用方应关闭底层套接字并让 PeerManager
//! 通过连接通知和指标记录失败路径。

pub mod error;
pub mod handshake;
pub mod stream;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

pub use error::NoiseHandshakeError;
pub use handshake::{AntiReplayTimestamps, HandshakeAuthMode, NoiseUpgrader};
