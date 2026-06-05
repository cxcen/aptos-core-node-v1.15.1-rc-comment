// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(dead_code)]

//! 共识随机数相关子协议。
//!
//! `rand_gen` 负责 WVUF 随机数 share/augmented data，`secret_sharing` 负责加密交易解密 key
//! share；两者都运行在 epoch 内，依赖各自 manager 做网络消息验证、状态恢复和下游 block 解锁。

pub mod dkg;
pub mod rand_gen;
pub mod secret_sharing;
