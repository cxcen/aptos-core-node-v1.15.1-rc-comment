// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! Aptos batch threshold encryption 的核心实现。
//!
//! 该 crate 负责把一批 ciphertext 的 `Id` 承诺成 KZG 风格的 `Digest`，再让验证者用
//! PVSS/DKG 产生的 master secret key share 派生 decryption key share。调用方必须保证
//! `DigestKey`、PVSS transcript、threshold/weighted 配置、round 和 ciphertext 列表来自同一
//! 协议实例，否则本地验证只能捕获局部不一致，不能补齐上层共识或外部身份判断。
#![allow(refining_impl_trait)]
pub mod errors;
pub mod group;
pub mod schemes;
pub mod shared;
pub mod traits;

pub mod tests;
