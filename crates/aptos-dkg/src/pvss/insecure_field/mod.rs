// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 不安全的 field-only PVSS 示例实现。
//! 该模块只用于测试/示例，不提供生产 DKG 安全性；调用方不应把它接入线上路径。

mod transcript;

pub use transcript::Transcript;
