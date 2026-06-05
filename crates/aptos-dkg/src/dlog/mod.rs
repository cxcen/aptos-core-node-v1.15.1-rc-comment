// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 有界离散对数 helper，主要供 PVSS 解密小范围 chunk 或测试/benchmark 使用。
//! 调用方必须提供正确的 base point、table size 和 `range_limit`；查找失败以 `None`
//! 暴露，不代表协议安全失败原因已被分类。

pub mod bsgs;
pub mod table;

pub use table::BabyStepTable;
