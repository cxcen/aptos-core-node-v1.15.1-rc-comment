// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本模块提供 "dudect" 统计测试，用于检查部分代码是否表现出近似常数时间行为
//! （例如标量乘法）。
//!
//! 这些测试尝试发现依赖 secret 的分支、访存或运行时间差异；通过测试不等于完整的
//! 侧信道安全证明。

/// 用于测试 blstrs 标量乘法是否表现为常数时间的模块。
pub mod blstrs_scalar_mul;
/// 用于测试 zkcrypto 标量乘法是否表现为常数时间的模块。
pub mod zkcrypto_scalar_mul;
