// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::collections::BTreeMap;

/// 从链上 gas schedule 的 map 形式构造 Rust 参数结构。
pub trait FromOnChainGasSchedule: Sized {
    /// 按给定 feature version 读取必需 key。
    ///
    /// 缺少必需条目时返回错误；当前版本不使用的旧 key 或未来 key 会被忽略，避免 schedule
    /// 版本迁移时误读参数。
    fn from_on_chain_gas_schedule(
        gas_schedule: &BTreeMap<String, u64>,
        feature_version: u64,
    ) -> Result<Self, String>;
}

/// 将 Rust 参数结构导出为链上 gas schedule entries。
pub trait ToOnChainGasSchedule {
    /// 只导出指定 feature version 下存在的 key。
    ///
    /// entry 的 key 是链上参数名，value 是已经去掉单位后的 `u64` 数值；单位语义保留在 Rust
    /// 类型系统里。
    fn to_on_chain_gas_schedule(&self, feature_version: u64) -> Vec<(String, u64)>;
}

/// 定义 genesis 或测试中使用的初始 gas 参数。
pub trait InitialGasSchedule: Sized {
    /// 返回该类型在 genesis 中写入链上 schedule 前使用的初始值。
    fn initial() -> Self;
}
