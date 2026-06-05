// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本 crate 定义 Aptos VM、Move bytecode instruction、transaction、storage IO 和 native function
//! 使用的 gas 参数，并提供链上 gas schedule 与 Rust 结构之间的转换 trait。
//!
//! 新增 gas parameter 时，需要在 `src/gas_schedule` 下对应文件中增加一项，并明确以下信息：
//!
//!   1. 参数名。约定上应以前缀标出所属 operation，例如 instruction、transaction 或 native
//!      function，并让名称能描述它计量的对象。
//!
//!   2. 参数类型。类型必须带具体单位，例如 `InternalGas`、`InternalGasPerByte` 或 `FeePerSlot`；
//!      强类型单位用于防止把 execution gas、storage fee、byte 数等维度混用。
//!
//!   3. 链上 key。可以用 pattern match 语法描述不同 feature version 下的 key，支持参数改名、
//!      移除或只在某个版本后出现。
//!
//!   4. 当前初始值。该值用于测试和生成 gas schedule update proposal；只有包含该值的链上治理更新
//!      生效后，生产执行才会采用它。
//!
//!
//! 生成宏会为每个参数创建结构体和 `GasExpression` 实现。导入这些结构体后，计费代码可以组合出
//! 带单位的抽象表达式，再由当前 VM environment 求值。

mod gas_schedule;
mod traits;
mod ver;

pub use gas_schedule::*;
pub use traits::{FromOnChainGasSchedule, InitialGasSchedule, ToOnChainGasSchedule};
pub use ver::{gas_feature_versions, LATEST_GAS_FEATURE_VERSION};
