// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本 crate 在 Move gas algebra 之上加入 Aptos 专用计量单位。
//!
//! 这里不仅表示已经落到具体数值的 gas quantity，也提供抽象 gas expression。抽象表达式可以携带
//! gas parameter、单位乘除和 feature version，再由 VM environment 中的实际参数求值。
//!
//! 强类型单位是这里最重要的约束：`InternalGasUnit`、外部 `GasUnit`、`Octa`、byte、slot、
//! module 等维度不能随意相加，只有通过显式转换或单位组合后才能参与计费公式。

mod abstract_algebra;
mod algebra;

pub use abstract_algebra::*;
pub use algebra::*;
