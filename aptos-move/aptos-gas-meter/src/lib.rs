// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本 crate 实现 Aptos VM 使用的标准 gas meter 和 gas algebra。
//!
//! `StandardGasMeter` 负责接收 Move VM 的 instruction/native/storage 回调；`StandardGasAlgebra`
//! 负责余额扣减、execution/IO/storage fee 分账、dependency limit 和 out-of-gas/limit exceeded
//! 错误生成。两者通过 trait 组合，便于测试或外层 VM 包装器替换计量实现。

mod algebra;
mod meter;
mod traits;

pub use algebra::StandardGasAlgebra;
pub use meter::StandardGasMeter;
pub use traits::{AptosGasMeter, CacheValueSizes, GasAlgebra, PeakMemoryUsage};
