// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 通用辅助函数。
//! 当前包含幂序列和多项式求值等编码/代数辅助；这些 helper 本身不执行密码学验证。

use num::traits::Zero;
use num_traits::One;
use std::ops::{Add, Mul, MulAssign};

/// 返回给定 `base` 元素的前 `count` 个幂，即
/// [1, base, base^2, base^3, ..., base^{count - 1}]
pub fn powers<T>(base: T, count: usize) -> Vec<T>
where
    T: MulAssign + One + Copy,
{
    let mut powers = Vec::with_capacity(count);
    let mut current = T::one();

    for _ in 0..count {
        powers.push(current);
        current *= base;
    }

    powers
}

/// 断言给定值是 2 的幂。
pub fn assert_power_of_two(n: u64) {
    assert!(
        n.is_power_of_two(),
        "Parameter must be a power of 2, but got {}",
        n
    );
}

/// 使用 Horner's method 计算向量的幂加权线性组合。
///
/// 给定标量 `c` 和切片 `v = [v₁, v₂, …, vₘ]`，该函数返回：
///
/// ```text
/// v₁ + c·v₂ + c²·v₃ + … + c⁽ᵐ⁻¹⁾·vₘ
/// ```
///
/// 常用于 Schwartz-Zippel 类批处理加权；调用方仍需负责外层协议的随机性和校验边界。
pub fn polynomial_evaluation<T>(c: T, v: &[T]) -> T
where
    T: Copy + Mul<Output = T> + Add<Output = T> + Zero,
{
    let mut acc = T::zero();

    // 从最高次项到最低次项求值。
    for &vi in v.iter().rev() {
        acc = acc * c + vi;
    }

    acc
}
