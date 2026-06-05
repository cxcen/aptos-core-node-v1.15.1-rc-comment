// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use std::{
    fmt::Debug,
    sync::atomic::{AtomicU32, AtomicU64, Ordering},
};

/// 通用 [`IdGenerator`] trait。
///
/// 这里有意对 `Id` 类型和生成顺序保持泛型，以便不同调用方选择不同宽度或排序语义。
pub trait IdGenerator<Id: Copy + Debug> {
    /// 取出一个新的 `Id`。
    fn next(&self) -> Id;
}

/// 基于 [`AtomicU32`] 的递增 [`IdGenerator`]。
///
/// `fetch_add` 使用 `Relaxed` ordering，因为这里只要求单个原子计数器返回互不相同的值；
/// 达到 `u32::MAX` 后会按 Rust 原子整数语义回绕到 0。
#[derive(Debug)]
pub struct U32IdGenerator {
    inner: AtomicU32,
}

impl U32IdGenerator {
    /// 创建从 0 开始的 [`U32IdGenerator`]。
    pub const fn new() -> Self {
        Self::new_with_value(0)
    }

    /// 创建从 `initial_value` 开始的 [`U32IdGenerator`]。
    pub const fn new_with_value(initial_value: u32) -> Self {
        Self {
            inner: AtomicU32::new(initial_value),
        }
    }
}

impl IdGenerator<u32> for U32IdGenerator {
    /// 取出下一个 ID；溢出时按 `u32` 回绕。
    #[inline]
    fn next(&self) -> u32 {
        self.inner.fetch_add(1, Ordering::Relaxed)
    }
}

impl Default for U32IdGenerator {
    fn default() -> Self {
        Self::new()
    }
}

/// 基于 [`AtomicU64`] 的递增 [`IdGenerator`]。
///
/// 与 [`U32IdGenerator`] 相同，该生成器只保证单个计数器上的原子唯一取值；达到
/// `u64::MAX` 后会回绕到 0。
#[derive(Debug, Default)]
pub struct U64IdGenerator {
    inner: AtomicU64,
}

impl U64IdGenerator {
    /// 创建从 0 开始的 [`U64IdGenerator`]。
    pub const fn new() -> Self {
        Self::new_with_value(0)
    }

    /// 创建从 `initial_value` 开始的 [`U64IdGenerator`]。
    pub const fn new_with_value(initial_value: u64) -> Self {
        Self {
            inner: AtomicU64::new(initial_value),
        }
    }
}
impl IdGenerator<u64> for U64IdGenerator {
    /// 取出下一个 ID；溢出时按 `u64` 回绕。
    #[inline]
    fn next(&self) -> u64 {
        self.inner.fetch_add(1, Ordering::Relaxed)
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn check_generation() {
        let id_generator = U64IdGenerator::new();

        for i in 0..10 {
            assert_eq!(i, id_generator.next())
        }
    }

    #[test]
    fn check_overflow() {
        let id_generator = U64IdGenerator::new_with_value(u64::MAX);
        assert_eq!(u64::MAX, id_generator.next());
        assert_eq!(0, id_generator.next());
    }
}
