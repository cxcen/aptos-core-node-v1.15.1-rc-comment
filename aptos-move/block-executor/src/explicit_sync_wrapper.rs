// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::{
    cell::UnsafeCell,
    ops::{Deref, DerefMut},
    sync::atomic,
};

// 并行算法经常能在调度层保证某些数据结构或元素只被顺序访问，但 Rust 编译器无法从复杂的任务
// 状态机中推出这些外部不变量。本文件把这种“调度器已保证互斥”的事实显式封装起来。

/// 为并行算法提供显式同步边界的 `UnsafeCell` 包装。
///
/// `ExplicitSyncWrapper` 不提供锁，也不阻止两个线程同时拿到引用。调用方必须在外部调度器中证明
/// 同一对象或其同一元素不会并发读写。`Acquire`/`Release` fence 只发布和观察调度器已经安排好
/// 的写入顺序，不提供互斥。
///
/// # 安全性
///
/// 使用者必须保证：
/// - 任意时刻不存在两个可变引用，也不存在可变引用与共享引用同时访问同一位置。
/// - `unlock()` 的 `Release` fence 发生在写入完成之后；下一次 `acquire()` 或
///   `fence_and_dereference()` 的 `Acquire` fence 用于观察这些写入。
/// - 对 vector 元素等子结构的拆分访问必须由外部索引/任务状态保证不重叠。
#[derive(Debug)]
pub struct ExplicitSyncWrapper<T> {
    value: UnsafeCell<T>,
}

pub struct Guard<'a, T> {
    lock: &'a ExplicitSyncWrapper<T>,
}

impl<T> ExplicitSyncWrapper<T> {
    pub const fn new(value: T) -> Self {
        Self {
            value: UnsafeCell::new(value),
        }
    }

    pub fn acquire(&self) -> Guard<'_, T> {
        atomic::fence(atomic::Ordering::Acquire);
        Guard { lock: self }
    }

    pub(crate) fn unlock(&self) {
        atomic::fence(atomic::Ordering::Release);
    }

    pub fn into_inner(self) -> T {
        self.value.into_inner()
    }

    pub fn dereference(&self) -> &T {
        // 安全性：调用方必须保证当前没有可变引用正在访问同一对象。`UnsafeCell` 只解除编译器的
        // aliasing 检查，真正的排他性由外部调度器和 fence 顺序保证。
        unsafe { &*self.value.get() }
    }

    // 先执行 `Acquire` fence，再返回与 wrapper 同生命周期的引用。与 `acquire()` 返回 guard
    // 不同，该引用不会在 drop 时自动执行 `Release`；调用方必须只在已经有外部顺序保证的只读
    // 场景使用。
    pub fn fence_and_dereference(&self) -> &T {
        atomic::fence(atomic::Ordering::Acquire);
        self.dereference()
    }

    pub fn dereference_mut<'a>(&self) -> &'a mut T {
        // 安全性：调用方必须保证当前线程独占访问底层对象，并且返回引用不会与任何其它引用重叠。
        // 该函数的生命周期由调用方选择，尤其不能跨越外部调度器允许其它任务访问同一对象的边界。
        unsafe { &mut *self.value.get() }
    }
}

impl<T> Guard<'_, T> {
    pub fn dereference(&self) -> &T {
        self.lock.dereference()
    }

    pub fn dereference_mut(&mut self) -> &mut T {
        self.lock.dereference_mut()
    }
}

impl<T> Deref for Guard<'_, T> {
    type Target = T;

    fn deref(&self) -> &T {
        self.lock.dereference()
    }
}

impl<T> DerefMut for Guard<'_, T> {
    fn deref_mut(&mut self) -> &mut T {
        self.lock.dereference_mut()
    }
}

impl<T> Drop for Guard<'_, T> {
    fn drop(&mut self) {
        self.lock.unlock();
    }
}

/// # 安全性
///
/// `Sync` 的正确性不来自类型本身，而来自所有调用点的外部同步协议。Block-STM 调度器必须保证
/// 对同一 `ExplicitSyncWrapper` 的访问在逻辑上串行化，并通过本类型中的 `Acquire`/`Release`
/// fence 发布和观察写入顺序。若调用方违反该协议，本类型无法防止数据竞争或未定义行为。
unsafe impl<T> Sync for ExplicitSyncWrapper<T> {}
