// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::sync::RwLock as StdRwLock;
pub use std::sync::{RwLockReadGuard, RwLockWriteGuard};

/// 对 `std::sync::RwLock` 读写加锁接口的轻量封装。
///
/// 正常路径不需要调用方手写 `unwrap()`；但如果锁已经 poisoned，本类型仍会 panic，并不会把
/// poisoned lock 解释成可继续使用的业务状态。
#[derive(Debug, Default)]
pub struct RwLock<T>(StdRwLock<T>);

impl<T> RwLock<T> {
    /// 创建一个新的 read-write lock。
    pub fn new(t: T) -> Self {
        Self(StdRwLock::new(t))
    }

    /// 以读模式加锁；poisoned lock 会触发 panic。
    pub fn read(&self) -> RwLockReadGuard<'_, T> {
        self.0
            .read()
            .expect("Cannot currently handle a poisoned lock")
    }

    /// 以写模式加锁；poisoned lock 会触发 panic。
    pub fn write(&self) -> RwLockWriteGuard<'_, T> {
        self.0
            .write()
            .expect("Cannot currently handle a poisoned lock")
    }

    /// 消费 lock 并返回被保护的值；poisoned lock 会触发 panic。
    pub fn into_inner(self) -> T {
        self.0
            .into_inner()
            .expect("Cannot currently handle a poisoned lock")
    }

    pub fn inner(&self) -> &StdRwLock<T> {
        &self.0
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::{sync::Arc, thread};

    #[test]
    fn test_aptos_rwlock() {
        let a = 7u8;
        let rwlock = Arc::new(RwLock::new(a));
        let rwlock2 = rwlock.clone();
        let rwlock3 = rwlock.clone();

        let thread1 = thread::spawn(move || {
            let mut b = rwlock2.write();
            *b = 8;
        });
        let thread2 = thread::spawn(move || {
            let mut b = rwlock3.write();
            *b = 9;
        });

        let _ = thread1.join();
        let _ = thread2.join();

        let _read = rwlock.read();
    }
}
