// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use std::sync::Mutex as StdMutex;
pub use std::sync::MutexGuard;

/// 对 `std::sync::Mutex::lock()` 的轻量封装。
///
/// 正常路径不需要调用方手写 `unwrap()`；但如果锁已经 poisoned，本类型仍会 panic，并不会把
/// poisoned lock 解释成业务成功。
#[derive(Debug)]
pub struct Mutex<T>(StdMutex<T>);

impl<T> Mutex<T> {
    /// 创建一个新的 mutex。
    pub fn new(t: T) -> Self {
        Self(StdMutex::new(t))
    }

    /// 获取 mutex guard；poisoned lock 会触发 panic。
    pub fn lock(&self) -> MutexGuard<'_, T> {
        self.0
            .lock()
            .expect("Cannot currently handle a poisoned lock")
    }

    // 消费 mutex 并取出内部值；poisoned lock 会触发 panic。
    pub fn into_inner(self) -> T {
        self.0
            .into_inner()
            .expect("Cannot currently handle a poisoned lock")
    }
}

impl<T> Default for Mutex<Option<T>> {
    fn default() -> Self {
        Self::new(None)
    }
}

#[cfg(test)]
mod tests {

    use super::*;
    use std::{sync::Arc, thread};

    #[test]
    fn test_mutex() {
        let a = 7u8;
        let mutex = Arc::new(Mutex::new(a));
        let mutex2 = mutex.clone();
        let mutex3 = mutex.clone();

        let thread1 = thread::spawn(move || {
            let mut b = mutex2.lock();
            *b = 8;
        });
        let thread2 = thread::spawn(move || {
            let mut b = mutex3.lock();
            *b = 9;
        });

        let _ = thread1.join();
        let _ = thread2.join();

        let _locked = mutex.lock();
    }
}
