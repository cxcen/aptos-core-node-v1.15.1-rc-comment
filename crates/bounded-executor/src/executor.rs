// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 带并发上限的 tokio [`Handle`] 封装。
//!
//! 通过此 executor spawn 的任务必须先取得一个 `Semaphore` permit，因此同一时间最多只有
//! 初始 `capacity` 个任务在底层 runtime 中运行。超过容量的调用会等待 permit 归还，形成
//! 调用侧 backpressure，而不是在内部无界排队。

use futures::future::{Future, FutureExt};
use std::sync::Arc;
use tokio::{
    runtime::Handle,
    sync::{OwnedSemaphorePermit, Semaphore},
    task::JoinHandle,
};

#[derive(Clone, Debug)]
pub struct BoundedExecutor {
    semaphore: Arc<Semaphore>,
    executor: Handle,
}

impl BoundedExecutor {
    /// 基于已有 tokio [`Handle`] 创建 `BoundedExecutor`，并把最大并发任务数限制为
    /// `capacity`。
    pub fn new(capacity: usize, executor: Handle) -> Self {
        let semaphore = Arc::new(Semaphore::new(capacity));
        Self {
            semaphore,
            executor,
        }
    }

    async fn acquire_permit(&self) -> OwnedSemaphorePermit {
        self.semaphore.clone().acquire_owned().await.unwrap()
    }

    fn try_acquire_permit(&self) -> Option<OwnedSemaphorePermit> {
        self.semaphore.clone().try_acquire_owned().ok()
    }

    /// 在 `BoundedExecutor` 上 spawn 一个 [`Future`]。
    ///
    /// 该方法会先异步等待一个 permit；当 executor 已满时，调用者会停在这里，直到已有任务
    /// 完成或被取消并释放 permit。返回的 [`JoinHandle`] 可被调用者 `.await` 以取得
    /// [`Future`] 的结果。
    pub async fn spawn<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let permit = self.acquire_permit().await;
        self.executor.spawn(future_with_permit(future, permit))
    }

    /// 尝试在 `BoundedExecutor` 上 spawn 一个 [`Future`]。
    ///
    /// 如果当前没有空闲 permit，则返回 `Err(F)` 并把尚未提交给 runtime 的 future 原样交还
    /// 给调用者；否则任务会被提交到底层 executor，并返回可 `.await` 的 [`JoinHandle`]。
    pub fn try_spawn<F>(&self, future: F) -> Result<JoinHandle<F::Output>, F>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        match self.try_acquire_permit() {
            Some(permit) => Ok(self.executor.spawn(future_with_permit(future, permit))),
            None => Err(future),
        }
    }

    /// 类似 [`BoundedExecutor::spawn`]，但把给定闭包提交为 blocking task。
    ///
    /// 该闭包遵循 [`tokio::task::spawn_blocking`] 的语义：一旦开始执行通常不能被强制中止，
    /// permit 会在闭包返回后释放。
    pub async fn spawn_blocking<F, R>(&self, func: F) -> JoinHandle<R>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        let permit = self.acquire_permit().await;
        self.executor
            .spawn_blocking(function_with_permit(func, permit))
    }

    /// 类似 [`BoundedExecutor::try_spawn`]，但尝试把给定闭包提交为 blocking task。
    ///
    /// 容量已满时闭包不会进入 runtime，调用者会在 `Err(F)` 中拿回它。
    pub async fn try_spawn_blocking<F, R>(&self, func: F) -> Result<JoinHandle<R>, F>
    where
        F: FnOnce() -> R + Send + 'static,
        R: Send + 'static,
    {
        match self.try_acquire_permit() {
            Some(permit) => Ok(self
                .executor
                .spawn_blocking(function_with_permit(func, permit))),
            None => Err(func),
        }
    }
}

/// 包装一个 `Future`，把 spawn permit 与该 future 的生命周期绑定。
///
/// future 正常完成时显式释放 permit；如果任务被 abort、`JoinHandle` 被丢弃后 runtime
/// 取消该 future，或包装 future 因其他原因被 drop，捕获在包装器中的 permit 也会随之
/// drop 并归还给 semaphore。
fn future_with_permit<F>(future: F, permit: OwnedSemaphorePermit) -> impl Future<Output = F::Output>
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    future.map(move |ret| {
        drop(permit);
        ret
    })
}

fn function_with_permit<F, R>(
    func: F,
    permit: OwnedSemaphorePermit,
) -> impl FnOnce() -> R + Send + 'static
where
    F: FnOnce() -> R + Send + 'static,
    R: Send + 'static,
{
    move || {
        let ret = func();
        drop(permit);
        ret
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use futures::{channel::oneshot, executor::block_on, future::Future};
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };
    use tokio::{runtime::Runtime, time::sleep};

    #[test]
    fn try_spawn() {
        let rt = Runtime::new().unwrap();
        let executor = rt.handle().clone();
        let executor = BoundedExecutor::new(1, executor);

        let (tx1, rx1) = oneshot::channel();
        let (tx2, rx2) = oneshot::channel();

        // executor 还有空闲槽位，spawn 应该成功。

        let f1 = executor.try_spawn(rx1).unwrap();

        // executor 已满，try_spawn 应该返回 err，并交还尚未提交的任务。

        let rx2 = executor.try_spawn(rx2).unwrap_err();

        // 完成 f1 future 后，应释放 executor 中的一个槽位。

        tx1.send(()).unwrap();
        block_on(f1).unwrap().unwrap();

        // 第一个任务完成后，现在应能成功 spawn 新任务。

        let f2 = executor.try_spawn(rx2).unwrap();

        // 清理测试中剩余的任务。

        tx2.send(()).unwrap();
        block_on(f2).unwrap().unwrap();
    }

    fn yield_task() -> impl Future<Output = ()> {
        sleep(Duration::from_millis(1)).map(|_| ())
    }

    // 在 BoundedExecutor 上 spawn NUM_TASKS 个 future，并确认任意时刻进入临界区的任务数
    // 都不会超过 MAX_WORKERS。
    #[test]
    fn concurrent_bounded_executor() {
        const MAX_WORKERS: u32 = 20;
        const NUM_TASKS: u32 = 1000;
        static WORKERS: AtomicU32 = AtomicU32::new(0);
        static COMPLETED_TASKS: AtomicU32 = AtomicU32::new(0);

        let rt = Runtime::new().unwrap();
        let executor = rt.handle().clone();
        let executor = BoundedExecutor::new(MAX_WORKERS as usize, executor);

        for _ in 0..NUM_TASKS {
            block_on(executor.spawn(async move {
                // 已取得 permit，因此这个临界区内最多只能同时有 MAX_WORKERS 个任务。

                let prev_workers = WORKERS.fetch_add(1, Ordering::SeqCst);
                assert!(prev_workers < MAX_WORKERS);

                // 主动让出给 tokio scheduler，增加并发交错。
                yield_task().await;

                let prev_workers = WORKERS.fetch_sub(1, Ordering::SeqCst);
                assert!(prev_workers > 0 && prev_workers <= MAX_WORKERS);

                COMPLETED_TASKS.fetch_add(1, Ordering::Relaxed);
            }));
        }

        // 自旋等待所有任务完成。
        loop {
            let completed = COMPLETED_TASKS.load(Ordering::Relaxed);
            if completed == NUM_TASKS {
                break;
            } else {
                std::hint::spin_loop()
            }
        }
    }
}
