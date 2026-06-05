// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::BoundedExecutor;
use futures::{
    stream::{self, FusedStream},
    Future, FutureExt, Stream, StreamExt,
};

/// 把输入 [`Stream`] 中的元素映射为 future，并通过 [`BoundedExecutor`] 限制这些 future
/// 的实际执行并发度。
///
/// 外层 `flat_map_unordered` 可以持续从输入 stream 取元素，但每个元素在提交到底层 tokio
/// runtime 前都必须等待 executor permit；因此容量满时，等待 permit 的 future 会自然向上游
/// 传播 backpressure。返回的 stream 按任务完成顺序产出结果，不保证输入顺序。
pub fn concurrent_map<St, Fut, F>(
    stream: St,
    executor: BoundedExecutor,
    mut mapper: F,
) -> impl FusedStream<Item = Fut::Output>
where
    St: Stream,
    F: FnMut(St::Item) -> Fut + Send,
    Fut: Future + Send + 'static,
    Fut::Output: Send + 'static,
{
    stream
        .flat_map_unordered(None, move |item| {
            let future = mapper(item);
            let executor = executor.clone();
            stream::once(
                #[allow(clippy::async_yields_async)]
                async move { executor.spawn(future).await }.boxed(),
            )
            .boxed()
        })
        .flat_map_unordered(None, |handle| {
            stream::once(async move { handle.await.expect("result") }.boxed()).boxed()
        })
        .fuse()
}

#[rustversion::since(1.75)]
#[allow(dead_code)]
/// 为 [`Stream`] 提供 [`concurrent_map`] 的扩展方法。
///
/// 该 trait 仅在支持 `impl Trait in trait` 的 Rust 版本上启用，行为与自由函数
/// [`concurrent_map`] 完全一致。
pub trait ConcurrentStream: Stream {
    fn concurrent_map<Fut, F>(
        self,
        executor: BoundedExecutor,
        mapper: F,
    ) -> impl FusedStream<Item = Fut::Output>
    where
        F: FnMut(Self::Item) -> Fut + Send,
        Fut: Future + Send + 'static,
        Fut::Output: Send + 'static,
        Self: Sized,
    {
        concurrent_map(self, executor, mapper)
    }
}

#[rustversion::since(1.75)]
impl<T: ?Sized> ConcurrentStream for T where T: Stream {}

#[cfg(test)]
mod test {
    use crate::{concurrent_stream::concurrent_map, BoundedExecutor};
    use futures::{stream, FutureExt, StreamExt};
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        time::Duration,
    };
    use tokio::runtime::Handle;

    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn test_concurrent_stream() {
        const MAX_WORKERS: u32 = 20;
        const NUM_TASKS: u32 = 1000;
        static WORKERS: AtomicU32 = AtomicU32::new(0);
        static COMPLETED_TASKS: AtomicU32 = AtomicU32::new(0);

        let stream = stream::iter(0..NUM_TASKS).fuse();

        let executor = Handle::current();
        let executor = BoundedExecutor::new(MAX_WORKERS as usize, executor);

        let handle = tokio::spawn(async {
            concurrent_map(stream, executor, |_input| async {
                let prev_workers = WORKERS.fetch_add(1, Ordering::SeqCst);
                assert!(prev_workers < MAX_WORKERS);

                // 主动让出给 tokio scheduler，增加并发交错。
                tokio::time::sleep(Duration::from_millis(1))
                    .map(|_| ())
                    .await;

                let prev_workers = WORKERS.fetch_sub(1, Ordering::SeqCst);
                assert!(prev_workers > 0 && prev_workers <= MAX_WORKERS);

                COMPLETED_TASKS.fetch_add(1, Ordering::Relaxed);
            })
            .count()
            .await
        });

        // 自旋等待所有任务完成。
        loop {
            let completed = COMPLETED_TASKS.load(Ordering::Relaxed);
            if completed == NUM_TASKS {
                break;
            } else {
                std::hint::spin_loop()
            }
        }

        assert_eq!(handle.await.unwrap() as u32, NUM_TASKS);
    }

    #[rustversion::since(1.75)]
    #[tokio::test(flavor = "multi_thread", worker_threads = 1)]
    async fn test_concurrent_stream_with_trait_impl() {
        use crate::concurrent_stream::ConcurrentStream;

        const MAX_WORKERS: u32 = 20;
        const NUM_TASKS: u32 = 1000;
        static WORKERS: AtomicU32 = AtomicU32::new(0);
        static COMPLETED_TASKS: AtomicU32 = AtomicU32::new(0);

        let stream = stream::iter(0..NUM_TASKS).fuse();

        let executor = Handle::current();
        let executor = BoundedExecutor::new(MAX_WORKERS as usize, executor);

        let handle = tokio::spawn(async {
            stream
                .concurrent_map(executor, |_input| async {
                    let prev_workers = WORKERS.fetch_add(1, Ordering::SeqCst);
                    assert!(prev_workers < MAX_WORKERS);

                    // 主动让出给 tokio scheduler，增加并发交错。
                    tokio::time::sleep(Duration::from_millis(1))
                        .map(|_| ())
                        .await;

                    let prev_workers = WORKERS.fetch_sub(1, Ordering::SeqCst);
                    assert!(prev_workers > 0 && prev_workers <= MAX_WORKERS);

                    COMPLETED_TASKS.fetch_add(1, Ordering::Relaxed);
                })
                .count()
                .await
        });

        // 自旋等待所有任务完成。
        loop {
            let completed = COMPLETED_TASKS.load(Ordering::Relaxed);
            if completed == NUM_TASKS {
                break;
            } else {
                std::hint::spin_loop()
            }
        }

        assert_eq!(handle.await.unwrap() as u32, NUM_TASKS);
    }
}
