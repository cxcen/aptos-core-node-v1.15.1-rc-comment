// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 通过 [`tokio::task::spawn_blocking`] 实现的并行 map，可作为 rayon
//! `par_iter().map()` 模式的轻量替代。
//!
//! 输入元素会被切成大致相等的 chunk，每个 chunk 在自己的 blocking task 中顺序处理，
//! 最终结果按原输入顺序收集。这样能获得 fork-join 式并行能力，同时避免引入 rayon
//! 常驻线程池和 work-stealing 开销。

use std::sync::Arc;

/// 对 `items` 中的每个元素并行应用 `func`，并保持输出顺序与输入一致。
///
/// 工作最多分摊到 `parallelism` 个 tokio blocking task。每个 task 顺序处理一个连续
/// chunk，因此单元素调度开销接近零。
///
/// 必须在 tokio runtime 上下文中调用。`spawn_blocking` task panic 时会通过
/// `JoinHandle::expect` 向调用者传播，而不是被当成成功结果。
pub async fn par_map_blocking<T, F, R>(items: Vec<T>, parallelism: usize, func: F) -> Vec<R>
where
    T: Send + 'static,
    F: Fn(T) -> R + Send + Sync + 'static,
    R: Send + 'static,
{
    if items.is_empty() {
        return Vec::new();
    }

    let parallelism = parallelism.clamp(1, items.len());
    let chunk_size = items.len().div_ceil(parallelism);
    let func = Arc::new(func);

    // 切分为拥有所有权的 chunk，方便移动到 blocking task 中执行。
    let mut chunks: Vec<Vec<T>> = Vec::with_capacity(parallelism);
    let mut iter = items.into_iter();
    for _ in 0..parallelism {
        let chunk: Vec<T> = iter.by_ref().take(chunk_size).collect();
        if chunk.is_empty() {
            break;
        }
        chunks.push(chunk);
    }

    let handles: Vec<_> = chunks
        .into_iter()
        .map(|chunk| {
            let func = Arc::clone(&func);
            tokio::task::spawn_blocking(move || {
                chunk.into_iter().map(|item| func(item)).collect::<Vec<R>>()
            })
        })
        .collect();

    futures::future::join_all(handles)
        .await
        .into_iter()
        .flat_map(|r| r.expect("par_map_blocking: spawn_blocking task panicked"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn preserves_order() {
        let items: Vec<u32> = (0..100).collect();
        let result = par_map_blocking(items, 8, |x| x * 2).await;
        let expected: Vec<u32> = (0..100).map(|x| x * 2).collect();
        assert_eq!(result, expected);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn respects_parallelism() {
        static MAX_CONCURRENT: AtomicUsize = AtomicUsize::new(0);
        static CURRENT: AtomicUsize = AtomicUsize::new(0);

        MAX_CONCURRENT.store(0, Ordering::SeqCst);
        CURRENT.store(0, Ordering::SeqCst);

        let items: Vec<u32> = (0..100).collect();
        par_map_blocking(items, 4, |x| {
            let prev = CURRENT.fetch_add(1, Ordering::SeqCst);
            MAX_CONCURRENT.fetch_max(prev + 1, Ordering::SeqCst);
            // 模拟一小段阻塞工作，便于观察并行度。
            std::thread::sleep(std::time::Duration::from_millis(1));
            CURRENT.fetch_sub(1, Ordering::SeqCst);
            x
        })
        .await;

        assert!(MAX_CONCURRENT.load(Ordering::SeqCst) <= 4);
    }

    #[tokio::test]
    async fn empty_input() {
        let result = par_map_blocking(Vec::<u32>::new(), 8, |x| x).await;
        assert!(result.is_empty());
    }

    #[tokio::test]
    async fn single_item() {
        let result = par_map_blocking(vec![42], 8, |x| x + 1).await;
        assert_eq!(result, vec![43]);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn fewer_items_than_parallelism() {
        let result = par_map_blocking(vec![1, 2, 3], 100, |x| x * 10).await;
        assert_eq!(result, vec![10, 20, 30]);
    }
}
