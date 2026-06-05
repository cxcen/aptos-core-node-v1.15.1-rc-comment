// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 给会启动 rayon 工作的 Move native function 使用的 per-caller-thread rayon pool。
//!
//! 背景：block execution 运行在 `par_exec` rayon pool 上。如果某个 `par_exec` worker 中执行的
//! native 调用了会触发 `par_iter` / `rayon::scope` 的代码，却没有安装独立 pool，子任务会落到
//! `par_exec` 的 deque 中，rayon 的 `wait_until` 可能把其他 block-executor job work-steal 到同一线程。
//! 再叠加 per-txn scheduler state 上偏向 writer 的 RwLock，可能形成死锁。
//!
//! 因此每个 calling thread（通常是 `par_exec` worker）首次使用时延迟创建自己的私有 rayon pool，
//! 后续复用。pool 是 per-thread 的，不同 `par_exec` worker 上的并发 native 调用不会抢同一组
//! native worker slots。
//!
//! 任何会直接或间接进入 rayon 代码的 native，都必须用 [`with_native_rayon`] 包裹相关代码段，
//! 让工作在隔离 pool 上执行。

use anyhow::{anyhow, Result};
use std::{
    cell::OnceCell,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc, OnceLock,
    },
};

/// [`init_native_rayon_pool`] 未被调用时的兜底值，主要用于测试和工具路径。
///
/// 生产调用方应始终通过 node config 初始化。
const DEFAULT_THREADS_PER_POOL: usize = 1;

/// 每个 per-caller native rayon pool 的线程数。
///
/// 进程启动时通过 [`init_native_rayon_pool`] 设置一次；未初始化时使用 [`DEFAULT_THREADS_PER_POOL`]。
static THREADS_PER_POOL: OnceLock<usize> = OnceLock::new();
/// 分配给每个 per-caller pool 的单调递增 id，仅用于线程命名。
static NEXT_POOL_ID: AtomicUsize = AtomicUsize::new(0);

thread_local! {
    static PER_CALLER_POOL: OnceCell<Arc<rayon::ThreadPool>> = const { OnceCell::new() };
}

fn build_pool() -> Arc<rayon::ThreadPool> {
    let id = NEXT_POOL_ID.fetch_add(1, Ordering::Relaxed);
    let n = THREADS_PER_POOL
        .get()
        .copied()
        .unwrap_or(DEFAULT_THREADS_PER_POOL);
    Arc::new(
        rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .thread_name(move |i| format!("native-rayon-{}-{}", id, i))
            .build()
            .expect("failed to build native rayon thread pool"),
    )
}

/// 设置每个 per-caller native rayon pool 的线程数。
///
/// 该函数应在进程启动时调用一次，通常与读取 block-executor concurrency level 的位置相同。
/// 后续重复调用会返回错误；线程数由每个 per-caller pool 延迟初始化时读取，无法回溯应用到已创建的 pool。
pub fn init_native_rayon_pool(threads_per_pool: usize) -> Result<()> {
    THREADS_PER_POOL
        .set(std::cmp::max(1, threads_per_pool))
        .map_err(|_| anyhow!("native rayon pool size already initialized"))
}

/// 在当前 calling thread 专属的 native rayon pool 上运行 `op`。
///
/// 任何直接调用 rayon，或通过第三方 crate（如 ark_ec、ark_bls12_381）间接调用 rayon 的 Move native
/// 路径，都应使用该函数包裹。调用会阻塞当前线程直到 `op` 完成。
pub fn with_native_rayon<F, R>(op: F) -> R
where
    F: FnOnce() -> R + Send,
    R: Send,
{
    PER_CALLER_POOL.with(|cell| {
        let pool = cell.get_or_init(build_pool).clone();
        pool.install(op)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_runs_on_native_pool() {
        let name = with_native_rayon(|| {
            std::thread::current()
                .name()
                .map(|s| s.to_string())
                .unwrap_or_default()
        });
        assert!(
            name.starts_with("native-rayon-"),
            "expected native-rayon-* thread, got {:?}",
            name
        );
    }

    #[test]
    fn nested_par_iter_stays_on_native_pool() {
        use rayon::prelude::*;

        let outer_pool = rayon::ThreadPoolBuilder::new()
            .num_threads(2)
            .thread_name(|i| format!("test-outer-{}", i))
            .build()
            .unwrap();

        let names = outer_pool.install(|| {
            with_native_rayon(|| {
                (0..64)
                    .into_par_iter()
                    .map(|_| {
                        std::thread::current()
                            .name()
                            .map(|s| s.to_string())
                            .unwrap_or_default()
                    })
                    .collect::<Vec<_>>()
            })
        });

        assert!(
            names.iter().all(|n| n.starts_with("native-rayon-")),
            "found tasks not on native pool: {:?}",
            names
        );
    }

    #[test]
    fn distinct_caller_threads_get_distinct_pools() {
        // 两个线程并发进入 `with_native_rayon` 时，必须落到不同 per-caller pool
        // （即拥有不同 `native-rayon-{id}-*` 前缀）。
        let join_a = std::thread::spawn(|| {
            with_native_rayon(|| {
                std::thread::current()
                    .name()
                    .map(|s| s.to_string())
                    .unwrap_or_default()
            })
        });
        let join_b = std::thread::spawn(|| {
            with_native_rayon(|| {
                std::thread::current()
                    .name()
                    .map(|s| s.to_string())
                    .unwrap_or_default()
            })
        });
        let name_a = join_a.join().unwrap();
        let name_b = join_b.join().unwrap();
        assert!(name_a.starts_with("native-rayon-"));
        assert!(name_b.starts_with("native-rayon-"));
        // 去掉末尾 thread index 后比较 per-caller pool 前缀。
        let prefix_a = name_a.rsplit_once('-').unwrap().0;
        let prefix_b = name_b.rsplit_once('-').unwrap().0;
        assert_ne!(
            prefix_a, prefix_b,
            "expected distinct pool prefixes, got {} vs {}",
            prefix_a, prefix_b
        );
    }
}
