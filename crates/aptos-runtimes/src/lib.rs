// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use rayon::{ThreadPool, ThreadPoolBuilder};
use std::sync::atomic::{AtomicUsize, Ordering};
use tokio::runtime::{Builder, Runtime};

/// 线程名在显示时会被截断，这里限制可传入名称的最大长度。
/// 在 Linux 中线程名最多显示 15 字节；末尾还要留给线程 ID。
const MAX_THREAD_NAME_LENGTH: usize = 12;

/// 返回带命名 worker 线程的 Tokio runtime，便于调试时定位线程来源。
/// 调用方持有返回的 `Runtime` 生命周期；普通异步任务随 runtime 关闭被取消，
/// `spawn_blocking` 任务没有强制取消点，runtime drop 会等待它们返回。
pub fn spawn_named_runtime(thread_name: String, num_worker_threads: Option<usize>) -> Runtime {
    spawn_named_runtime_with_start_hook(thread_name, num_worker_threads, || {})
}

pub fn spawn_named_runtime_with_start_hook<F>(
    thread_name: String,
    num_worker_threads: Option<usize>,
    on_thread_start: F,
) -> Runtime
where
    F: Fn() + Send + Sync + 'static,
{
    const MAX_BLOCKING_THREADS: usize = 64;

    // 校验名称长度，避免线程 ID 拼接后超过系统显示边界。
    if thread_name.len() > MAX_THREAD_NAME_LENGTH {
        panic!(
            "The given runtime thread name is too long! Max length: {}, given name: {}",
            MAX_THREAD_NAME_LENGTH, thread_name
        );
    }

    // 创建多线程 runtime builder，并为每个 worker 拼接稳定的序号。
    let atomic_id = AtomicUsize::new(0);
    let thread_name_clone = thread_name.clone();
    let mut builder = Builder::new_multi_thread();
    builder
        .thread_name_fn(move || {
            let id = atomic_id.fetch_add(1, Ordering::SeqCst);
            format!("{}-{}", thread_name_clone, id)
        })
        .on_thread_start(on_thread_start)
        .disable_lifo_slot()
        // 限制 `spawn_blocking()` 的并发阻塞任务数，避免大量 REST API 等阻塞调用压垮节点。
        .max_blocking_threads(MAX_BLOCKING_THREADS)
        .enable_all();
    if let Some(num_worker_threads) = num_worker_threads {
        builder.worker_threads(num_worker_threads);
    }

    // 构建并返回 runtime；线程池随后由调用方负责持有或关闭。
    builder.build().unwrap_or_else(|error| {
        panic!(
            "Failed to spawn named runtime! Name: {:?}, Error: {:?}",
            thread_name, error
        )
    })
}

/// 返回带命名线程的 rayon 线程池，便于调试时区分 CPU 工作线程。
/// 线程池不提供异步取消语义；已运行闭包需要自行返回，drop 时由 rayon 完成收尾。
pub fn spawn_rayon_thread_pool(
    thread_name: String,
    num_worker_threads: Option<usize>,
) -> ThreadPool {
    spawn_rayon_thread_pool_with_start_hook(thread_name, num_worker_threads, || {})
}

pub fn spawn_rayon_thread_pool_with_start_hook<F>(
    thread_name: String,
    num_worker_threads: Option<usize>,
    on_thread_start: F,
) -> ThreadPool
where
    F: Fn() + Send + Sync + 'static,
{
    // 校验名称长度，避免拼接线程序号后超过系统显示边界。
    if thread_name.len() > MAX_THREAD_NAME_LENGTH {
        panic!(
            "The given runtime thread name is too long! Max length: {}, given name: {}",
            MAX_THREAD_NAME_LENGTH, thread_name
        );
    }

    let thread_name_clone = thread_name.clone();
    let mut builder = ThreadPoolBuilder::new()
        .thread_name(move |index| format!("{}-{index}", thread_name_clone))
        .start_handler(move |_| on_thread_start());

    if let Some(num_worker_threads) = num_worker_threads {
        builder = builder.num_threads(num_worker_threads);
    }

    // 构建并返回线程池；调用方持有它来界定任务提交边界。
    builder.build().unwrap_or_else(|error| {
        panic!(
            "Failed to spawn named rayon thread pool! Name: {:?}, Error: {:?}",
            thread_name, error
        )
    })
}
