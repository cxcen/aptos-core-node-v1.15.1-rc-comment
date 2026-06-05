// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(unix)]
pub use jemallocator;

#[cfg(unix)]
mod metrics;
#[cfg(unix)]
pub use metrics::start_jemalloc_metrics_thread;

/// 将 jemalloc 设置为当前 binary 的全局 allocator，并写入 `malloc_conf` 默认配置。
///
/// 该宏应在 binary crate 的顶层 `main.rs` 调用。它产生进程级副作用：整个进程的 Rust 全局
/// allocator 都会切换为 jemalloc。运行期仍可通过 `MALLOC_CONF` 环境变量覆盖配置；非 Unix
/// 平台不会安装 jemalloc。
///
/// 配置说明：
///   - `prof:true,lg_prof_sample:23`：启用 heap profiling，采样间隔为 8 MiB。
///   - `percpu_arena:percpu`：使用 per-CPU arena 降低跨线程争用，同时避免默认 arena 数过多。
///   - `hpa:true,metadata_thp:auto`：使用 Huge Pages 降低 dTLB miss；macOS 会忽略该项。
///   - `background_thread:true,max_background_threads:4`：启用后台 purge 线程。
///   - `dirty_decay_ms:30000,muzzy_decay_ms:120000`：用更长 decay 换取更少 `madvise` syscall。
///   - `lg_tcache_max:16,tcache_nslots_large:32`：64 KiB thread-cache 上限，用于节点热路径中
///     常见的 40 KiB 分配。
#[macro_export]
macro_rules! setup_jemalloc {
    () => {
        #[cfg(unix)]
        #[global_allocator]
        static ALLOC: $crate::jemallocator::Jemalloc = $crate::jemallocator::Jemalloc;

        #[allow(unsafe_code, non_upper_case_globals)]
        #[cfg(unix)]
        #[used]
        #[unsafe(no_mangle)]
        pub static mut malloc_conf: *const ::std::ffi::c_char = c"\
              prof:true,lg_prof_sample:23,\
              percpu_arena:percpu,\
              hpa:true,metadata_thp:auto,\
              background_thread:true,max_background_threads:4,\
              dirty_decay_ms:30000,muzzy_decay_ms:120000,\
              lg_tcache_max:16,tcache_nslots_large:32"
            .as_ptr()
            .cast();
    };
}
