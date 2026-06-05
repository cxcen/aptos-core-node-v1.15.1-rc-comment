// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_logger::warn;
use aptos_metrics_core::{register_int_gauge_vec, IntGaugeVec, IntGaugeVecHelper};
use jemalloc_ctl::Error;
use once_cell::sync::Lazy;
use std::{sync::OnceLock, thread, time::Duration};

const COLLECTION_INTERVAL: Duration = Duration::from_secs(30);

/// jemalloc 公开 API 中的 `MALLCTL_ARENAS_ALL`，用于读取跨所有 arena 聚合后的统计。
const ARENAS_ALL: usize = 4096;

static JEMALLOC_STATS: Lazy<IntGaugeVec> = Lazy::new(|| {
    register_int_gauge_vec!("aptos_jemalloc_stats", "jemalloc allocator statistics", &[
        "stat"
    ])
    .unwrap()
});

/// 启动一个后台线程，周期性读取 jemalloc 统计并导出为 Prometheus gauge。
///
/// 该线程只影响观测能力：采集失败会记录 warning，下一轮继续尝试，不会改变 allocator 配置、
/// 内存回收策略或节点业务流程。线程当前没有 shutdown channel，随进程生命周期退出。
pub fn start_jemalloc_metrics_thread() {
    thread::Builder::new()
        .name("jemalloc-stats".into())
        .spawn(|| loop {
            thread::sleep(COLLECTION_INTERVAL);
            if let Err(e) = collect_once() {
                warn!("jemalloc-stats: collection error: {}", e);
            }
        })
        .expect("failed to spawn jemalloc-stats thread");
}

fn page_size() -> usize {
    static PAGE_SIZE: OnceLock<usize> = OnceLock::new();
    *PAGE_SIZE.get_or_init(|| {
        let key = b"arenas.page\0";
        unsafe { jemalloc_ctl::raw::read(key) }.expect("failed to read arenas.page")
    })
}

/// 从 merged arena 命名空间下的 mallctl key 读取类型为 `T` 的值。
///
/// 调用方必须确保 `T` 与 jemalloc 对应 key 的实际类型一致；这里的 `unsafe` 只包住 raw
/// mallctl 读取，不校验 key 与 Rust 类型是否匹配。
unsafe fn read_arena<T: Copy>(name: &str) -> Result<T, Error> {
    let key = format!("stats.arenas.{ARENAS_ALL}.{name}\0");
    unsafe { jemalloc_ctl::raw::read(key.as_bytes()) }
}

fn set_gauge(name: &str, val: i64) {
    JEMALLOC_STATS.set_with(&[name], val);
}

fn collect_once() -> Result<(), Error> {
    // 推进 jemalloc epoch，确保后续 stats 读取尽量反映最新 allocator 状态。
    jemalloc_ctl::epoch::advance()?;

    // 全局字节级统计。
    set_gauge(
        "allocated_bytes",
        jemalloc_ctl::stats::allocated::read()? as i64,
    );
    set_gauge("active_bytes", jemalloc_ctl::stats::active::read()? as i64);
    set_gauge(
        "metadata_bytes",
        jemalloc_ctl::stats::metadata::read()? as i64,
    );
    set_gauge(
        "resident_bytes",
        jemalloc_ctl::stats::resident::read()? as i64,
    );
    set_gauge("mapped_bytes", jemalloc_ctl::stats::mapped::read()? as i64);
    set_gauge(
        "retained_bytes",
        jemalloc_ctl::stats::retained::read()? as i64,
    );

    // 通过 raw mallctl 读取跨所有 arena 聚合后的统计。
    let page_size = page_size();
    unsafe {
        set_gauge(
            "dirty_bytes",
            (read_arena::<usize>("pdirty")? * page_size) as i64,
        );
        set_gauge(
            "muzzy_bytes",
            (read_arena::<usize>("pmuzzy")? * page_size) as i64,
        );
        set_gauge("tcache_bytes", read_arena::<usize>("tcache_bytes")? as i64);
    }

    // metadata THP 表示支撑 jemalloc metadata 的 transparent huge page 数量。
    let n_thp: usize = unsafe { jemalloc_ctl::raw::read(b"stats.metadata_thp\0") }?;
    set_gauge("metadata_thp_pages", n_thp as i64);

    if let Err(e) = collect_hpa_stats(page_size) {
        warn!("jemalloc-stats: HPA collection error: {}", e);
    }

    Ok(())
}

fn collect_hpa_stats(page_size: usize) -> Result<(), Error> {
    unsafe {
        // hugification 与 purge 计数器是单调递增的 u64。
        set_gauge(
            "hpa_nhugifies",
            read_arena::<u64>("hpa_shard.nhugifies")? as i64,
        );
        set_gauge(
            "hpa_ndehugifies",
            read_arena::<u64>("hpa_shard.ndehugifies")? as i64,
        );
        set_gauge(
            "hpa_npurge_passes",
            read_arena::<u64>("hpa_shard.npurge_passes")? as i64,
        );
        set_gauge(
            "hpa_npurges",
            read_arena::<u64>("hpa_shard.npurges")? as i64,
        );

        // full slab 按 huge 与 non-huge 拆分的统计。
        set_gauge(
            "hpa_full_slabs_npageslabs_huge",
            read_arena::<usize>("hpa_shard.full_slabs.npageslabs_huge")? as i64,
        );
        set_gauge(
            "hpa_full_slabs_npageslabs_nonhuge",
            read_arena::<usize>("hpa_shard.full_slabs.npageslabs_nonhuge")? as i64,
        );
        set_gauge(
            "hpa_full_slabs_active_huge_bytes",
            (read_arena::<usize>("hpa_shard.full_slabs.nactive_huge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_full_slabs_active_nonhuge_bytes",
            (read_arena::<usize>("hpa_shard.full_slabs.nactive_nonhuge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_full_slabs_dirty_huge_bytes",
            (read_arena::<usize>("hpa_shard.full_slabs.ndirty_huge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_full_slabs_dirty_nonhuge_bytes",
            (read_arena::<usize>("hpa_shard.full_slabs.ndirty_nonhuge")? * page_size) as i64,
        );

        // empty slab 按 huge 与 non-huge 拆分的统计。
        set_gauge(
            "hpa_empty_slabs_npageslabs_huge",
            read_arena::<usize>("hpa_shard.empty_slabs.npageslabs_huge")? as i64,
        );
        set_gauge(
            "hpa_empty_slabs_npageslabs_nonhuge",
            read_arena::<usize>("hpa_shard.empty_slabs.npageslabs_nonhuge")? as i64,
        );
        set_gauge(
            "hpa_empty_slabs_active_huge_bytes",
            (read_arena::<usize>("hpa_shard.empty_slabs.nactive_huge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_empty_slabs_active_nonhuge_bytes",
            (read_arena::<usize>("hpa_shard.empty_slabs.nactive_nonhuge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_empty_slabs_dirty_huge_bytes",
            (read_arena::<usize>("hpa_shard.empty_slabs.ndirty_huge")? * page_size) as i64,
        );
        set_gauge(
            "hpa_empty_slabs_dirty_nonhuge_bytes",
            (read_arena::<usize>("hpa_shard.empty_slabs.ndirty_nonhuge")? * page_size) as i64,
        );

        // SEC (Small Extent Cache) 统计。
        set_gauge(
            "hpa_sec_bytes",
            read_arena::<usize>("hpa_sec_bytes")? as i64,
        );
    }

    Ok(())
}
