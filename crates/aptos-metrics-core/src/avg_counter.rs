// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use prometheus::{register_histogram, register_histogram_vec, Histogram, HistogramVec};

// 使用 histogram 而不是一对 sum/count counter，保证 observe 和 fetch 的原子性。
// 这里的 Histogram 已经正确处理这个并发观测语义。
pub fn register_avg_counter(name: &str, desc: &str) -> Histogram {
    register_histogram!(
        name,
        desc,
        // 这里的 histogram 至少需要一个 bucket，否则会使用默认 bucket。
        vec![0.5],
    )
    .unwrap()
}

pub fn register_avg_counter_vec(name: &str, desc: &str, labels: &[&str]) -> HistogramVec {
    register_histogram_vec!(
        name,
        desc,
        labels,
        // 这里的 histogram 至少需要一个 bucket，否则会使用默认 bucket。
        vec![0.5],
    )
    .unwrap()
}
