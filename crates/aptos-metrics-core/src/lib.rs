// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub use crate::{
    avg_counter::{register_avg_counter, register_avg_counter_vec},
    thread_local::{ThreadLocalHistogramVec, ThreadLocalIntCounter, ThreadLocalIntCounterVec},
};
// 从 prometheus crate 重新导出 counter/gauge/histogram 类型和注册辅助宏。
pub use prometheus::{
    exponential_buckets, gather, histogram_opts, register_counter, register_gauge,
    register_gauge_vec, register_histogram, register_histogram_vec, register_int_counter,
    register_int_counter_vec, register_int_gauge, register_int_gauge_vec, Counter, Encoder, Gauge,
    GaugeVec, Histogram, HistogramTimer, HistogramVec, IntCounter, IntCounterVec, IntGauge,
    IntGaugeVec, TextEncoder,
};

mod avg_counter;
pub mod const_metric;
pub mod op_counters;
pub mod thread_local;

/// 用于 HistogramVec 的观测辅助 trait，把 label 绑定和 timer/observe 调用合并在一起。
pub trait TimerHelper {
    type TimerType<'a>
    where
        Self: 'a;

    fn timer_with<'a>(&'static self, labels: &'a [&str]) -> Self::TimerType<'a>;

    fn observe_with(&'static self, labels: &[&str], val: f64);
}

impl TimerHelper for HistogramVec {
    type TimerType<'a> = HistogramTimer;

    fn timer_with<'a>(&'static self, labels: &'a [&str]) -> Self::TimerType<'a> {
        self.with_label_values(labels).start_timer()
    }

    fn observe_with(&'static self, labels: &[&str], val: f64) {
        self.with_label_values(labels).observe(val);
    }
}

/// 通过 RAII gauge 观测当前并发量，创建时递增，并在 drop 时递减。
pub struct ConcurrencyGauge {
    gauge: IntGauge,
}

impl ConcurrencyGauge {
    fn new(gauge: IntGauge) -> Self {
        gauge.inc();
        Self { gauge }
    }
}

impl Drop for ConcurrencyGauge {
    fn drop(&mut self) {
        self.gauge.dec();
    }
}

/// 用于 IntGaugeVec 的 label 辅助方法。
pub trait IntGaugeVecHelper {
    fn set_with(&self, labels: &[&str], val: i64);

    fn concurrency_with(&self, labels: &[&str]) -> ConcurrencyGauge;
}

impl IntGaugeVecHelper for IntGaugeVec {
    fn set_with(&self, labels: &[&str], val: i64) {
        self.with_label_values(labels).set(val)
    }

    fn concurrency_with(&self, labels: &[&str]) -> ConcurrencyGauge {
        ConcurrencyGauge::new(self.with_label_values(labels))
    }
}

/// 用于 IntCounterVec 的 label 辅助方法。
pub trait IntCounterVecHelper {
    type IntType;

    fn inc_with(&'static self, labels: &[&str]);

    fn inc_with_by(&'static self, labels: &[&str], by: Self::IntType);
}

impl IntCounterVecHelper for IntCounterVec {
    type IntType = u64;

    fn inc_with(&'static self, labels: &[&str]) {
        self.with_label_values(labels).inc()
    }

    fn inc_with_by(&'static self, labels: &[&str], v: Self::IntType) {
        self.with_label_values(labels).inc_by(v)
    }
}

/// 用于 IntCounter 的递增辅助方法，统一静态指标调用形式。
pub trait IntCounterHelper {
    type IntType;

    fn inc(&'static self);

    fn inc_by(&'static self, v: Self::IntType);
}
