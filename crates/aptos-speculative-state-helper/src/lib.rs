// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 用于跟踪可能来自 speculative transaction execution 的 event 和状态。
//!
//! 典型场景是 BlockSTM parallel executor，也可用于其他 speculative execution 上下文：某笔
//! transaction 可能先被 speculative 执行，随后执行结果被 invalidated 并丢弃，然后再次执行。
//! 因此，event 或状态需要先被 buffer，在执行被丢弃时清理，在执行真正 finalized 时 flush。
//! 本 crate 中的组件都可以并发使用，也预期被并发使用。
//!
//! event flush 会异步执行，并通过 rayon global pool 并行 dispatch；critical path 上的记录、
//! 清理和初始化路径尽量保持轻量。flush 只兑现已经 finalized 的 speculative event，不改变
//! executor 对 transaction 是否有效的判断。
//!
//! 状态方面，目前只实现了 [`SpeculativeCounter`]。未来可以实现类似 [`SpeculativeEvents`] 的
//! 通用 speculative state 容器，并通过 trait 约束状态更新方式。
//!
//! speculative logging 的使用示例可参考 tests/logging.rs。

// 抑制不准确 warning；去掉 mut 后 take_counts 方法会停止编译。
#![allow(unused_mut)]

use aptos_infallible::Mutex;
use crossbeam::utils::CachePadded;
use rayon::prelude::*;
use std::sync::atomic::{AtomicUsize, Ordering};

#[cfg(test)]
mod tests;

const EVENT_DISPATCH_BATCH_SIZE: usize = 25;

/// speculative event trait。
///
/// 事件只需要提供 `dispatch()`：它会消费事件本身，并通过副作用体现最终行为。只有当
/// speculative event 被 finalized 时才应 dispatch。
pub trait SpeculativeEvent {
    fn dispatch(self);
}

// event 存储容器的类型别名。
type EventStore<T> = Vec<CachePadded<Mutex<Vec<T>>>>;

/// 按 transaction index 存储 speculative event 的容器。
///
/// 调用方可以清理某个 transaction 或全部 transaction 的 event；当执行 finalized 后，可以
/// flush 尚未清理的 event。底层 storage 必须能容纳所有 transaction index，并由
/// `new(num_txns)` 初始化尺寸。
pub struct SpeculativeEvents<E: Send> {
    events: EventStore<E>,
}

impl<E: Send + SpeculativeEvent + 'static> SpeculativeEvents<E> {
    // 如果当前 event storage 长度足够，则返回引用；否则返回尺寸错误。
    fn events_with_checked_length(&self, min_length: usize) -> anyhow::Result<&EventStore<E>> {
        let len = self.events.len();
        if len < min_length {
            anyhow::bail!(
                "speculative events storage len = {} < required {} (was not sized appropriately)",
                len,
                min_length
            );
        }
        Ok(&self.events)
    }

    /// 创建用于记录 transaction index `0..num_txns` speculative event 的 storage。
    pub fn new(num_txns: usize) -> Self {
        Self {
            events: (0..num_txns)
                .map(|_| CachePadded::new(Mutex::new(Vec::new())))
                .collect(),
        }
    }

    /// 记录某个 transaction 的 speculative event。
    ///
    /// 返回错误表示底层 speculative event storage 尺寸不足，无法容纳给定 transaction index。
    pub fn record(&self, txn_idx: usize, event: E) -> anyhow::Result<()> {
        let events = self.events_with_checked_length(txn_idx + 1)?;

        // TODO: 检查常见大小和元素数量；如果默认 Vec capacity 不合适，可以考虑显式覆盖。
        events[txn_idx].lock().push(event);
        Ok(())
    }

    /// 清理指定 transaction 当前已记录的 speculative event。
    pub fn clear_txn_events(&self, txn_idx: usize) -> anyhow::Result<()> {
        let events = self.events_with_checked_length(txn_idx + 1)?;
        events[txn_idx].lock().clear();
        Ok(())
    }

    /// 清理所有 transaction 当前已记录的 speculative event。
    pub fn clear_all_events(&self) {
        // TODO: 如有需要可改为并行清理。
        for event in &self.events {
            event.lock().clear();
        }
    }

    /// 异步 flush 前 `num_to_flush` 个 transaction 的 event。
    ///
    /// flush 会在 rayon global pool 中并行执行，并消费 self；超过 `num_txns` 的
    /// `num_to_flush` 会被截断到实际 event storage 长度。
    pub fn flush(mut self, num_to_flush: usize) {
        let num_to_flush = num_to_flush.min(self.events.len());
        let to_flush = self.events.drain(..num_to_flush).collect::<Vec<_>>();
        rayon::spawn(move || {
            to_flush
                .into_par_iter()
                .with_min_len(EVENT_DISPATCH_BATCH_SIZE)
                .for_each(|m| {
                    for event in m.into_inner().into_inner() {
                        event.dispatch();
                    }
                });
        });
    }
}

// counter 存储容器。后续可通过 trait 泛化到其他 Atomic 类型。
#[derive(Debug)]
struct CounterStore {
    counts: Vec<CachePadded<AtomicUsize>>,
    total: AtomicUsize,
}

impl CounterStore {
    fn new(len: usize) -> Self {
        Self {
            counts: (0..len)
                .map(|_| CachePadded::new(AtomicUsize::new(0)))
                .collect(),
            total: AtomicUsize::new(0),
        }
    }

    fn take_counts(mut self) -> Vec<usize> {
        self.counts
            .into_iter()
            .map(|c| c.load(Ordering::Acquire))
            .collect()
    }
}

/// 按 transaction 存储 speculative count 的容器。
///
/// 调用方可以把某个 transaction 的当前 count 清零，例如该 transaction abort 时。清理全部
/// transaction count 不单独支持，调用方应创建新的 [`SpeculativeCounter`]。`take_total` 和
/// `take_counts` 会消费 self，设计上应在 speculative execution 结束后的 quiescent period
/// 调用。实现针对总量读取做了优化，不需要每次汇总单个 transaction count；需要跟踪单个
/// transaction count 时会付出少量额外开销。
#[derive(Debug)]
pub struct SpeculativeCounter {
    count_store: CounterStore,
}

impl SpeculativeCounter {
    // 如果当前 counter storage 长度足够，则返回引用；否则返回尺寸错误。
    fn store_with_checked_length(&self, min_length: usize) -> anyhow::Result<&CounterStore> {
        let len = self.count_store.counts.len();
        if len < min_length {
            anyhow::bail!(
                "speculative counters storage len = {} < required {} (was not sized appropriately)",
                len,
                min_length
            );
        }
        Ok(&self.count_store)
    }

    /// 创建用于 transaction index `0..num_txns` speculative counting 的 storage。
    pub fn new(num_txns: usize) -> Self {
        Self {
            count_store: CounterStore::new(num_txns),
        }
    }

    /// 为指定 transaction 的 speculative counter 增加 `delta`。
    ///
    /// 返回错误表示底层 speculative storage 尺寸不足，无法容纳给定 transaction index。
    /// `Ok(usize)` 返回的是该 transaction 此次增加前的当前 speculative count，不包含之前已
    /// 被清零的 count。
    pub fn fetch_add(&self, txn_idx: usize, delta: usize) -> anyhow::Result<usize> {
        let store = self.store_with_checked_length(txn_idx + 1)?;

        // total counter 通过原子值维护，但只会在 take 路径消费；这里使用 Relaxed 更新即可。
        store.total.fetch_add(delta, Ordering::Relaxed);

        Ok(store.counts[txn_idx].fetch_add(delta, Ordering::SeqCst))
    }

    /// 将指定 transaction 的 counter 设为 0，用于清理其 speculative count。
    pub fn set_counter_to_zero(&self, txn_idx: usize) -> anyhow::Result<()> {
        let store = self.store_with_checked_length(txn_idx + 1)?;

        let prev_cnt = store.counts[txn_idx].swap(0, Ordering::SeqCst);
        let prev_total = store.total.fetch_sub(prev_cnt, Ordering::SeqCst);
        assert!(
            prev_total >= prev_cnt,
            "Total count can't be smaller than transaction counter value"
        );

        Ok(())
    }

    /// 消费 self，并返回总 counter 值，即所有 per-txn counter 的和。
    pub fn take_total(self) -> usize {
        self.count_store.total.load(Ordering::SeqCst)
    }

    /// 消费 self，并返回所有 counter 的最终值。
    pub fn take_counts(mut self) -> Vec<usize> {
        self.count_store.take_counts()
    }
}
