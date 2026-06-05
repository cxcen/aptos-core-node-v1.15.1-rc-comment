// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `aptos_channel` 提供一个 keyed mpsc channel，包含 `aptos_channel::Sender` 和
//! `aptos_channel::Receiver` 两端。
//!
//! 与普通 mpsc 不同，这里的内部队列由 `PerKeyQueue` 管理：每个 key 都有独立有界队列，
//! key 之间 round-robin 调度，key 内部按 `FIFO`、`LIFO` 或 `KLAST` 策略决定读取和淘汰。
//! 因此它主要提供按 key 隔离的容量控制和显式丢弃策略，而不是 sender 侧阻塞式
//! backpressure。
use crate::message_queues::{PerKeyQueue, QueueStyle};
use anyhow::{ensure, Result};
use aptos_infallible::{Mutex, NonZeroUsize};
use aptos_metrics_core::IntCounterVec;
use futures::{
    channel::oneshot,
    stream::{FusedStream, Stream},
};
use std::{
    fmt::{Debug, Formatter},
    hash::Hash,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll, Waker},
};

/// `Receiver` 和所有 `Sender` 共享的模块内部状态。
#[derive(Debug)]
struct SharedState<K: Eq + Hash + Clone, M> {
    /// channel 内部的 keyed 消息队列，值中可携带一条反馈 oneshot。
    internal_queue: PerKeyQueue<K, (M, Option<oneshot::Sender<ElementStatus<M>>>)>,
    /// 队列为空时 `Receiver` 在这里登记自己的 `Waker`。
    ///
    /// `Sender` 入队新消息后会取走并 wake 这个 waker；最后一个 `Sender` drop 时也会 wake
    /// receiver，使其在 drain 完队列后能观察到终止状态。
    waker: Option<Waker>,
    /// 当前存活的 sender 数量。降到 0 表示不会再有新消息入队。
    num_senders: usize,
    /// receiver 是否已经 drop。之后的 push 会返回 channel closed 错误。
    receiver_dropped: bool,
    /// stream 是否已经终止。只有所有 sender 都已 drop 且内部队列已 drain 完才算终止。
    stream_terminated: bool,
}

/// `aptos_channel` 的发送端。
#[derive(Debug)]
pub struct Sender<K: Eq + Hash + Clone, M> {
    shared_state: Arc<Mutex<SharedState<K, M>>>,
}

/// 已插入 `aptos_channel` 的元素状态。
///
/// 元素被 receiver 成功取出时，发送端会收到 `ElementStatus::Dequeued`。元素因队列容量和
/// [`QueueStyle`] 被淘汰时，发送端会收到携带原元素的 `ElementStatus::Dropped`。
pub enum ElementStatus<M> {
    Dequeued,
    Dropped(M),
}

impl<M: PartialEq> PartialEq for ElementStatus<M> {
    fn eq(&self, other: &ElementStatus<M>) -> bool {
        match (self, other) {
            (ElementStatus::Dequeued, ElementStatus::Dequeued) => true,
            (ElementStatus::Dropped(a), ElementStatus::Dropped(b)) => a.eq(b),
            _ => false,
        }
    }
}

impl<M: Debug> Debug for ElementStatus<M> {
    fn fmt(&self, f: &mut Formatter) -> std::result::Result<(), std::fmt::Error> {
        match self {
            ElementStatus::Dequeued => write!(f, "Dequeued"),
            ElementStatus::Dropped(v) => write!(f, "Dropped({:?})", v),
        }
    }
}

impl<K: Eq + Hash + Clone, M> Sender<K, M> {
    /// 将消息同步加入内部 keyed 队列。
    ///
    /// 如果 receiver 已 drop，则返回错误。队列满时不会阻塞 sender，而是由 [`QueueStyle`]
    /// 决定丢弃新消息或既有消息。
    pub fn push(&self, key: K, message: M) -> Result<()> {
        self.push_with_feedback(key, message, None)
    }

    /// 类似 `push`，但当本次新消息因 per-key 队列已满而被立即丢弃时返回错误。
    ///
    /// 注意：在会淘汰旧消息的策略下，例如 `LIFO` 或 `KLAST`，如果新消息被接受而旧消息被
    /// 丢弃，此方法仍返回 `Ok(())`。
    pub fn push_expect_enqueued(&self, key: K, message: M) -> Result<()> {
        let (status_tx, mut status_rx) = oneshot::channel();
        self.push_with_feedback(key, message, Some(status_tx))?;
        if let Ok(Some(ElementStatus::Dropped(_))) = status_rx.try_recv() {
            anyhow::bail!("Channel queue is full");
        }
        Ok(())
    }

    /// 类似 `push`，但允许调用方传入 `oneshot::Sender`，以便在消息最终被 dequeue 或被淘汰时
    /// 收到反馈。
    pub fn push_with_feedback(
        &self,
        key: K,
        message: M,
        status_ch: Option<oneshot::Sender<ElementStatus<M>>>,
    ) -> Result<()> {
        let mut shared_state = self.shared_state.lock();
        ensure!(!shared_state.receiver_dropped, "Channel is closed");
        debug_assert!(shared_state.num_senders > 0);

        let dropped = shared_state.internal_queue.push(key, (message, status_ch));
        // 如果本次消息或既有消息因队列满而被丢弃，并且该消息注册过反馈 channel，则通知
        // 对应发送方。反馈接收端已经消失时忽略发送错误。
        if let Some((dropped_val, Some(dropped_status_ch))) = dropped {
            let _err = dropped_status_ch.send(ElementStatus::Dropped(dropped_val));
        }
        if let Some(w) = shared_state.waker.take() {
            w.wake();
        }
        Ok(())
    }
}

impl<K: Eq + Hash + Clone, M> Clone for Sender<K, M> {
    fn clone(&self) -> Self {
        let shared_state = self.shared_state.clone();
        {
            let mut shared_state_lock = shared_state.lock();
            debug_assert!(shared_state_lock.num_senders > 0);
            shared_state_lock.num_senders += 1;
        }
        Sender { shared_state }
    }
}

impl<K: Eq + Hash + Clone, M> Drop for Sender<K, M> {
    fn drop(&mut self) {
        let mut shared_state = self.shared_state.lock();

        debug_assert!(shared_state.num_senders > 0);
        shared_state.num_senders -= 1;

        if shared_state.num_senders == 0 {
            if let Some(waker) = shared_state.waker.take() {
                waker.wake();
            }
        }
    }
}

/// `aptos_channel` 的接收端，也是唯一的 stream consumer。
#[derive(Debug)]
pub struct Receiver<K: Eq + Hash + Clone, M> {
    shared_state: Arc<Mutex<SharedState<K, M>>>,
}

impl<K: Eq + Hash + Clone, M> Receiver<K, M> {
    /// 移除全部尚未消费的 pending 消息，并清理内部 per-key 队列结构。
    ///
    /// 该方法直接清空队列；已注册的 feedback oneshot 会随消息一起 drop，而不会主动发送
    /// `ElementStatus::Dropped`。
    pub fn clear(&self) {
        let mut shared_state = self.shared_state.lock();
        shared_state.internal_queue.clear();
    }
}

impl<K: Eq + Hash + Clone, M> Drop for Receiver<K, M> {
    fn drop(&mut self) {
        let mut shared_state = self.shared_state.lock();
        debug_assert!(!shared_state.receiver_dropped);
        shared_state.receiver_dropped = true;
    }
}

impl<K: Eq + Hash + Clone, M> Stream for Receiver<K, M> {
    type Item = M;

    /// 检查内部队列中是否已有可消费消息。
    ///
    /// 有消息时立即返回 `Poll::Ready(Some(_))` 并发送 `ElementStatus::Dequeued` 反馈；队列空
    /// 且仍有 sender 时，保存当前 task 的 waker 并返回 `Poll::Pending`；所有 sender 已 drop
    /// 且队列已 drain 完时，标记 stream terminated 并返回 `Poll::Ready(None)`。
    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut shared_state = self.shared_state.lock();
        if let Some((val, status_ch)) = shared_state.internal_queue.pop() {
            if let Some(status_ch) = status_ch {
                let _err = status_ch.send(ElementStatus::Dequeued);
            }
            Poll::Ready(Some(val))
        // 所有 sender 都已 drop，且前面没有取到消息，因此 stream 现在终止。
        } else if shared_state.num_senders == 0 {
            shared_state.stream_terminated = true;
            Poll::Ready(None)
        } else {
            shared_state.waker = Some(cx.waker().clone());
            Poll::Pending
        }
    }
}

impl<K: Eq + Hash + Clone, M> FusedStream for Receiver<K, M> {
    fn is_terminated(&self) -> bool {
        self.shared_state.lock().stream_terminated
    }
}

/// 新建 `aptos_channel` 队列时使用的配置。
#[derive(Clone, Copy)]
pub struct Config {
    pub queue_style: QueueStyle,
    pub max_capacity: usize,
    pub counters: Option<&'static IntCounterVec>,
}

impl Config {
    /// `aptos_channel` 会为每个 key 维护一个子队列。
    ///
    /// `max_capacity` 控制每个子队列的容量；超过容量时，消息会按 queue style / eviction
    /// policy 被丢弃。
    pub fn new(max_capacity: usize) -> Self {
        Self {
            queue_style: QueueStyle::FIFO,
            max_capacity,
            counters: None,
        }
    }

    /// 设置队列的 push、pop 和淘汰行为，默认是 `FIFO`。
    pub fn queue_style(mut self, queue_style: QueueStyle) -> Self {
        self.queue_style = queue_style;
        self
    }

    /// 为该队列配置可选 Prometheus counter，用于记录 `enqueued`、`dequeued` 和 `dropped`
    /// 事件；默认不记录。
    pub fn counters(mut self, counters: &'static IntCounterVec) -> Self {
        self.counters = Some(counters);
        self
    }

    pub fn build<K: Eq + Hash + Clone, M>(self) -> (Sender<K, M>, Receiver<K, M>) {
        new(self.queue_style, self.max_capacity, self.counters)
    }
}

/// 创建一个新的 keyed channel，并返回发送端和接收端。
pub fn new<K: Eq + Hash + Clone, M>(
    queue_style: QueueStyle,
    max_queue_size_per_key: usize,
    counters: Option<&'static IntCounterVec>,
) -> (Sender<K, M>, Receiver<K, M>) {
    let max_queue_size_per_key =
        NonZeroUsize!(max_queue_size_per_key, "aptos_channel cannot be of size 0");
    if let Some(counters) = counters {
        counters.reset();
    }
    let shared_state = Arc::new(Mutex::new(SharedState {
        internal_queue: PerKeyQueue::new(queue_style, max_queue_size_per_key, counters),
        waker: None,
        num_senders: 1,
        receiver_dropped: false,
        stream_terminated: false,
    }));
    let shared_state_clone = Arc::clone(&shared_state);
    (Sender { shared_state }, Receiver {
        shared_state: shared_state_clone,
    })
}
