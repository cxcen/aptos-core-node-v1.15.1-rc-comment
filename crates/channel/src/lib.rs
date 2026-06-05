// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 提供带 [`IntGauge`] 的 mpsc（multi-producer single-consumer）channel。
//!
//! 该 gauge 记录当前 pending 的 queued item 数量。系统中只有一个 [`Receiver`]，但可以有
//! 多个 [`Sender`]，并且 sender clone 成本很低。
//!
//! 本 channel 与 keyed [`aptos_channel`] 不同：这里仅有一个 FIFO 队列，并继承
//! `futures::channel::mpsc` 的 backpressure 语义。队列满时 sender 会在 `poll_ready` /
//! `start_send` 路径上等待或失败，而不是按 `LIFO` / `KLAST` 等策略淘汰已有消息。

use aptos_metrics_core::IntGauge;
use futures::{
    channel::mpsc,
    sink::Sink,
    stream::{FusedStream, Stream},
    task::{Context, Poll},
};
use std::pin::Pin;

#[cfg(test)]
mod test;

pub mod aptos_channel;
#[cfg(test)]
mod aptos_channel_test;

pub mod message_queues;
#[cfg(test)]
mod message_queues_test;

/// 携带 [`IntGauge`] 的 [`mpsc::Sender`]，用于在成功发送时增加 pending item 计数。
pub struct Sender<T> {
    inner: mpsc::Sender<T>,
    gauge: IntGauge,
}

/// 携带 [`IntGauge`] 的 [`mpsc::Receiver`]，用于在成功取出消息时减少 pending item 计数。
pub struct Receiver<T> {
    inner: mpsc::Receiver<T>,
    gauge: IntGauge,
}

impl<T> Clone for Sender<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            gauge: self.gauge.clone(),
        }
    }
}

/// `Sender` 的 [`Sink`] 语义与 [`mpsc::Sender`] 相同，但成功 `start_send` 后会递增关联的
/// [`IntGauge`]。
///
/// `poll_ready`、`poll_flush` 和 `poll_close` 的 wake / backpressure 行为完全委托给底层
/// mpsc sender。
impl<T> Sink<T> for Sender<T> {
    type Error = mpsc::SendError;

    fn poll_ready(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        (self).inner.poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, msg: T) -> Result<(), Self::Error> {
        (self).inner.start_send(msg).map(|_| self.gauge.inc())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<T> Sender<T> {
    pub fn try_send(&mut self, msg: T) -> Result<(), mpsc::SendError> {
        self.inner
            .try_send(msg)
            .map(|_| self.gauge.inc())
            .map_err(mpsc::TrySendError::into_send_error)
    }
}

impl<T> FusedStream for Receiver<T>
where
    T: std::fmt::Debug,
{
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

/// `Receiver` 的 [`Stream`] 语义与底层 mpsc receiver 相同，但每次成功 poll 出一条消息时会
/// 递减关联的 [`IntGauge`]。
impl<T> Stream for Receiver<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = Pin::new(&mut self.inner).poll_next(cx);
        if let Poll::Ready(Some(_)) = next {
            self.gauge.dec();
        }
        next
    }
}

pub fn new_test<T>(size: usize) -> (Sender<T>, Receiver<T>) {
    let gauge = IntGauge::new("TEST_COUNTER", "test").unwrap();
    new(size, &gauge)
}

/// 类似 `mpsc::channel`，创建一对带 pending gauge 的 [`Sender`] 和 [`Receiver`]。
pub fn new<T>(size: usize, gauge: &IntGauge) -> (Sender<T>, Receiver<T>) {
    gauge.set(0);
    let (sender, receiver) = mpsc::channel(size);
    (
        Sender {
            inner: sender,
            gauge: gauge.clone(),
        },
        Receiver {
            inner: receiver,
            gauge: gauge.clone(),
        },
    )
}

pub fn new_unbounded_test<T>() -> (UnboundedSender<T>, UnboundedReceiver<T>) {
    let gauge = IntGauge::new("TEST_COUNTER", "test").unwrap();
    new_unbounded(&gauge)
}

pub fn new_unbounded<T>(gauge: &IntGauge) -> (UnboundedSender<T>, UnboundedReceiver<T>) {
    gauge.set(0);
    let (sender, receiver) = mpsc::unbounded();
    (
        UnboundedSender {
            inner: sender,
            gauge: gauge.clone(),
        },
        UnboundedReceiver {
            inner: receiver,
            gauge: gauge.clone(),
        },
    )
}

pub struct UnboundedSender<T> {
    inner: mpsc::UnboundedSender<T>,
    gauge: IntGauge,
}

/// 携带 [`IntGauge`] 的 [`mpsc::UnboundedReceiver`]，用于统计当前 pending item 数量。
pub struct UnboundedReceiver<T> {
    inner: mpsc::UnboundedReceiver<T>,
    gauge: IntGauge,
}

impl<T> Clone for UnboundedSender<T> {
    fn clone(&self) -> Self {
        Self {
            inner: self.inner.clone(),
            gauge: self.gauge.clone(),
        }
    }
}

/// `UnboundedSender` 的 [`Sink`] 语义与 unbounded mpsc sender 相同，但成功发送后会递增
/// 关联的 [`IntGauge`]。
impl<T> Sink<T> for UnboundedSender<T> {
    type Error = mpsc::SendError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        (self).inner.poll_ready(cx)
    }

    fn start_send(mut self: Pin<&mut Self>, msg: T) -> Result<(), Self::Error> {
        (self).inner.start_send(msg).map(|_| self.gauge.inc())
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Pin::new(&mut self.inner).poll_close(cx)
    }
}

impl<T> FusedStream for UnboundedReceiver<T>
where
    T: std::fmt::Debug,
{
    fn is_terminated(&self) -> bool {
        self.inner.is_terminated()
    }
}

/// `UnboundedReceiver` 的 [`Stream`] 语义与底层 unbounded receiver 相同，但每次成功 poll
/// 出一条消息时会递减关联的 [`IntGauge`]。
impl<T> Stream for UnboundedReceiver<T> {
    type Item = T;

    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let next = Pin::new(&mut self.inner).poll_next(cx);
        if let Poll::Ready(Some(_)) = next {
            self.gauge.dec();
        }
        next
    }
}
