// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::Sleep;
use futures::future::Future;
use pin_project::pin_project;
use std::{
    pin::Pin,
    task::{Context, Poll},
};
use thiserror::Error;

/// [`Timeout`] 到期时返回的错误。
#[derive(Debug, Error, Eq, PartialEq)]
#[error("timeout elapsed")]
pub struct Elapsed;

/// [`TimeServiceTrait::timeout`](crate::TimeServiceTrait::timeout) 返回的 future。
///
/// 结构主要参考 [`tokio::time::Timeout`]，但使用本 crate 的 `Sleep` future，因此能在
/// mock time 中被测试控制。
#[pin_project]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub struct Timeout<F> {
    #[pin]
    future: F,
    #[pin]
    delay: Sleep,
}

impl<F> Timeout<F> {
    pub fn new(future: F, delay: Sleep) -> Self {
        Self { future, delay }
    }

    /// 消费该 timeout，并返回内部原始 future。
    pub fn into_inner(self) -> F {
        self.future
    }
}

impl<F: Future> Future for Timeout<F> {
    type Output = Result<F::Output, Elapsed>;

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let this = self.project();

        // 先 poll 被包装的 future；如果它先完成，timeout 成功。
        if let Poll::Ready(v) = this.future.poll(cx) {
            return Poll::Ready(Ok(v));
        }

        // 再检查计时器；如果计时器先完成，则返回 Elapsed。
        this.delay.poll(cx).map(|_| Err(Elapsed))
    }
}
