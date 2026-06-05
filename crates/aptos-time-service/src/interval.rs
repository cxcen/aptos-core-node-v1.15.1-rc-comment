// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{Sleep, SleepTrait, ZERO_DURATION};
use futures::{
    future::Future,
    ready,
    stream::{FusedStream, Stream},
};
use pin_project::pin_project;
use std::{
    pin::Pin,
    task::{Context, Poll},
    time::Duration,
};

/// [`TimeServiceTrait::interval`](crate::TimeServiceTrait::interval) 返回的 stream。
///
/// 结构主要参考 [`tokio::time::Interval`]，但使用本 crate 的 `Sleep` future，因此能在
/// mock time 中被测试控制。
#[pin_project]
#[must_use = "streams do nothing unless you `.await` or poll them"]
#[derive(Debug)]
pub struct Interval {
    #[pin]
    delay: Sleep,
    period: Duration,
}

impl Interval {
    pub fn new(delay: Sleep, period: Duration) -> Self {
        assert!(period > ZERO_DURATION, "`period` must be non-zero.");

        Self { delay, period }
    }
}

impl Stream for Interval {
    type Item = ();

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let mut this = self.project();

        // 等待当前 delay 完成。
        ready!(this.delay.as_mut().poll(cx));

        // 在返回本次 tick 前重置 delay，为下一轮 tick 做准备。
        this.delay.reset(*this.period);

        Poll::Ready(Some(()))
    }
}

impl FusedStream for Interval {
    /// 这里实现 [`FusedStream`]，方便调用方在 `futures::select!` 中使用 [`Interval`]。
    ///
    /// 注意：[`Interval`] stream 不会自然结束，因此该函数总是返回 `false`。
    fn is_terminated(&self) -> bool {
        false
    }
}
