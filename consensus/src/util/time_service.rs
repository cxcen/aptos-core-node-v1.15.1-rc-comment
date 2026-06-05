// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::counters;
use aptos_logger::prelude::*;
use async_trait::async_trait;
use futures::{
    future::{AbortHandle, Abortable},
    Future, FutureExt, SinkExt,
};
use std::{pin::Pin, time::Duration};
use tokio::{runtime::Handle, time::sleep};

/// 依赖时间的操作抽象。
///
/// 实现可以绑定真实时钟，也可以在测试中使用模拟时间，让测试更快且更稳定。
/// 该抽象也为未来优化留出空间，例如用单个调度任务管理多个 timeout，
/// 而不是在 executor 中维护 O(N) 个定时任务。
#[async_trait]
pub trait TimeService: Send + Sync {
    /// timeout 后向指定 sender 发送消息，并返回可取消该任务的句柄。
    fn run_after(&self, timeout: Duration, task: Box<dyn ScheduledTask>) -> AbortHandle;

    /// 返回当前时间戳；假设时间不早于 UNIX_EPOCH。
    fn get_current_timestamp(&self) -> Duration;

    /// 构造睡眠指定时长的 future。
    ///
    /// 该函数保证 `get_current_timestamp()` 至少前进给定时长，例如：
    /// `X = time_service::get_current_timestamp();`
    /// `time_service::sleep(Y).await;`
    /// `Z = time_service::get_current_timestamp();`
    /// `assert(Z >= X + Y)`
    async fn sleep(&self, t: Duration);

    /// 等到自 UNIX_EPOCH 起的时间至少超过 `t` 1ms。
    async fn wait_until(&self, t: Duration) {
        while let Some(mut wait_duration) = t.checked_sub(self.get_current_timestamp()) {
            wait_duration += Duration::from_millis(1);
            counters::WAIT_DURATION_S.observe_duration(wait_duration);
            self.sleep(wait_duration).await;
        }
    }
}

/// 可提交给 `TimeService::run_after` 的抽象任务。
pub trait ScheduledTask: Send {
    /// 时间到期后由 `TimeService::run_after` 调用。
    /// 该函数应保持轻量，避免长时间占用定时器任务。
    fn run(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send>>;
}

/// 向指定 Sender 发送消息的定时任务。
pub struct SendTask<T>
where
    T: Send + 'static,
{
    sender: Option<aptos_channels::Sender<T>>,
    message: Option<T>,
}

impl<T> SendTask<T>
where
    T: Send + 'static,
{
    /// 为指定 sender/message 创建 `SendTask` 并装箱。
    pub fn make(sender: aptos_channels::Sender<T>, message: T) -> Box<dyn ScheduledTask> {
        Box::new(SendTask {
            sender: Some(sender),
            message: Some(message),
        })
    }
}

impl<T> ScheduledTask for SendTask<T>
where
    T: Send + 'static,
{
    fn run(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send>> {
        let mut sender = self
            .sender
            .take()
            .expect("Expect to be able to take sender");
        let message = self
            .message
            .take()
            .expect("Expect to be able to take message");
        let r = async move {
            if let Err(e) = sender.send(message).await {
                error!("Error on send: {:?}", e);
            };
        };
        r.boxed()
    }
}

/// 使用真实时钟调度任务的 `TimeService` 实现。
pub struct ClockTimeService {
    executor: Handle,
}

impl ClockTimeService {
    /// 创建基于真实时钟运行任务的 `TimeService`。
    /// 需要 executor 来调度内部辅助任务。
    pub fn new(executor: Handle) -> ClockTimeService {
        ClockTimeService { executor }
    }
}

#[async_trait]
impl TimeService for ClockTimeService {
    fn run_after(&self, timeout: Duration, mut t: Box<dyn ScheduledTask>) -> AbortHandle {
        let (abort_handle, abort_registration) = AbortHandle::new_pair();
        let task = Abortable::new(
            async move {
                sleep(timeout).await;
                t.run().await;
            },
            abort_registration,
        );
        self.executor.spawn(task);
        abort_handle
    }

    fn get_current_timestamp(&self) -> Duration {
        aptos_infallible::duration_since_epoch()
    }

    async fn sleep(&self, t: Duration) {
        sleep(t).await
    }
}

#[tokio::test]
async fn test_time_service_abort() {
    use futures::StreamExt;

    let time_service = ClockTimeService::new(tokio::runtime::Handle::current());
    let (tx, mut rx) = aptos_channels::new_test(10);
    let task1 = SendTask::make(tx.clone(), 1);
    let task2 = SendTask::make(tx.clone(), 2);
    let handle1 = time_service.run_after(Duration::from_millis(100), task1);
    let handle2 = time_service.run_after(Duration::from_millis(200), task2);
    handle1.abort();
    // task 1 被取消。
    assert_eq!(rx.next().await, Some(2));
    drop(tx);
    assert_eq!(rx.next().await, None);
    // 取消已完成任务是 no-op。
    handle2.abort();
}
