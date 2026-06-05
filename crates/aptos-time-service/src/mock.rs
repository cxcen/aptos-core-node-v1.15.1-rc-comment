// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{Sleep, SleepTrait, TimeServiceTrait, ZERO_DURATION};
use aptos_infallible::Mutex;
use futures::future::Future;
use std::{
    cmp::max,
    collections::btree_map::BTreeMap,
    fmt::Debug,
    pin::Pin,
    sync::{Arc, MutexGuard},
    task::{Context, Poll, Waker},
    time::{Duration, Instant},
};

/// TODO(philiphayes): 等 `Duration::MAX` 稳定后改用标准常量。
#[inline]
#[allow(clippy::arithmetic_side_effects)]
fn duration_max() -> Duration {
    Duration::new(u64::MAX, 1_000_000_000 - 1)
}

/// pending 队列中的每个 waiter 都有唯一 index，用于区分 deadline 相同的 waiter。
type SleepIndex = usize;

/// 模拟时间的 [`TimeService`](crate::TimeService)，允许测试精确推进时间并 wake sleeping task。
///
/// ### Auto Advance 自动推进
///
/// `MockTimeService` 可以在创建新 `Sleep` 时自动推进时间。启用 auto advance 时，deadline
/// 不超过 auto advance deadline 的新 `Sleep` 会立即 resolve，同时模拟时间推进到该等待
/// deadline。超过 auto advance deadline 的新 `Sleep` 会进入 pending 状态，必须由
/// `MockTimeService::advance_{..}` 方法手动 wake。
#[derive(Clone, Debug)]
pub struct MockTimeService {
    inner: Arc<Mutex<Inner>>,
}

#[derive(Debug)]
struct Inner {
    /// 用于生成 [`Instant`] 的时间锚点。
    ///
    /// 理论上，使用 [`Instant`] 会引入非确定性，因为每次运行的 `base_time` 不同；但
    /// [`Instant`] 是不透明类型，只要不泄漏具体值，就能维持测试中的确定性比较。
    base_time: Instant,
    /// 当前模拟时间，表示相对 `base_time` 的偏移。
    now: Duration,
    /// 如果为 `Some`，则持续 auto advance，直到模拟时间经过该 deadline。
    auto_advance_deadline: Option<Duration>,
    /// 下一个可分配给新 waiter 的唯一 index。
    next_sleep_index: SleepIndex,
    /// pending `MockSleep` 队列。
    ///
    /// 条目存放在 `BTreeMap` 中，按等待 deadline 和 entry index 排序；deadline 相同时，
    /// index 也就是插入顺序。这里不直接保存 `MockSleep`，而是保存 `Waker`，用于 sleep
    /// 完成时唤醒对应 future。
    ///
    /// 值是 `Option<Waker>`，因为 `MockSleep` 创建并注册后，到它第一次被 poll 并提供可登记
    /// waker 之间存在时间窗口。
    pending: BTreeMap<(Duration, SleepIndex), Option<Waker>>,
}

/// 当 [`MockTimeService`] 中的模拟时间推进过自身 deadline 后 resolve 的 [`Future`]。
///
/// 处于 pending 状态时，它在 `MockTimeService` 的 `pending` 队列中有一条登记项。
#[derive(Debug)]
pub struct MockSleep {
    /// 指向 `MockTimeService` 的句柄，用于访问底层 sleep 登记项。
    time_service: MockTimeService,
    /// 等待到模拟时间至少经过该 `deadline`。
    deadline: Duration,
    /// 该 waiter 的唯一 index。
    index: SleepIndex,
}

/////////////////////
// MockTimeService //
/////////////////////

impl MockTimeService {
    /// 创建不启用 auto advance 的 `MockTimeService`。
    ///
    /// 时间只会在调用 `MockTimeService::advance_{..}` 方法时推进。
    pub fn new() -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                base_time: Instant::now(),
                now: ZERO_DURATION,
                auto_advance_deadline: None,
                next_sleep_index: 0,
                pending: BTreeMap::new(),
            })),
        }
    }

    /// 创建会永久 auto advance 的 `MockTimeService`。
    pub fn new_auto_advance() -> Self {
        Self::new_auto_advance_for(duration_max())
    }

    /// 创建会 auto advance 到模拟时间经过 `deadline` 为止的 `MockTimeService`。
    pub fn new_auto_advance_for(deadline: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(Inner {
                base_time: Instant::now(),
                now: ZERO_DURATION,
                auto_advance_deadline: Some(deadline),
                next_sleep_index: 0,
                pending: BTreeMap::new(),
            })),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock()
    }

    /// 返回 pending `Sleep` waiter 数量。
    pub fn num_waiters(&self) -> usize {
        self.lock().pending.len()
    }

    /// 将时间推进到下一个 pending waiter，wake 它，并返回 wake 时间。
    ///
    /// 如果没有 waiter，则返回 `None`。
    pub fn advance_next(&self) -> Option<Duration> {
        self.lock().advance_next()
    }

    /// 将时间推进 `duration`，并 wake 所有已经到期的 pending waiter。
    ///
    /// 返回被 wake 的 waiter 数量。
    pub fn advance(&self, duration: Duration) -> usize {
        self.lock().advance(duration)
    }

    /// 将时间推进 `duration` 秒。参见 [`advance`](#method.advance)。
    pub fn advance_secs(&self, duration: u64) -> usize {
        self.lock().advance(Duration::from_secs(duration))
    }

    /// 将时间推进 `duration` 毫秒。参见 [`advance`](#method.advance)。
    pub fn advance_ms(&self, duration: u64) -> usize {
        self.lock().advance(Duration::from_millis(duration))
    }

    /// 将时间推进到下一个 pending waiter，wake 它，并返回 wake 时间。
    ///
    /// 如果没有 waiter，则返回 `None`。
    ///
    /// 随后让出给 executor，使刚被 wake 的 task 有机会运行；这些 task 可能继续创建新的
    /// `Sleep` future。
    pub async fn advance_next_async(&self) -> Option<Duration> {
        let wake_time = self.lock().advance_next();
        // 重要：yield 时不能持有锁，否则会阻塞新 `Sleep` 创建，也会阻塞已有 `Sleep` 继续运行。
        tokio::task::yield_now().await;
        wake_time
    }

    /// 将时间推进 `duration`，并 wake 所有已经到期的 pending waiter。
    ///
    /// 返回被 wake 的 waiter 数量。
    ///
    /// 随后让出给 executor，使刚被 wake 的 task 有机会运行；这些 task 可能继续创建新的
    /// `Sleep` future。
    pub async fn advance_async(&self, duration: Duration) -> usize {
        let num_woken = self.lock().advance(duration);
        // 重要：yield 时不能持有锁，否则会阻塞新 `Sleep` 创建，也会阻塞已有 `Sleep` 继续运行。
        tokio::task::yield_now().await;
        num_woken
    }

    /// 将时间推进 `duration` 秒。参见 [`advance_async`](#method.advance_async)。
    pub async fn advance_secs_async(&self, duration: u64) -> usize {
        self.advance_async(Duration::from_secs(duration)).await
    }

    /// 将时间推进 `duration` 毫秒。参见 [`advance_async`](#method.advance_async)。
    pub async fn advance_ms_async(&self, duration: u64) -> usize {
        self.advance_async(Duration::from_millis(duration)).await
    }
}

impl Default for MockTimeService {
    fn default() -> Self {
        Self::new()
    }
}

impl TimeServiceTrait for MockTimeService {
    fn now(&self) -> Instant {
        let this = self.lock();
        this.base_time + this.now
    }

    fn now_unix_time(&self) -> Duration {
        self.lock().now
    }

    fn sleep(&self, duration: Duration) -> Sleep {
        MockSleep::new(self.clone(), duration).into()
    }

    fn sleep_blocking(&self, duration: Duration) {
        let delay = self.sleep(duration);
        futures::executor::block_on(delay);
    }
}

///////////
// Inner //
///////////

impl Inner {
    fn advance_next(&mut self) -> Option<Duration> {
        // 找到 deadline 最早的条目；如果没有 pending waiter，则不推进时间并直接返回。
        let deadline = self.trigger_min_sleep()?;

        // 如果该 deadline 已在当前模拟时间之前，则不回退时间。
        self.now = max(self.now, deadline);

        Some(self.now)
    }

    fn advance(&mut self, duration: Duration) -> usize {
        // 推进模拟时间。
        self.now += duration;

        let num_waiters = self.pending.len();

        // 计算现在已经到期的 waiter 数量，也就是第一个仍 pending waiter 的位置。
        let num_expired = self
            .pending
            .keys()
            .position(|&(deadline, _index)| deadline > self.now)
            .unwrap_or(num_waiters);

        // wake 并注销所有到期 waiter。
        for _ in 0..num_expired {
            self.trigger_min_sleep()
                .expect("must be at least num_expired waiters");
        }

        num_expired
    }

    fn next_sleep_index(&mut self) -> SleepIndex {
        let index = self.next_sleep_index;
        self.next_sleep_index = self
            .next_sleep_index
            .checked_add(1)
            .expect("too many sleep entries");
        index
    }

    fn get_mut_sleep(
        &mut self,
        deadline: Duration,
        index: SleepIndex,
    ) -> Option<&mut Option<Waker>> {
        self.pending.get_mut(&(deadline, index))
    }

    fn is_sleep_registered(&self, deadline: Duration, index: SleepIndex) -> bool {
        self.pending.contains_key(&(deadline, index))
    }

    // 注册一个会 sleep `duration` 的新 waiter，并返回之后可用于查询、触发或注销它的
    // deadline 与 index。
    fn register_sleep(
        &mut self,
        duration: Duration,
        maybe_waker: Option<Waker>,
    ) -> (Duration, SleepIndex) {
        let deadline = self.now + duration;
        let index = self.next_sleep_index();

        // 启用 auto advance 时，立即 resolve 未超过 auto deadline 的 sleep，并推进模拟时间。
        if let Some(auto_advance_deadline) = self.auto_advance_deadline {
            if deadline <= auto_advance_deadline {
                self.now += duration;
                return (deadline, index);
            } else {
                // 一旦新 deadline 超过 auto deadline，就关闭 auto advance。
                self.now = max(self.now, auto_advance_deadline);
                self.auto_advance_deadline = None;
            }
        }

        let prev_entry = self.pending.insert((deadline, index), maybe_waker);
        assert!(
            prev_entry.is_none(),
            "there can never be an entry at an unused SleepIndex"
        );
        (deadline, index)
    }

    // 注销指定 `deadline` 和 `index` 的 waiter，并返回其 waker（如果已有）。
    fn unregister_sleep(&mut self, deadline: Duration, index: SleepIndex) -> Option<Option<Waker>> {
        self.pending.remove(&(deadline, index))
    }

    // 注销并返回 deadline 最早的下一个 waiter。
    fn unregister_min_sleep(&mut self) -> Option<((Duration, SleepIndex), Option<Waker>)> {
        // TODO(philiphayes): 等 `BTreeMap::pop_first()` 稳定后改用它。
        let (deadline, index) = self.pending.keys().next()?;
        let deadline = *deadline;
        let index = *index;
        self.pending.remove_entry(&(deadline, index))
    }

    // wake deadline 最早的下一个 waiter，并返回 wake 时间；没有 waiter 时返回 `None`。
    fn trigger_min_sleep(&mut self) -> Option<Duration> {
        self.unregister_min_sleep()
            .map(|((deadline, _index), maybe_waker)| {
                if let Some(waker) = maybe_waker {
                    waker.wake();
                }
                deadline
            })
    }
}

///////////////
// MockSleep //
///////////////

impl MockSleep {
    fn new(time_service: MockTimeService, duration: Duration) -> Self {
        let (deadline, index) = time_service.lock().register_sleep(duration, None);

        Self {
            time_service,
            deadline,
            index,
        }
    }
}

impl SleepTrait for MockSleep {
    fn is_elapsed(&self) -> bool {
        let inner = self.time_service.lock();
        !inner.is_sleep_registered(self.deadline, self.index)
    }

    fn reset(self: Pin<&mut Self>, duration: Duration) {
        let this = self.get_mut();
        let mut inner = this.time_service.lock();

        // 如果当前 sleep 尚未触发，先从 time service 注销，并取出已登记的 waker。
        let maybe_waker = inner.unregister_sleep(this.deadline, this.index).flatten();

        // 用新的 deadline 重新注册到 time service。
        let (deadline, index) = inner.register_sleep(duration, maybe_waker);
        this.deadline = deadline;
        this.index = index;
    }

    fn reset_until(self: Pin<&mut Self>, deadline: Instant) {
        let this = self.get_mut();
        let duration = deadline.saturating_duration_since(this.time_service.now());
        Pin::new(this).reset(duration);
    }
}

impl Future for MockSleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let mut inner = self.time_service.lock();

        let maybe_entry = inner.get_mut_sleep(self.deadline, self.index);
        match maybe_entry {
            Some(maybe_waker) => {
                // 仍在等待；更新 `Waker`，以便到期时能被通知。
                maybe_waker.replace(cx.waker().clone());
                Poll::Pending
            },
            // 不在 pending 队列中表示 sleep 已完成。
            None => Poll::Ready(()),
        }
    }
}

impl Drop for MockSleep {
    fn drop(&mut self) {
        // drop/cancel 时必须从 pending 队列注销，避免留下无法触发的 waiter。
        self.time_service
            .lock()
            .unregister_sleep(self.deadline, self.index);
    }
}

///////////
// Tests //
///////////

#[cfg(test)]
mod test {
    use super::*;
    use futures::channel::oneshot;
    use tokio_test::{
        assert_pending, assert_ready, assert_ready_eq, assert_ready_err, assert_ready_ok, task,
    };

    #[tokio::test]
    async fn test_sleep() {
        let time = MockTimeService::new();

        // 初始 pending 队列应为空；推进时间不会 wake 任何 waiter。
        assert_eq!(time.num_waiters(), 0);
        assert_eq!(time.advance_next_async().await, None);
        let start = time.now();
        let start_unix = time.now_unix_time();
        assert_eq!(time.advance_async(ms(10)).await, 0);
        assert_eq!(time.now() - start, ms(10));
        assert_eq!(time.now_unix_time() - start_unix, ms(10));

        // 创建新的 sleep future，并确认它已注册进 pending 队列。
        let mut sleep = task::spawn(time.sleep(ms(10)));
        assert!(!sleep.is_woken());
        assert_eq!(time.num_waiters(), 1);
        assert_pending!(sleep.poll());

        // 在模拟时间越过 deadline 前，它不会被 wake。
        assert_eq!(time.advance_async(ms(5)).await, 0);
        assert!(!sleep.is_woken());
        assert_pending!(sleep.poll());

        // 越过 deadline 后，sleep future 应被注销、wake，并 resolve。
        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert_eq!(time.num_waiters(), 0);
        assert!(sleep.is_woken());
        assert_ready!(sleep.poll());

        // reset sleep future 应重新注册 pending waiter。
        sleep.enter(|_c, sleep| sleep.reset(ms(5)));
        assert!(!sleep.is_woken());
        assert_eq!(time.num_waiters(), 1);
        assert_pending!(sleep.poll());

        // reset 后再次越过 deadline 也应正常触发。
        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert_eq!(time.num_waiters(), 0);
        assert!(sleep.is_woken());
        assert_ready!(sleep.poll());

        // 即使 advance 前没有先 poll sleep future，也应正常触发。
        sleep.enter(|_c, sleep| sleep.reset(ms(5)));
        assert!(!sleep.is_woken());

        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert_eq!(time.num_waiters(), 0);
        assert!(!sleep.is_woken());
        assert_ready!(sleep.poll());
    }

    #[tokio::test]
    async fn test_sleep_until() {
        let time = MockTimeService::new();

        assert_eq!(time.num_waiters(), 0);

        // 使用 Instant 和 deadline 的路径也应正常工作。
        let start = time.now();
        let mut sleep = task::spawn(time.sleep_until(start + ms(10)));
        assert!(!sleep.is_woken());
        assert_eq!(time.num_waiters(), 1);
        assert_pending!(sleep.poll());

        // 在模拟时间越过 deadline 前，它不会被 wake。
        assert_eq!(time.advance_async(ms(5)).await, 0);
        assert!(!sleep.is_woken());
        assert_pending!(sleep.poll());

        // 越过 deadline 后，sleep future 应被注销、wake，并 resolve。
        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert_eq!(time.num_waiters(), 0);
        assert!(sleep.is_woken());
        assert_ready!(sleep.poll());

        // reset sleep future 应重新注册 pending waiter。
        sleep.enter(|_c, sleep| sleep.reset_until(time.now() + ms(5)));
        assert!(!sleep.is_woken());
        assert_eq!(time.num_waiters(), 1);
        assert_pending!(sleep.poll());

        // reset 后再次越过 deadline 也应正常触发。
        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert_eq!(time.num_waiters(), 0);
        assert!(sleep.is_woken());
        assert_ready!(sleep.poll());
    }

    #[tokio::test]
    async fn test_many_sleep() {
        let time = MockTimeService::new();

        assert_eq!(time.num_waiters(), 0);

        // 创建多个 sleep future，用于验证 deadline 排序和批量 wake。
        let mut sleep_5ms = task::spawn(time.sleep(ms(5)));
        let mut sleep_10ms_1 = task::spawn(time.sleep(ms(10)));
        let mut sleep_10ms_2 = task::spawn(time.sleep(ms(10)));
        let mut sleep_10ms_3 = task::spawn(time.sleep(ms(10)));
        let mut sleep_15ms = task::spawn(time.sleep(ms(15)));
        let mut sleep_20ms = task::spawn(time.sleep(ms(20)));

        assert_eq!(time.num_waiters(), 6);

        assert_pending!(sleep_5ms.poll());
        assert_pending!(sleep_10ms_1.poll());
        assert_pending!(sleep_10ms_2.poll());
        assert_pending!(sleep_10ms_3.poll());
        assert_pending!(sleep_15ms.poll());
        assert_pending!(sleep_20ms.poll());

        // 推进 10ms 后，只应留下 15ms 和 20ms 的 waiter。
        assert_eq!(time.advance_async(ms(10)).await, 4);
        assert_eq!(time.num_waiters(), 2);

        assert_ready!(sleep_5ms.poll());
        assert_ready!(sleep_10ms_1.poll());
        assert_ready!(sleep_10ms_2.poll());
        assert_ready!(sleep_10ms_3.poll());
        assert_pending!(sleep_15ms.poll());
        assert_pending!(sleep_20ms.poll());

        // 推进到下一个 deadline，触发 15ms waiter。
        assert_eq!(time.advance_next_async().await, Some(ms(15)));
        assert_eq!(time.num_waiters(), 1);

        assert_ready!(sleep_15ms.poll());
        assert_pending!(sleep_20ms.poll());

        // 再推进到下一个 deadline，触发最后的 20ms waiter。
        assert_eq!(time.advance_next_async().await, Some(ms(20)));
        assert_eq!(time.num_waiters(), 0);

        assert_ready!(sleep_20ms.poll());
    }

    #[tokio::test]
    async fn test_interval() {
        let time = MockTimeService::new();

        let mut interval = task::spawn(time.interval(ms(10)));

        assert_pending!(interval.poll_next());
        assert!(!interval.is_woken());

        // interval 第一个 tick 应立即触发。
        assert_eq!(time.advance_next_async().await, Some(ms(0)));
        assert!(interval.is_woken());
        assert_ready_eq!(interval.poll_next(), Some(()));
        assert_pending!(interval.poll_next());

        // 在经过完整 period 前，interval 不应再次触发。
        assert_eq!(time.advance_async(ms(5)).await, 0);
        assert!(!interval.is_woken());
        assert_pending!(interval.poll_next());

        // 经过完整 period 后，interval 应再次触发。
        assert_eq!(time.advance_async(ms(5)).await, 1);
        assert!(interval.is_woken());
        assert_ready_eq!(interval.poll_next(), Some(()));
        assert_pending!(interval.poll_next());
    }

    #[tokio::test]
    async fn test_timeout() {
        // future 立即 ready 时，timeout 应返回成功。
        let time = MockTimeService::new();
        let mut timeout = task::spawn(time.timeout(ms(10), async {}));
        assert_ready_ok!(timeout.poll());

        // future 与 deadline 竞争时，future 先完成则成功。
        let time = MockTimeService::new();
        let (tx, rx) = oneshot::channel();
        let mut timeout = task::spawn(time.timeout(ms(10), rx));

        assert_pending!(timeout.poll());
        assert_eq!(time.advance_async(ms(5)).await, 0);
        assert_pending!(timeout.poll());

        tx.send(()).unwrap();

        assert!(timeout.is_woken());
        assert_ready_ok!(timeout.poll()).unwrap();

        // future 与 deadline 竞争时，timeout 先到期则失败。
        let time = MockTimeService::new();
        let (_tx, rx) = oneshot::channel::<()>();
        let mut timeout = task::spawn(time.timeout(ms(10), rx));

        assert_pending!(timeout.poll());
        assert_eq!(time.advance_async(ms(15)).await, 1);
        assert!(timeout.is_woken());

        assert_ready_err!(timeout.poll());
    }

    #[tokio::test]
    async fn test_auto_advance() {
        let time = MockTimeService::new_auto_advance_for(ms(100));
        assert_eq!(time.now_unix_time(), ms(0));

        // 未超过 auto advance 限制时，sleep 应立即 resolve，且模拟时间同步推进。
        let mut sleep = task::spawn(time.sleep(ms(20)));
        assert_eq!(time.now_unix_time(), ms(20));
        assert_ready!(sleep.poll());
        assert_eq!(time.now_unix_time(), ms(20));

        let mut sleep = task::spawn(time.sleep(ms(30)));
        assert_eq!(time.now_unix_time(), ms(50));
        assert_ready!(sleep.poll());
        assert_eq!(time.now_unix_time(), ms(50));

        // 手动 advance 仍然有效。
        assert_eq!(time.advance_async(ms(30)).await, 0);
        assert_eq!(time.now_unix_time(), ms(80));

        // 超过 auto advance 限制的 sleep 应进入 pending。
        let mut sleep = task::spawn(time.sleep(ms(90)));
        assert_pending!(sleep.poll());
        assert_eq!(time.now_unix_time(), ms(100));

        assert_eq!(time.advance_async(ms(30)).await, 0);
        assert_pending!(sleep.poll());
        assert_eq!(time.now_unix_time(), ms(130));

        assert_eq!(time.advance_async(ms(100)).await, 1);
        assert_ready!(sleep.poll());
        assert_eq!(time.now_unix_time(), ms(230));
    }

    #[test]
    fn test_auto_advance_blocking() {
        let time = MockTimeService::new_auto_advance();

        // sleep 很长时间；如果 auto advance 没生效，测试会超时。
        time.sleep_blocking(secs(10_000));
        assert_eq!(time.now_unix_time(), secs(10_000));
    }

    #[test]
    fn test_auto_advance_interval() {
        let time = MockTimeService::new_auto_advance_for(ms(10));

        let mut interval = task::spawn(dbg!(time.interval(ms(4))));

        assert_eq!(time.now_unix_time(), ms(0));
        assert_ready!(interval.poll_next());

        assert_eq!(time.now_unix_time(), ms(4));
        assert_ready!(interval.poll_next());

        assert_eq!(time.now_unix_time(), ms(8));
        assert_ready!(interval.poll_next());

        assert_eq!(time.now_unix_time(), ms(10));
        assert_pending!(interval.poll_next());
    }

    fn ms(duration: u64) -> Duration {
        Duration::from_millis(duration)
    }

    fn secs(duration: u64) -> Duration {
        Duration::from_secs(duration)
    }
}
