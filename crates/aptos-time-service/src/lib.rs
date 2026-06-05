// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

//! 抽象时间服务，用于在生产 runtime 和可控测试时间之间切换。

use enum_dispatch::enum_dispatch;
#[cfg(any(test, feature = "async"))]
use pin_project::pin_project;
use std::{
    fmt::Debug,
    time::{Duration, Instant},
};
#[cfg(any(test, feature = "async"))]
use std::{
    future::Future,
    pin::Pin,
    task::{Context, Poll},
};

#[cfg(any(test, feature = "async"))]
pub mod interval;
#[cfg(any(test, feature = "testing"))]
pub mod mock;
pub mod real;
#[cfg(any(test, feature = "async"))]
pub mod timeout;

#[cfg(any(test, feature = "testing"))]
pub use crate::mock::{MockSleep, MockTimeService};
pub use crate::real::RealTimeService;
#[cfg(any(test, feature = "async"))]
pub use crate::{interval::Interval, real::RealSleep, timeout::Timeout};

// TODO(philiphayes): 等 Duration 常量稳定后改用标准常量。
#[cfg(any(test, feature = "async"))]
const ZERO_DURATION: Duration = Duration::from_nanos(0);

/// `TimeService` 把所有时间相关操作集中到一个可替换入口。
///
/// 生产环境通常委托给底层 runtime（通常是 tokio）；测试环境可以使用 mock time，精确控制时间
/// 推进和 sleeping task 的 wake。这里使用 enum 暴露服务，避免把 generic tag 传播到每个调用方。
///
/// `TimeService` 以 async 场景为主：`sleep`、`interval` 和 `timeout` 都返回 `Future` 或
/// `Stream`。非 async 调用方可使用 `sleep_blocking`，但它会真实阻塞当前线程直到等待结束。
///
/// API 尽量贴近 [`tokio::time`]，主要差异是大多数接口使用相对 [`Duration`]，例如“睡眠 5s”；
/// 需要绝对 Unix 时间时使用 [`TimeServiceTrait::now_unix_time`]。
///
/// 使用实际时间功能时，还需要把 [`TimeServiceTrait`] 引入作用域。
///
/// 本 crate 自定义 [`Timeout`] 和 [`Interval`]，因为 tokio 的实现绑定其内部 `Sleep` future，
/// 无法直接套用 mock sleep。
///
/// `TimeService` 应该可以低成本 clone 并在线程间传递。生产构建且不启用测试 feature 时，该
/// enum 是 zero-sized type。
#[enum_dispatch(TimeServiceTrait)]
#[derive(Clone, Debug)]
pub enum TimeService {
    RealTimeService(RealTimeService),

    #[cfg(any(test, feature = "testing"))]
    MockTimeService(MockTimeService),
}

impl TimeService {
    /// 创建使用真实系统时间的生产 `TimeService`。
    ///
    /// 参见 [`RealTimeService`]。
    pub fn real() -> Self {
        RealTimeService::new().into()
    }

    /// 创建不查询系统时间的 mock time service。
    ///
    /// 调用方可以精确推进模拟时间，并控制 sleeping task 何时被 wake。参见
    /// [`MockTimeService`]。
    #[cfg(any(test, feature = "testing"))]
    pub fn mock() -> Self {
        MockTimeService::new().into()
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn from_mock(mock: MockTimeService) -> Self {
        Self::MockTimeService(mock)
    }

    #[cfg(any(test, feature = "testing"))]
    pub fn into_mock(self) -> MockTimeService {
        match self {
            TimeService::MockTimeService(inner) => inner,
            ts => panic!("Unexpected TimeService, expected MockTimeService: {:?}", ts),
        }
    }
}

impl Default for TimeService {
    fn default() -> Self {
        Self::real()
    }
}

#[enum_dispatch]
pub trait TimeServiceTrait: Send + Sync + Clone + Debug {
    /// 查询单调不减时钟。
    ///
    /// 返回值是只能与其他 [`Instant`] 比较的不透明类型。它表示单调相对时间；与之相对，
    /// [`now_unix_time`](#method.now_unix_time) 是非单调的绝对 Unix 时间。
    ///
    /// 在 Linux 上，这等价于
    /// [`clock_gettime(CLOCK_MONOTONIC, _)`](https://linux.die.net/man/3/clock_gettime)
    ///
    /// 更多细节参见 [`Instant`]。
    fn now(&self) -> Instant;

    /// 以 [`Duration`] 查询当前 Unix timestamp。
    ///
    /// 在 `TimeService::real()` 上使用时，这等价于
    /// `SystemTime::now().duration_since(SystemTime::UNIX_EPOCH)`.
    ///
    /// 注意：该 [`Duration`] **不保证单调**。如果逻辑依赖单调性，请使用 [`now`](#method.now)。
    /// 例如系统管理员可能通过 [`clock_settime`] 把系统时间调回过去，导致后发生的事件拥有更早
    /// 的 [`SystemTime`]。
    ///
    /// 在 Linux 上，这等价于
    /// [`clock_gettime(CLOCK_REALTIME, _)`](https://linux.die.net/man/3/clock_gettime).
    ///
    /// [`Duration`]: std::time::Duration
    /// [`Instant`]: std::time::Instant
    /// [`SystemTime`]: std::time::SystemTime
    /// [`clock_settime`]: https://linux.die.net/man/3/clock_settime
    fn now_unix_time(&self) -> Duration;

    /// 查询当前 Unix timestamp 的秒数。
    ///
    /// 等价于 `self.now_unix_time().as_secs()`。参见
    /// [`now_unix_time`](#method.now_unix_time)。
    fn now_secs(&self) -> u64 {
        self.now_unix_time().as_secs()
    }

    /// 返回一个等待 `duration` 后完成的 [`Future`]。
    ///
    /// 等待该 sleep future 完成时不会执行额外工作。`Sleep` 以毫秒级粒度工作，不应用于需要
    /// 高精度计时器的任务。
    ///
    /// # 取消
    ///
    /// drop 返回的 future 即可取消 sleep；不需要额外清理。
    #[cfg(any(test, feature = "async"))]
    fn sleep(&self, duration: Duration) -> Sleep;

    /// 返回一个等待到 `deadline` 后完成的 [`Future`]。
    ///
    /// 如果 deadline 已经过期，`Sleep` 在下一次被 poll 时会立即触发。
    ///
    /// 更多细节参见 [`sleep`](#method.sleep)。
    #[cfg(any(test, feature = "async"))]
    fn sleep_until(&self, deadline: Instant) -> Sleep {
        let duration = deadline.saturating_duration_since(self.now());
        self.sleep(duration)
    }

    /// 阻塞当前线程，直到 `duration` 时间过去。
    fn sleep_blocking(&self, duration: Duration);

    /// 创建一个按 `period` 间隔产出 tick 的 [`Interval`]。
    ///
    /// 第一个 tick 会立即完成，之后会无限期持续 tick。
    ///
    /// # 取消
    ///
    /// 任意时刻 drop [`Interval`] 都会取消后续 tick。
    ///
    /// # Panic 条件
    ///
    /// 如果 `period` 为 0，此函数会 panic。
    #[cfg(any(test, feature = "async"))]
    fn interval(&self, period: Duration) -> Interval {
        let delay = self.sleep(ZERO_DURATION);
        Interval::new(delay, period)
    }

    /// 创建一个按 `period` 间隔产出 tick 的 [`Interval`]。
    ///
    /// 第一个 tick 会在 `start` deadline 后完成，之后会无限期持续 tick。
    ///
    /// 更多细节参见 [`interval`](#method.interval)。
    #[cfg(any(test, feature = "async"))]
    fn interval_at(&self, start: Instant, period: Duration) -> Interval {
        let delay = self.sleep_until(start);
        Interval::new(delay, period)
    }

    /// 要求一个 [`Future`] 在指定 duration 内完成。
    ///
    /// 如果 future 先完成，则返回其结果；如果 sleep 先到期，则返回 `Err(Elapsed)`，并取消被包装
    /// future。
    ///
    /// # 取消
    ///
    /// drop 这个 timeout future 即可取消 timeout；不需要额外清理。
    ///
    /// 可以调用 [`Timeout::into_inner`] 取回原始 future；这会消费 [`Timeout`]。
    #[cfg(any(test, feature = "async"))]
    fn timeout<F: Future>(&self, duration: Duration, future: F) -> Timeout<F> {
        let delay = self.sleep(duration);
        Timeout::new(future, delay)
    }

    /// 要求一个 [`Future`] 在 `deadline` 前完成。
    ///
    /// 如果 future 先完成，则返回其结果；如果 deadline 先到，则返回 `Err(Elapsed)`，并取消被包装
    /// future。
    ///
    /// 更多细节参见 [`timeout`](#method.timeout)。
    #[cfg(any(test, feature = "async"))]
    fn timeout_at<F: Future>(&self, deadline: Instant, future: F) -> Timeout<F> {
        let delay = self.sleep_until(deadline);
        Timeout::new(future, delay)
    }
}

/// 在一段时间过去后 resolve 的 [`Future`]。
///
/// 时间可以是真实时间，也可以是父 [`TimeService`] 控制的模拟时间。`Sleep` 的模型参考
/// [`tokio::time::Sleep`]。
#[pin_project(project = SleepProject)]
#[derive(Debug)]
#[cfg(any(test, feature = "async"))]
#[must_use = "futures do nothing unless you `.await` or poll them"]
pub enum Sleep {
    RealSleep(#[pin] RealSleep),

    #[cfg(any(test, feature = "testing"))]
    MockSleep(MockSleep),
}

#[cfg(any(test, feature = "async"))]
impl From<RealSleep> for Sleep {
    fn from(sleep: RealSleep) -> Self {
        Sleep::RealSleep(sleep)
    }
}

#[cfg(any(test, feature = "testing"))]
impl From<MockSleep> for Sleep {
    fn from(sleep: MockSleep) -> Self {
        Sleep::MockSleep(sleep)
    }
}

#[cfg(any(test, feature = "async"))]
impl Future for Sleep {
    type Output = ();

    fn poll(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        match self.project() {
            SleepProject::RealSleep(inner) => inner.poll(cx),
            #[cfg(any(test, feature = "testing"))]
            SleepProject::MockSleep(inner) => Pin::new(inner).poll(cx),
        }
    }
}

#[cfg(any(test, feature = "async"))]
pub trait SleepTrait: Future<Output = ()> + Send + Sync + Debug {
    /// 如果该 `Sleep` 请求的等待时间已经过去，返回 `true`。
    fn is_elapsed(&self) -> bool;

    /// 重置该 `Sleep`，让它再次等待 `duration`。
    fn reset(self: Pin<&mut Self>, duration: Duration);

    /// 重置该 `Sleep`，让它再次等待到 `deadline`。
    fn reset_until(self: Pin<&mut Self>, deadline: Instant);
}

#[cfg(any(test, feature = "async"))]
impl SleepTrait for Sleep {
    fn is_elapsed(&self) -> bool {
        match self {
            Sleep::RealSleep(inner) => SleepTrait::is_elapsed(inner),
            #[cfg(any(test, feature = "testing"))]
            Sleep::MockSleep(inner) => SleepTrait::is_elapsed(inner),
        }
    }

    fn reset(self: Pin<&mut Self>, duration: Duration) {
        match self.project() {
            SleepProject::RealSleep(inner) => SleepTrait::reset(inner, duration),
            #[cfg(any(test, feature = "testing"))]
            SleepProject::MockSleep(inner) => SleepTrait::reset(Pin::new(inner), duration),
        }
    }

    fn reset_until(self: Pin<&mut Self>, deadline: Instant) {
        match self.project() {
            SleepProject::RealSleep(inner) => SleepTrait::reset_until(inner, deadline),
            #[cfg(any(test, feature = "testing"))]
            SleepProject::MockSleep(inner) => SleepTrait::reset_until(Pin::new(inner), deadline),
        }
    }
}
