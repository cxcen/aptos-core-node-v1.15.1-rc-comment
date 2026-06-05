// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_logger::debug;
use std::{
    cmp::min,
    future::Future,
    pin::Pin,
    thread,
    time::{Duration, Instant},
};

/// 按给定 delay iterator 重试同步操作。
///
/// 每次操作失败后，如果 iterator 还能提供下一个 [`Duration`]，当前线程会 sleep 该时长后
/// 再重试；如果操作在 iterator 耗尽前成功，则立即返回成功值。iterator 耗尽后返回最后一次
/// 操作产生的错误，不改变错误类型，也不把失败解释为成功。
pub fn retry<I, O, T, E>(iterable: I, mut operation: O) -> Result<T, E>
where
    I: IntoIterator<Item = Duration>,
    O: FnMut() -> Result<T, E>,
{
    let mut iterator = iterable.into_iter();
    loop {
        match operation() {
            Ok(value) => return Ok(value),
            Err(err) => {
                if let Some(delay) = iterator.next() {
                    thread::sleep(delay);
                } else {
                    return Err(err);
                }
            },
        }
    }
}

/// 按给定 delay iterator 重试异步操作。
///
/// 与 [`retry`] 类似，但每次失败后使用 `tokio::time::sleep` 异步等待。该函数只负责重试和
/// backoff，不会包装或吞掉最终错误；策略耗尽后返回最后一次错误。
pub async fn retry_async<'a, I, O, T, E>(iterable: I, mut operation: O) -> Result<T, E>
where
    I: IntoIterator<Item = Duration>,
    O: FnMut() -> Pin<Box<dyn Future<Output = Result<T, E>> + Send + 'a>>,
    E: std::fmt::Display + std::fmt::Debug,
{
    let mut iterator = iterable.into_iter();
    loop {
        match operation().await {
            Ok(value) => return Ok(value),
            Err(err) => {
                if let Some(delay) = iterator.next() {
                    debug!("{}. Retrying in {} seconds..", err, delay.as_secs());
                    tokio::time::sleep(delay).await;
                } else {
                    return Err(err);
                }
            },
        }
    }
}

/// 构造固定间隔、固定次数的 retry 策略。
///
/// 返回的 iterator 产生 `tries` 个相同 delay，因此最多允许 `tries` 次失败后的等待。
pub fn fixed_retry_strategy(delay_ms: u64, tries: usize) -> impl Iterator<Item = Duration> {
    FixedDelay::new(delay_ms).take(tries)
}

/// 每次都返回固定 delay 的 iterator。
pub struct FixedDelay {
    duration: Duration,
}

/// 指数退避 iterator，并对单次 delay 和总耗时设置上限。
///
/// 每次 `next()` 返回当前 delay，然后按 `exp` 增长到不超过 `limit`。如果下一次等待会让从
/// 创建时刻起的总耗时超过 `timeout`，iterator 返回 `None`，上层 retry 将停止并返回错误。
pub struct ExponentWithLimitDelay {
    current: Duration,
    limit: Duration,
    start: Instant,
    timeout: Duration,
    exp: f64,
}

impl FixedDelay {
    /// 使用给定毫秒数创建固定 delay。
    fn new(millis: u64) -> Self {
        FixedDelay {
            duration: Duration::from_millis(millis),
        }
    }
}

impl ExponentWithLimitDelay {
    pub fn new(start_ms: u64, limit_ms: u64, timeout_ms: u64) -> Self {
        ExponentWithLimitDelay {
            current: Duration::from_millis(start_ms),
            limit: Duration::from_millis(limit_ms),
            start: Instant::now(),
            timeout: Duration::from_millis(timeout_ms),
            exp: 1.5,
        }
    }
}

impl Iterator for FixedDelay {
    type Item = Duration;

    fn next(&mut self) -> Option<Duration> {
        Some(self.duration)
    }
}

impl Iterator for ExponentWithLimitDelay {
    type Item = Duration;

    fn next(&mut self) -> Option<Duration> {
        // 如果已经触及 timeout，则不再产生 delay。这里可能略微越过边界，但足够接近。
        let elapsed = self.start.elapsed();
        if elapsed + self.current > self.timeout {
            return None;
        }

        // 按指数退避增长，但不超过单次 delay 上限。
        let duration = self.current;
        self.current = min(
            Duration::from_millis((self.current.as_millis() as f64 * self.exp) as u64),
            self.limit,
        );
        Some(duration)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_fixed_retry_strategy_success() {
        let mut collection = vec![1, 2, 3, 4, 5].into_iter();
        let result = retry(fixed_retry_strategy(0, 10), || match collection.next() {
            Some(n) if n == 5 => Ok(n),
            Some(_) => Err("not 5"),
            None => Err("not 5"),
        })
        .unwrap();
        assert_eq!(result, 5);
    }

    #[test]
    fn test_fixed_retry_strategy_error() {
        let mut collection = vec![1, 2, 3, 4, 5].into_iter();
        let result = retry(fixed_retry_strategy(0, 3), || match collection.next() {
            Some(n) if n == 5 => Ok(n),
            Some(_) => Err("not 5"),
            None => Err("not 5"),
        });
        assert_eq!(result, Err("not 5"));
    }
}
