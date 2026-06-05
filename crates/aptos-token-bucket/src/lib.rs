// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

use aptos_infallible::Mutex;
use aptos_time_service::{TimeService, TimeServiceTrait};
use std::{
    cmp::min,
    sync::Arc,
    time::{Duration, Instant},
};

/// 线程安全共享 token bucket 的类型别名。
pub type SharedTokenBucket = Arc<Mutex<TokenBucket>>;

/// 实现 token bucket 算法的 rate limiter。
///
/// - bucket 有最大 token 容量。
/// - token 按固定速率补充，即 `refill_rate` 个 token/秒。
/// - 操作会消耗 token。
/// - token 不足时，调用方需要等到足够 token 补充后再重试。
///
/// 本类型只计算 token 状态和下一次可用时间，不主动 sleep。测试可通过 [`TimeService`] 的
/// mock time 精确控制 refill 发生的时间点。
#[derive(Debug)]
pub struct TokenBucket {
    /// 当前可用 token 数。
    tokens: u64,
    /// bucket 最大容量。
    capacity: u64,
    /// 每秒补充的 token 数。
    refill_rate: u64,
    /// 上次按整秒 refill 的时间。
    last_refill_time: Instant,
    /// 用于读取当前时间的 time service。
    time_service: TimeService,
}

impl TokenBucket {
    /// 创建新的 token bucket，初始 token 数为满容量。
    pub fn new(capacity: u64, refill_rate: u64, time_service: TimeService) -> Self {
        Self::new_with_initial_tokens(capacity, refill_rate, capacity, time_service)
    }

    /// 使用指定初始 token 数创建新的 token bucket。
    ///
    /// `initial_tokens` 不能超过 `capacity`，否则会 panic。
    pub fn new_with_initial_tokens(
        capacity: u64,
        refill_rate: u64,
        initial_tokens: u64,
        time_service: TimeService,
    ) -> Self {
        // 校验初始 token 数，避免创建超过容量的不合法 bucket。
        assert!(
            initial_tokens <= capacity,
            "Initial tokens must be <= capacity!"
        );

        // 创建 token bucket，并以当前 time service 时间作为 refill 基准。
        Self {
            tokens: initial_tokens,
            capacity,
            refill_rate,
            last_refill_time: time_service.now(),
            time_service,
        }
    }

    /// 基于距离上次 refill 的整秒数补充 token。
    ///
    /// 小于 1 秒的时间片不会补充 token；`last_refill_time` 只按完整 refill interval 前移，
    /// 避免多次小步推进时间时产生 drift。
    fn refill(&mut self) {
        // 计算已经经过多少个完整的 refill interval。
        let num_refill_intervals = self
            .time_service
            .now()
            .saturating_duration_since(self.last_refill_time)
            .as_secs();

        // 只有经过至少一个完整 interval 时才 refill。
        if num_refill_intervals > 0 {
            // 根据经过时间补充 token，内部会按 capacity 截断。
            let num_tokens_to_add = num_refill_intervals.saturating_mul(self.refill_rate);
            self.add_tokens(num_tokens_to_add);

            // 基于原始 refill 时间加整秒 interval，避免累计误差。
            self.last_refill_time += Duration::from_secs(num_refill_intervals);
        }
    }

    /// 尝试一次性获取所有请求的 token，语义是 all-or-nothing。
    ///
    /// 如果当前 token 足够，则扣减并返回成功；如果暂时不足，则返回 token 将可用的
    /// [`Instant`]。如果请求量超过 bucket 容量，或 refill rate 为 0 且当前 token 不足，
    /// 返回 `Err(None)` 表示该请求永远无法满足。
    pub fn try_acquire_all(&mut self, requested: u64) -> Result<(), Option<Instant>> {
        if requested == 0 {
            return Ok(()); // 请求 0 个 token 时直接成功，且不触发 refill。
        }

        // 先根据经过时间 refill token。
        self.refill();

        // all-or-nothing 获取 token。
        if self.tokens >= requested {
            // token 足够时才扣减。
            self.deduct_tokens(requested);

            Ok(())
        } else {
            // token 不足时返回下一次可满足请求的时间。
            Err(self.time_of_tokens_needed(requested))
        }
    }

    /// 向 bucket 添加 token，并按容量上限截断。
    fn add_tokens(&mut self, count: u64) {
        let new_token_count = self.tokens.saturating_add(count);
        self.tokens = min(self.capacity, new_token_count);
    }

    /// 最多从 bucket 中扣减 `requested` 个 token。
    ///
    /// 返回实际扣减数量；如果可用 token 不足，实际扣减数量会小于请求值。
    fn deduct_tokens(&mut self, requested: u64) -> u64 {
        let tokens_allowed = min(self.tokens, requested);
        self.tokens = self.tokens.saturating_sub(tokens_allowed);
        tokens_allowed
    }

    /// 将未使用的 token 返还给 bucket，例如实际操作消耗少于预估时。
    pub fn return_tokens(&mut self, count: u64) {
        self.add_tokens(count);
    }

    /// 在当前 token 不足的前提下，计算请求数量何时可用。
    ///
    /// 返回 `Some(instant)` 表示未来可满足；返回 `None` 表示请求永远无法满足，例如超过
    /// bucket 容量或 refill rate 为 0。
    fn time_of_tokens_needed(&self, requested: u64) -> Option<Instant> {
        if self.capacity < requested {
            // 请求超过 bucket 容量，永远无法满足。
            None
        } else if self.refill_rate == 0 {
            // refill rate 为 0，且调用方只会在当前 token 不足时进入这里，因此永远无法满足。
            None
        } else {
            let tokens_needed = requested.saturating_sub(self.tokens);
            let intervals = tokens_needed.div_ceil(self.refill_rate);
            self.last_refill_time
                .checked_add(Duration::from_secs(intervals))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use aptos_time_service::MockTimeService;

    #[test]
    fn test_add_tokens_overflow() {
        // 创建一个容量较大的 bucket。
        let capacity = 100;
        let refill_rate = 10;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 消耗一部分 token。
        assert!(bucket.try_acquire_all(50).is_ok());
        assert_eq!(bucket.tokens, 50);

        // 返还极大数量的 token，应按 capacity 截断。
        bucket.return_tokens(u64::MAX);
        assert_eq!(bucket.tokens, capacity);
    }

    #[test]
    fn test_deduct_tokens() {
        let capacity = 10;
        let refill_rate = 2;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 扣减少于可用数量的 token：应精确扣减请求数量。
        let deducted = bucket.deduct_tokens(3);
        assert_eq!(deducted, 3);
        assert_eq!(bucket.tokens, 7);

        // 扣减多于可用数量的 token：只应扣减当前可用数量。
        let deducted = bucket.deduct_tokens(10);
        assert_eq!(deducted, 7);
        assert_eq!(bucket.tokens, 0);

        // 从空 bucket 扣减：不应扣减任何 token。
        let deducted = bucket.deduct_tokens(5);
        assert_eq!(deducted, 0);
        assert_eq!(bucket.tokens, 0);

        // 扣减正好等于可用数量的 token。
        bucket.return_tokens(4);
        let deducted = bucket.deduct_tokens(4);
        assert_eq!(deducted, 4);
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_deduct_tokens_underflow() {
        // 创建一个 bucket。
        let capacity = 10;
        let refill_rate = 2;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 获取全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 扣减路径应避免下溢，并把 token 保持为 0。
        let result = bucket.try_acquire_all(1);
        assert!(result.is_err());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_exact_wait_time_after_time_advance() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 5;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());
        let bucket_creation_time = time_service.now();

        // 耗尽全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 推进 2 秒，`last_refill_time` 应变为 creation_time + 2s。
        let mock_time = time_service.into_mock();
        mock_time.advance_secs(2);
        assert!(bucket.try_acquire_all(10).is_ok()); // consume the 10 refilled tokens
        assert_eq!(bucket.tokens, 0);

        // 请求 7 个 token，需要再等待 2 秒。
        let wait_until = bucket.try_acquire_all(7).unwrap_err().unwrap();
        assert_eq!(wait_until, bucket_creation_time + Duration::from_secs(4));
    }

    #[test]
    fn test_exact_wait_time_empty_bucket() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 5;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());
        let creation_time = time_service.now();

        // 耗尽全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 请求 5 个 token，需要等待 1 秒。
        let wait = bucket.try_acquire_all(5).unwrap_err().unwrap();
        assert_eq!(wait, creation_time + Duration::from_secs(1));

        // 请求 6 个 token，需要等待 2 秒。
        let wait = bucket.try_acquire_all(6).unwrap_err().unwrap();
        assert_eq!(wait, creation_time + Duration::from_secs(2));

        // 请求 10 个 token，需要等待 2 秒。
        let wait = bucket.try_acquire_all(10).unwrap_err().unwrap();
        assert_eq!(wait, creation_time + Duration::from_secs(2));
    }

    #[test]
    fn test_exact_wait_time_partial_tokens() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 5;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());
        let creation_time = time_service.now();

        // 消耗 7 个 token，留下 3 个。
        assert!(bucket.try_acquire_all(7).is_ok());
        assert_eq!(bucket.tokens, 3);

        // 请求 8 个 token，需要等待 1 秒。
        let wait = bucket.try_acquire_all(8).unwrap_err().unwrap();
        assert_eq!(wait, creation_time + Duration::from_secs(1));

        // 请求 4 个 token，需要等待 1 秒。
        let wait = bucket.try_acquire_all(4).unwrap_err().unwrap();
        assert_eq!(wait, creation_time + Duration::from_secs(1));
    }

    #[test]
    fn test_new_constructor_fields() {
        // 创建新的 token bucket。
        let capacity = 42;
        let refill_rate = 7;
        let bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 验证字段初始化正确。
        assert_eq!(bucket.tokens, capacity);
        assert_eq!(bucket.capacity, capacity);
        assert_eq!(bucket.refill_rate, refill_rate);
    }

    #[test]
    #[should_panic(expected = "Initial tokens must be <= capacity!")]
    fn test_new_with_initial_exceeds_capacity() {
        // 验证 `initial_tokens > capacity` 时创建 bucket 会失败。
        TokenBucket::new_with_initial_tokens(100, 10, 101, TimeService::mock());
    }

    #[test]
    fn test_new_with_initial_tokens_zero() {
        // 创建初始 token 数为 0 的新 token bucket。
        let capacity = 10;
        let refill_rate = 5;
        let bucket =
            TokenBucket::new_with_initial_tokens(capacity, refill_rate, 0, TimeService::mock());

        // 验证 bucket 使用 0 个 token、正确容量和正确 refill rate 创建。
        assert_eq!(bucket.tokens, 0);
        assert_eq!(bucket.capacity, capacity);
        assert_eq!(bucket.refill_rate, refill_rate);
    }

    #[test]
    fn test_refill_after_time_elapsed() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 100;
        let refill_rate = 10; // 10 tokens per second
        let mock_time = MockTimeService::new();
        let time_service = TimeService::from_mock(mock_time.clone());
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service);

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 立即再次请求时不应有 token 可用。
        assert!(bucket.try_acquire_all(1).is_err());
        assert_eq!(bucket.tokens, 0);

        // 推进 1 秒，应补充 10 个 token。
        mock_time.advance_secs(1);
        assert!(bucket.try_acquire_all(10).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 推进 5 秒，应补充 50 个 token。
        mock_time.advance_secs(5);
        assert!(bucket.try_acquire_all(50).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 推进 10 秒，应补满到 capacity，即 100 个 token。
        mock_time.advance_secs(10);
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_refill_called_directly() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 50;
        let refill_rate = 10;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 耗尽全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 推进 3 秒后直接调用 refill()。
        let mock_time = time_service.into_mock();
        mock_time.advance_secs(3);
        bucket.refill();
        assert_eq!(bucket.tokens, 30); // 3 intervals * 10 tokens/s

        // 不推进时间再次调用 refill() 不应增加 token。
        bucket.refill();
        assert_eq!(bucket.tokens, 30);
    }

    #[test]
    fn test_refill_does_not_exceed_capacity() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 20;
        let refill_rate = 5; // 5 tokens per second
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 消耗一部分 token。
        assert!(bucket.try_acquire_all(10).is_ok());
        assert_eq!(bucket.tokens, 10);

        // 推进 100 秒，远超过补满所需时间。
        let mock_time = time_service.into_mock();
        mock_time.advance_secs(100);

        // 验证 token 数按 capacity 截断。
        assert!(bucket.try_acquire_all(1).is_ok());
        assert_eq!(bucket.tokens, capacity - 1);
    }

    #[test]
    fn test_refill_drift_prevention() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 100;
        let refill_rate = 10;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 耗尽全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 推进 2.7 秒，即 2 个完整 refill interval。
        let mock_time = time_service.into_mock();
        mock_time.advance_secs(2);
        mock_time.advance_ms(700);
        assert!(bucket.try_acquire_all(20).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 再推进 0.3 秒，此时累计形成 1 个新的完整 interval。
        mock_time.advance_ms(300);
        assert!(bucket.try_acquire_all(10).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_refill_multiple_small_intervals() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 50;
        let refill_rate = 5; // 5 tokens per second
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 逐小步推进时间并验证 refill。
        let mock_time = time_service.into_mock();
        for _ in 0..10 {
            mock_time.advance_secs(1);
            assert!(bucket.try_acquire_all(5).is_ok());
            assert_eq!(bucket.tokens, 0);
        }
    }

    #[test]
    fn test_refill_partial_second() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 100;
        let refill_rate = 10; // 10 tokens per second
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 推进 500ms，小于 1 秒。
        let mock_time = time_service.into_mock();
        mock_time.advance_ms(500);

        // 不应发生 refill，因为 refill 只按 1 秒 interval 触发。
        assert!(bucket.try_acquire_all(1).is_err());
        assert_eq!(bucket.tokens, 0);

        // 再推进 500ms，累计达到 1 秒。
        mock_time.advance_ms(500);

        // 现在应有 10 个 token 可用。
        assert!(bucket.try_acquire_all(10).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_refill_with_return_tokens() {
        // 使用 mock time 创建新的 token bucket。
        let capacity = 50;
        let refill_rate = 10; // 10 tokens per second
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 消耗大部分 token。
        assert!(bucket.try_acquire_all(40).is_ok());
        assert_eq!(bucket.tokens, 10);

        // 推进 2 秒，应增加 20 个 token，但仍受 capacity 截断。
        let mock_time = time_service.into_mock();
        mock_time.advance_secs(2);
        assert!(bucket.try_acquire_all(1).is_ok());
        assert_eq!(bucket.tokens, 29);

        // 返还一部分 token。
        bucket.return_tokens(21);
        assert_eq!(bucket.tokens, capacity); // Should be capped at capacity

        // 继续推进时间，不应超过 capacity。
        mock_time.advance_secs(5);
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_return_tokens_zero() {
        // 创建新的 token bucket。
        let capacity = 11;
        let refill_rate = 4;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 消耗一部分 token。
        assert!(bucket.try_acquire_all(5).is_ok());
        assert_eq!(bucket.tokens, 6);

        // 返还 0 个 token。
        bucket.return_tokens(0);
        assert_eq!(bucket.tokens, 6);
    }

    #[test]
    fn test_saturating_add_when_returning_tokens() {
        // 创建一个已有部分 token 被使用的 bucket。
        let capacity = 50;
        let refill_rate = 5;
        let mut bucket =
            TokenBucket::new_with_initial_tokens(capacity, refill_rate, 30, TimeService::mock());

        // 返还足够 token，使数量达到 capacity。
        bucket.return_tokens(20);
        assert_eq!(bucket.tokens, capacity);

        // 继续返还更多 token，应按 capacity 截断。
        bucket.return_tokens(10);
        assert_eq!(bucket.tokens, capacity);
    }

    #[test]
    fn test_shared_token_bucket() {
        // 创建新的共享 token bucket。
        let capacity = 10;
        let refill_rate = 2;
        let bucket: SharedTokenBucket = Arc::new(Mutex::new(TokenBucket::new(
            capacity,
            refill_rate,
            TimeService::mock(),
        )));

        // 通过共享 bucket 接口进行测试。
        assert!(bucket.lock().try_acquire_all(5).is_ok());
        assert!(bucket.lock().try_acquire_all(5).is_ok());
        assert!(bucket.lock().try_acquire_all(1).is_err());

        // 返还 token。
        bucket.lock().return_tokens(3);
        assert!(bucket.lock().try_acquire_all(3).is_ok());
    }

    #[test]
    fn test_time_calculation_edge_cases() {
        // 创建具有特定参数的 bucket。
        let capacity = 100;
        let refill_rate = 7; // Not a divisor of capacity
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 请求 50 个 token，需要 ceil(50/7) = 8 个 interval。
        let result = bucket.try_acquire_all(50);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_some());

        // 请求正好等于 capacity 的 token，需要 ceil(100/7) = 15 个 interval。
        let result = bucket.try_acquire_all(capacity);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_some());
    }

    #[test]
    fn test_time_of_tokens_needed_multiple_intervals() {
        // 创建 bucket 并消耗全部 token。
        let capacity = 100;
        let refill_rate = 10;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service.clone());

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 请求需要多个 refill interval 才能满足的 token。
        let result = bucket.try_acquire_all(50);
        assert!(result.is_err());

        // 应返回等待时间；由于 50 <= capacity，因此不应为 None。
        let wait_time = result.unwrap_err();
        assert!(wait_time.is_some());

        // 等待时间应位于当前时间之后。
        let instant = wait_time.unwrap();
        assert!(instant > time_service.now());
    }

    #[test]
    fn test_token_bucket_basic() {
        // 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 2;
        let time_service = TimeService::mock();
        let mut bucket = TokenBucket::new(capacity, refill_rate, time_service);

        // 应能获取全部初始 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 确认 bucket 已为空。
        assert!(bucket.try_acquire_all(1).is_err());

        // 返还一部分 token。
        bucket.return_tokens(5);
        assert_eq!(bucket.tokens, 5);

        // 验证返还的 token 可再次获取。
        assert!(bucket.try_acquire_all(5).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_token_bucket_capacity_limit() {
        // 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 2;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 消耗全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 返还超过 capacity 的 token。
        bucket.return_tokens(capacity + 5);

        // 验证最终只保留 capacity 个 token。
        assert_eq!(bucket.tokens, capacity);
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert!(bucket.try_acquire_all(1).is_err());
    }

    #[test]
    fn test_try_acquire_all_exceeds_capacity() {
        // 创建新的 token bucket。
        let capacity = 100;
        let refill_rate = 25;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 验证请求超过 capacity 时失败。
        let result = bucket.try_acquire_all(capacity + 1);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_none());

        // token 数应保持不变。
        assert_eq!(bucket.tokens, capacity);
    }

    #[test]
    fn test_try_acquire_all_failure() {
        // 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 3;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 获取大部分 token。
        assert!(bucket.try_acquire_all(8).is_ok());
        assert_eq!(bucket.tokens, 2);

        // 请求多于当前可用数量的 token。
        let result = bucket.try_acquire_all(5);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_some()); // 应返回等待时间。

        // token 数应保持不变。
        assert_eq!(bucket.tokens, 2);
    }

    #[test]
    fn test_try_acquire_all_success() {
        // 创建新的 token bucket。
        let capacity = 10;
        let refill_rate = 2;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 获取一部分 token。
        assert!(bucket.try_acquire_all(5).is_ok());
        assert_eq!(bucket.tokens, 5);

        // 获取剩余 token。
        assert!(bucket.try_acquire_all(5).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_try_acquire_all_zero() {
        // 创建新的 token bucket。
        let capacity = 8;
        let refill_rate = 1;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 获取 0 个 token，应成功。
        assert!(bucket.try_acquire_all(0).is_ok());
        assert_eq!(bucket.tokens, capacity);
    }

    #[test]
    fn test_try_acquire_all_zero_on_empty_bucket() {
        // 即使 bucket 已耗尽，try_acquire_all(0) 也必须成功，因为它会在调用 refill() 前提前返回。
        let capacity = 10;
        let refill_rate = 5;
        let mut bucket = TokenBucket::new(capacity, refill_rate, TimeService::mock());

        // 耗尽全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 0 token 请求仍必须成功。
        assert!(bucket.try_acquire_all(0).is_ok());
        assert_eq!(bucket.tokens, 0);
    }

    #[test]
    fn test_zero_capacity_zero_refill_rate() {
        // 创建 capacity 和 refill rate 都为 0 的 bucket。
        let mut bucket = TokenBucket::new(0, 0, TimeService::mock());

        // 多次请求 0 个 token；即使 capacity 为 0 也应成功。
        for _ in 0..10 {
            assert!(bucket.try_acquire_all(0).is_ok());
        }

        // 由于 refill rate 为 0，现在任何非零请求都应失败。
        let result = bucket.try_acquire_all(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_none());
    }

    #[test]
    fn test_nonzero_capacity_zero_refill_rate_tokens_available() {
        // 创建一个带有 token 但 refill rate 为 0 的 bucket。
        let capacity = 5;
        let mut bucket = TokenBucket::new(capacity, 0, TimeService::mock());

        // 请求一部分 token。
        assert!(bucket.try_acquire_all(3).is_ok());
        assert_eq!(bucket.tokens, 2);

        // 请求剩余 token。
        assert!(bucket.try_acquire_all(2).is_ok());
        assert_eq!(bucket.tokens, 0);

        // 请求 0 个 token，即使为空也应成功。
        assert!(bucket.try_acquire_all(0).is_ok());

        // 由于 refill rate 为 0，现在任何非零请求都应失败。
        let result = bucket.try_acquire_all(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_none());
    }

    #[test]
    fn test_nonzero_capacity_zero_refill_rate_tokens_exhausted() {
        // 创建一个带有 token 但 refill rate 为 0 的 bucket。
        let capacity = 5;
        let mut bucket = TokenBucket::new(capacity, 0, TimeService::mock());

        // 获取全部 token。
        assert!(bucket.try_acquire_all(capacity).is_ok());

        // 由于 refill rate 为 0，现在任何非零请求都应失败。
        let result = bucket.try_acquire_all(1);
        assert!(result.is_err());
        assert!(result.unwrap_err().is_none());
    }

    #[test]
    fn test_with_initial() {
        // 使用指定初始 token 创建新的 token bucket。
        let capacity = 100;
        let refill_rate = 10;
        let initial = 50;
        let bucket = TokenBucket::new_with_initial_tokens(
            capacity,
            refill_rate,
            initial,
            TimeService::mock(),
        );

        // 验证初始状态。
        assert_eq!(bucket.tokens, 50);
        assert_eq!(bucket.capacity, 100);
        assert_eq!(bucket.refill_rate, 10);
    }
}
