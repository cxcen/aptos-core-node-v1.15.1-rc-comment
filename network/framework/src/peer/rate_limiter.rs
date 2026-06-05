// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 单对端入站限流器按 bucket 配置延迟或拒绝消息，保护 RPC、DirectSend 和 stream 入口
//! 不被单个远端对端占满。限流只作用于已经认证的连接；被延迟的消息仍需依赖 async wake
//! 重新进入处理流程，被拒绝的消息只更新指标并向上返回错误。

use crate::{
    counters,
    peer_manager::PeerManagerError,
    protocols::{
        stream::StreamMessage,
        wire::messaging::v1::{MultiplexMessage, ReadError},
    },
};
use aptos_logger::debug;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_token_bucket::TokenBucket;

// 两类 token bucket 的指标标签。
const MESSAGES_BUCKET_LABEL: &str = "messages";
const BYTES_BUCKET_LABEL: &str = "bytes";

/// 基于消息数和字节数 token bucket 的简单入站限流器。
pub struct InboundMessageRateLimiter {
    bytes_bucket: Option<TokenBucket>,
    messages_bucket: Option<TokenBucket>,
    time_service: TimeService,
}

impl InboundMessageRateLimiter {
    /// 根据消息数/字节数限制创建限流器；两个限制都为空时返回 None。
    pub fn new(
        messages_per_sec: Option<u64>,
        bytes_per_sec: Option<u64>,
        time_service: TimeService,
    ) -> Option<Self> {
        // 没有任何限制时不需要在 Peer hot path 中保留限流器。
        if bytes_per_sec.is_none() && messages_per_sec.is_none() {
            return None;
        }
        // 只为配置存在的限制创建 token bucket。
        let messages_bucket = messages_per_sec.map(|messages| {
            TokenBucket::new(
                messages, // 初始容量。
                messages, // 每秒补充速率。
                time_service.clone(),
            )
        });
        let bytes_bucket = bytes_per_sec.map(|bytes| {
            TokenBucket::new(
                bytes, // 初始容量。
                bytes, // 每秒补充速率。
                time_service.clone(),
            )
        });

        Some(Self {
            bytes_bucket,
            messages_bucket,
            time_service,
        })
    }

    /// 等待消息数和字节数两个 bucket 都有足够 token。
    pub async fn throttle(
        &mut self,
        message: &Result<MultiplexMessage, ReadError>,
    ) -> Result<(), PeerManagerError> {
        // 先从 multiplex message 中计算本次需要消耗的消息数和字节数。
        let (message_count, message_bytes) = get_message_count_and_bytes(message);
        // 消息数 bucket 用于限制完整消息数量；stream fragment 不消耗该 bucket。
        if let Some(messages_bucket) = &mut self.messages_bucket {
            if message_count > 0 {
                wait_for_tokens(
                    messages_bucket,
                    message_count,
                    &self.time_service,
                    MESSAGES_BUCKET_LABEL,
                )
                .await?;
            }
        }
        // 字节数 bucket 覆盖普通消息、stream header 中首帧数据以及后续 fragment。
        if let Some(bytes_bucket) = &mut self.bytes_bucket {
            if message_bytes > 0 {
                wait_for_tokens(
                    bytes_bucket,
                    message_bytes,
                    &self.time_service,
                    BYTES_BUCKET_LABEL,
                )
                .await?;
            }
        }

        Ok(())
    }
}

/// 返回给定 multiplex message 应消耗的消息数和字节数。
fn get_message_count_and_bytes(message: &Result<MultiplexMessage, ReadError>) -> (u64, u64) {
    // stream header 代表一条新的完整消息，后续 fragment 不再重复计数。
    let message_count: u64 = match message {
        Ok(MultiplexMessage::Message(_)) => 1,
        Ok(MultiplexMessage::Stream(StreamMessage::Header(_))) => 1,
        Ok(MultiplexMessage::Stream(StreamMessage::Fragment(_))) => 0,
        Err(_) => 0,
    };
    // 字节数按当前 frame 实际携带的数据计算。
    let message_bytes: u64 = match message {
        Ok(MultiplexMessage::Message(msg)) => msg.data_len() as u64,
        Ok(MultiplexMessage::Stream(StreamMessage::Header(header))) => {
            header.message.data_len() as u64
        },
        Ok(MultiplexMessage::Stream(StreamMessage::Fragment(fragment))) => {
            fragment.raw_data.len() as u64
        },
        Err(_) => 0,
    };

    (message_count, message_bytes)
}

/// 循环等待 bucket 中可用 token 足够，等待期间按 bucket 类型记录限流指标。
async fn wait_for_tokens(
    bucket: &mut TokenBucket,
    requested: u64,
    time_service: &TimeService,
    bucket_label: &'static str,
) -> Result<(), PeerManagerError> {
    loop {
        // 尝试一次性获取本消息需要的全部 token。
        let result = bucket.try_acquire_all(requested);
        // Some(time) 表示未来可满足，None 表示容量上限永远无法满足请求。
        match result {
            Ok(()) => return Ok(()),
            Err(Some(ready_at_time)) => {
                debug!(
                    "Failed to acquire {} tokens from the {} bucket. Throttling until {:?}.",
                    requested, bucket_label, ready_at_time
                );
                // 记录一次实际发生的限流等待。
                counters::inc_inbound_rate_limiter_throttled(bucket_label);
                // 睡到 token bucket 预计可满足请求的时间点。
                time_service.sleep_until(ready_at_time).await
            },
            Err(None) => {
                // 单条消息大于 bucket 容量时无法通过等待解决。
                counters::inc_inbound_rate_limiter_capacity_exceeded(bucket_label);
                return Err(PeerManagerError::RateLimitCapacityExceeded);
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        protocols::{
            stream::{StreamFragment, StreamHeader},
            wire::messaging::v1::{DirectSendMsg, NetworkMessage},
        },
        ProtocolId,
    };
    use aptos_time_service::MockTimeService;
    use std::io;

    #[test]
    fn test_get_message_count_and_bytes_direct_send() {
        let msg = create_direct_send_message(42);
        let (count, bytes) = get_message_count_and_bytes(&msg);
        assert_eq!(count, 1);
        assert_eq!(bytes, 42);
    }

    #[test]
    fn test_get_message_count_and_bytes_stream_header() {
        let msg = create_stream_header(20);
        let (count, bytes) = get_message_count_and_bytes(&msg);
        assert_eq!(count, 1);
        assert_eq!(bytes, 20);
    }

    #[test]
    fn test_get_message_count_and_bytes_stream_fragment() {
        let msg = create_stream_fragment(15);
        let (count, bytes) = get_message_count_and_bytes(&msg);
        assert_eq!(count, 0);
        assert_eq!(bytes, 15);
    }

    #[test]
    fn test_get_message_count_and_bytes_error_message() {
        // 读取错误不应消耗消息数或字节数 token。
        let io_err = io::Error::other("test error");
        let (count, bytes) = get_message_count_and_bytes(&Err(ReadError::IoError(io_err)));
        assert_eq!(count, 0);
        assert_eq!(bytes, 0);
    }

    #[test]
    fn test_new_returns_none_when_no_limits() {
        let time_service = TimeService::mock();
        assert!(InboundMessageRateLimiter::new(None, None, time_service).is_none());
    }

    #[test]
    fn test_new_returns_some_with_bytes_limit() {
        let time_service = TimeService::mock();
        assert!(InboundMessageRateLimiter::new(None, Some(100), time_service).is_some());
    }

    #[test]
    fn test_new_returns_some_with_messages_limit() {
        let time_service = TimeService::mock();
        assert!(InboundMessageRateLimiter::new(Some(10), None, time_service).is_some());
    }

    #[tokio::test]
    async fn test_throttle_passes_immediately_within_limit() {
        // 构造同时启用消息数和字节数限制的限流器。
        let messages_per_sec = 10;
        let bytes_per_sec = 1000;
        let (mut rate_limiter, _) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 第一条消息在初始容量内，应立即通过。
        let message = create_direct_send_message(100);
        rate_limiter.throttle(&message).await.unwrap();
    }

    #[tokio::test]
    async fn test_throttle_error_exceeds_byte_capacity() {
        // 构造字节容量小于单条消息大小的限流器。
        let messages_per_sec = 50;
        let bytes_per_sec = 1;
        let (mut rate_limiter, _) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 单条消息超过字节 bucket 容量时立即报错。
        let message = create_direct_send_message(100);
        let result = rate_limiter.throttle(&message).await;
        assert!(matches!(
            result,
            Err(PeerManagerError::RateLimitCapacityExceeded)
        ));
    }

    #[tokio::test]
    async fn test_throttle_error_exceeds_message_capacity() {
        // 构造不允许任何完整消息通过的限流器。
        let messages_per_sec = 0; // 不允许任何消息通过。
        let bytes_per_sec = 1000;
        let (mut rate_limiter, _) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 任意完整消息都会超过消息 bucket 容量。
        let message = create_direct_send_message(100);
        let result = rate_limiter.throttle(&message).await;
        assert!(matches!(
            result,
            Err(PeerManagerError::RateLimitCapacityExceeded)
        ));
    }

    #[tokio::test]
    async fn test_throttle_waits_and_resumes_after_time_advance() {
        // 构造每秒只能通过 100 字节的限流器。
        let messages_per_sec = 100;
        let bytes_per_sec = 100;
        let (mut rate_limiter, mock_time) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 第一条消息耗尽字节 bucket，第二条会阻塞等待 refill。
        let throttle_task = tokio::spawn(async move {
            rate_limiter
                .throttle(&create_direct_send_message(100))
                .await
                .unwrap();
            rate_limiter
                .throttle(&create_direct_send_message(100))
                .await
        });
        // 让 spawned task 运行到 sleep_until。
        tokio::task::yield_now().await;
        // 推进 mock time 触发 token refill。
        mock_time.advance_secs_async(1).await;
        // refill 后限流等待应成功完成。
        throttle_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_throttle_waits_for_message_token_refill() {
        // 构造每秒只能通过一条完整消息的限流器。
        let messages_per_sec = 1;
        let bytes_per_sec = 1000;
        let (mut rate_limiter, mock_time) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 第一条消息耗尽 message bucket，第二条等待 refill。
        let throttle_task = tokio::spawn(async move {
            rate_limiter
                .throttle(&create_direct_send_message(1))
                .await
                .unwrap();
            rate_limiter.throttle(&create_direct_send_message(1)).await
        });
        // 让 spawned task 运行到 sleep_until。
        tokio::task::yield_now().await;
        // 推进 1 秒补充 message token。
        mock_time.advance_secs_async(1).await;
        // 第二条消息应在 refill 后通过。
        throttle_task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn test_stream_fragment_does_not_count_as_message() {
        // 构造不允许完整消息通过但允许字节通过的限流器。
        let messages_per_sec = 0; // 不允许任何消息通过。
        let bytes_per_sec = 1000;
        let (mut rate_limiter, _) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // stream fragment 不消耗 message token，因此可以连续通过。
        for _ in 0..10 {
            rate_limiter
                .throttle(&create_stream_fragment(0))
                .await
                .unwrap();
        }
    }

    #[tokio::test]
    async fn test_stream_fragment_byte_accounting() {
        // 构造 fragment 字节也会被限流的限流器。
        let messages_per_sec = 1000;
        let bytes_per_sec = 50;
        let (mut rate_limiter, mock_time) = create_rate_limiter(messages_per_sec, bytes_per_sec);
        // 第一片 fragment 耗尽字节 bucket，第二片等待 refill。
        let throttle_task = tokio::spawn(async move {
            rate_limiter
                .throttle(&create_stream_fragment(50))
                .await
                .unwrap();
            rate_limiter.throttle(&create_stream_fragment(50)).await
        });
        // 让 spawned task 运行到 sleep_until。
        tokio::task::yield_now().await;
        // 推进 1 秒补充 byte token。
        mock_time.advance_secs_async(1).await;
        // 第二片 fragment 应在 refill 后通过。
        throttle_task.await.unwrap().unwrap();
    }

    /// 创建指定 payload 大小的 DirectSend 消息。
    fn create_direct_send_message(num_bytes: usize) -> Result<MultiplexMessage, ReadError> {
        Ok(MultiplexMessage::Message(NetworkMessage::DirectSendMsg(
            DirectSendMsg {
                protocol_id: ProtocolId::ConsensusDirectSendJson,
                priority: 0,
                raw_msg: vec![0u8; num_bytes],
            },
        )))
    }

    /// 创建指定 payload 大小的 stream header。
    fn create_stream_header(num_bytes: usize) -> Result<MultiplexMessage, ReadError> {
        let message = NetworkMessage::DirectSendMsg(DirectSendMsg {
            protocol_id: ProtocolId::ConsensusDirectSendJson,
            priority: 0,
            raw_msg: vec![0u8; num_bytes],
        });
        Ok(MultiplexMessage::Stream(StreamMessage::Header(
            StreamHeader {
                request_id: 0,
                num_fragments: 1,
                message,
            },
        )))
    }

    /// 创建指定 payload 大小的 stream fragment。
    fn create_stream_fragment(num_bytes: usize) -> Result<MultiplexMessage, ReadError> {
        Ok(MultiplexMessage::Stream(StreamMessage::Fragment(
            StreamFragment {
                request_id: 0,
                fragment_id: 0,
                raw_data: vec![0u8; num_bytes],
            },
        )))
    }

    /// 创建带 mock time service 的限流器。
    fn create_rate_limiter(
        messages_per_sec: u64,
        bytes_per_sec: u64,
    ) -> (InboundMessageRateLimiter, MockTimeService) {
        let mock_time_service = MockTimeService::new();
        let time_service = TimeService::from_mock(mock_time_service.clone());
        let rate_limiter = InboundMessageRateLimiter::new(
            Some(messages_per_sec),
            Some(bytes_per_sec),
            time_service,
        )
        .unwrap();
        (rate_limiter, mock_time_service)
    }
}
