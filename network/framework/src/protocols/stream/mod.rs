// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! stream 协议把超过单帧限制的 `NetworkMessage` 拆成头部和有序分片。入站侧同一时间
//! 只缓存一个分片流，按请求编号、分片编号和最大片数校验；出站侧逐片写入
//! 多路复用通道，任何一片发送失败都让整条大消息失败。
//! 该层只解决大消息分片，不改变 DirectSend/RPC 的可靠性语义。

use crate::protocols::wire::messaging::v1::{MultiplexMessage, NetworkMessage};
use anyhow::{bail, ensure};
use aptos_channels::Sender;
use aptos_id_generator::{IdGenerator, U32IdGenerator};
use futures_util::SinkExt;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

// 每个 frame 预留的估算协议开销字节数。
const FRAME_OVERHEAD_BYTES: usize = 64;

/// stream 消息由一个 header 和多个有序 fragment 组成。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum StreamMessage {
    Header(StreamHeader),
    Fragment(StreamFragment),
}

/// 分片流的头部，携带原始消息的第一段数据和后续分片数量。
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct StreamHeader {
    pub request_id: u32,
    pub num_fragments: u8,
    /// 已截断到首帧大小的原始 NetworkMessage。
    pub message: NetworkMessage,
}

impl Debug for StreamHeader {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StreamHeader {{ request_id: {}, num_fragments: {}, message: {:?} }}",
            self.request_id, self.num_fragments, self.message
        )
    }
}

/// stream 中的单个后续分片。
#[derive(Clone, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct StreamFragment {
    pub request_id: u32,
    pub fragment_id: u8,
    #[serde(with = "serde_bytes")]
    pub raw_data: Vec<u8>,
}

impl Debug for StreamFragment {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "StreamFragment {{ request_id: {}, fragment_id: {}, size: {} }}",
            self.request_id,
            self.fragment_id,
            self.raw_data.len()
        )
    }
}
/// 入站分片重组缓冲区。
///
/// 同一连接同一时刻只允许一个 active stream。收到新的 header 时会替换旧 stream 并返回错误，
/// 由上层决定是否关闭连接；这样可以避免多个大消息交错时无界占用内存。
pub struct InboundStreamBuffer {
    stream: Option<InboundStream>,
    max_fragments: usize,
}

impl InboundStreamBuffer {
    pub fn new(max_fragments: usize) -> Self {
        Self {
            stream: None,
            max_fragments,
        }
    }

    /// 开始新的入站 stream；如果旧 stream 尚未完成，则替换旧 stream 并返回错误。
    pub fn new_stream(&mut self, header: StreamHeader) -> anyhow::Result<()> {
        let inbound_stream = InboundStream::new(header, self.max_fragments)?;
        if let Some(old) = self.stream.replace(inbound_stream) {
            bail!(
                "Discarding existing stream for request ID: {}",
                old.request_id
            )
        } else {
            Ok(())
        }
    }

    /// 向当前入站 stream 追加分片；stream 完成时返回重组后的 NetworkMessage。
    pub fn append_fragment(
        &mut self,
        fragment: StreamFragment,
    ) -> anyhow::Result<Option<NetworkMessage>> {
        // 必须先收到 header 才能追加 fragment。
        let stream = self
            .stream
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("No stream exists!"))?;
        let stream_end = stream.append_fragment(fragment)?;
        // 完成后取出 stream，释放缓冲并把完整消息交给上层。
        if stream_end {
            Ok(Some(self.stream.take().unwrap().message))
        } else {
            Ok(None)
        }
    }
}

/// 单条入站大消息的重组状态。
pub struct InboundStream {
    request_id: u32,
    num_fragments: u8,
    received_fragment_id: u8,
    message: NetworkMessage,
}

impl InboundStream {
    fn new(header: StreamHeader, max_fragments: usize) -> anyhow::Result<Self> {
        // max_fragments 必须落在 u8 可表达的合理范围内。
        ensure!(
            max_fragments > 0,
            "Max fragments must be greater than zero!"
        );
        ensure!(
            max_fragments <= (u8::MAX as usize),
            "Max fragments exceeded the u8 limit: {} (max: {})!",
            max_fragments,
            u8::MAX
        );
        // Error 消息必须保持单帧，不能参与 stream 分片。
        let header_message = header.message;
        ensure!(
            !matches!(header_message, NetworkMessage::Error(_)),
            "Error messages cannot be streamed!"
        );
        // header 中声明的分片数必须非零且不超过本地限制。
        let header_num_fragments = header.num_fragments;
        ensure!(
            header_num_fragments > 0,
            "Stream header must specify at least one fragment!"
        );
        ensure!(
            (header_num_fragments as usize) <= max_fragments,
            "Stream header exceeds max fragments limit!"
        );

        Ok(Self {
            request_id: header.request_id,
            num_fragments: header_num_fragments,
            received_fragment_id: 0,
            message: header_message,
        })
    }

    /// 追加一个 fragment；返回 true 表示该 stream 已经重组完成。
    fn append_fragment(&mut self, mut fragment: StreamFragment) -> anyhow::Result<bool> {
        // request id 必须与 header 一致，避免不同大消息的 fragment 混用。
        ensure!(
            self.request_id == fragment.request_id,
            "Stream fragment from a different request! Expected {}, got {}.",
            self.request_id,
            fragment.request_id
        );
        // fragment id 使用 1-based 序号，并且不能超过 header 声明的分片数。
        let fragment_id = fragment.fragment_id;
        ensure!(fragment_id > 0, "Fragment ID must be greater than zero!");
        ensure!(
            fragment_id <= self.num_fragments,
            "Fragment ID {} exceeds number of fragments {}!",
            fragment_id,
            self.num_fragments
        );
        // stream 只接受严格递增的 fragment，当前实现不支持乱序缓存。
        let expected_fragment_id = self.received_fragment_id.checked_add(1).ok_or_else(|| {
            anyhow::anyhow!(
                "Current fragment ID overflowed when adding 1: {}",
                self.received_fragment_id
            )
        })?;
        ensure!(
            expected_fragment_id == fragment_id,
            "Unexpected fragment ID, expected {}, got {}!",
            expected_fragment_id,
            fragment_id
        );
        // 记录已经成功接收的最后一个 fragment id。
        self.received_fragment_id = expected_fragment_id;
        // 按原始消息类型把 fragment bytes 追加回对应字段。
        let raw_data = &mut fragment.raw_data;
        match &mut self.message {
            NetworkMessage::Error(_) => {
                panic!("StreamHeader for NetworkMessage::Error(_) should be rejected!")
            },
            NetworkMessage::RpcRequest(request) => request.raw_request.append(raw_data),
            NetworkMessage::RpcResponse(response) => response.raw_response.append(raw_data),
            NetworkMessage::DirectSendMsg(message) => message.raw_msg.append(raw_data),
        }
        let is_stream_complete = self.received_fragment_id == self.num_fragments;
        Ok(is_stream_complete)
    }
}
/// 出站大消息分片器。
///
/// `stream_tx` 是 writer task 前的有界通道，`send().await` 会把下游背压传回当前 peer writer
/// 逻辑。header 携带第一段数据，后续 fragment 按 request id 和 fragment id 继续发送。
pub struct OutboundStream {
    request_id_gen: U32IdGenerator,
    max_frame_size: usize,
    max_message_size: usize,
    stream_tx: Sender<MultiplexMessage>,
}

impl OutboundStream {
    pub fn new(
        max_frame_size: usize,
        max_message_size: usize,
        stream_tx: Sender<MultiplexMessage>,
    ) -> Self {
        // 单帧有效载荷需要扣除估算的协议开销。
        let max_frame_size = max_frame_size
            .checked_sub(FRAME_OVERHEAD_BYTES)
            .expect("Frame size too small, overhead exceeds frame size!");
        // u8 fragment id 最多支持 255 个后续分片，因此 frame size 必须能覆盖最大消息。
        assert!(
            (max_frame_size * (u8::MAX as usize)) >= max_message_size,
            "Stream only supports {} chunks! Frame size {}, message size {}.",
            u8::MAX,
            max_frame_size,
            max_message_size
        );

        Self {
            request_id_gen: U32IdGenerator::new(),
            max_frame_size,
            max_message_size,
            stream_tx,
        }
    }

    /// 判断消息是否超过单帧容量，因而需要走 stream 分片。
    pub fn should_stream(&self, message: &NetworkMessage) -> bool {
        message.data_len() > self.max_frame_size
    }

    /// 把大消息拆成一个 header 和多个 fragment 并发送到 multiplex stream。
    pub async fn stream_message(&mut self, mut message: NetworkMessage) -> anyhow::Result<()> {
        // Error 消息必须保持单帧，避免错误路径再触发分片协议。
        ensure!(
            !matches!(message, NetworkMessage::Error(_)),
            "Error messages should not be streamed!"
        );
        // stream 只处理处于最大消息限制内的大消息。
        let message_data_len = message.data_len();
        ensure!(
            message_data_len <= self.max_message_size,
            "Message length {} exceeds max message size {}!",
            message_data_len,
            self.max_message_size,
        );
        ensure!(
            message_data_len >= self.max_frame_size,
            "Message length {} is smaller than frame size {}! It should not be streamed.",
            message_data_len,
            self.max_frame_size,
        );
        let request_id = self.request_id_gen.next();

        // `split_off` 后，原 `message` 保留第一帧数据并放进 header；剩余数据按
        // `max_frame_size` 切成 fragment。接收端必须先看到 header，后续 fragment 才能追加。
        let rest = match &mut message {
            NetworkMessage::Error(_) => {
                unreachable!("NetworkMessage::Error(_) should always fit into a single frame!")
            },
            NetworkMessage::RpcRequest(request) => {
                request.raw_request.split_off(self.max_frame_size)
            },
            NetworkMessage::RpcResponse(response) => {
                response.raw_response.split_off(self.max_frame_size)
            },
            NetworkMessage::DirectSendMsg(message) => {
                message.raw_msg.split_off(self.max_frame_size)
            },
        };
        let chunks = rest.chunks(self.max_frame_size);
        // 后续 fragment 数量必须能放进 u8。
        let num_chunks = chunks.len();
        ensure!(
            num_chunks <= (u8::MAX as usize),
            "Number of fragments overflowed the u8 limit: {} (max: {})!",
            num_chunks,
            u8::MAX
        );
        // 先发送 header，接收端据此初始化重组状态。
        let header = StreamMessage::Header(StreamHeader {
            request_id,
            num_fragments: num_chunks as u8,
            message,
        });
        self.stream_tx
            .send(MultiplexMessage::Stream(header))
            .await?;
        for (index, chunk) in chunks.enumerate() {
            // fragment id 从 1 开始，与接收端 `received_fragment_id + 1` 的顺序校验一致。
            let fragment_id = index.checked_add(1).ok_or_else(|| {
                anyhow::anyhow!("Fragment ID overflowed when adding 1: {}", index)
            })?;
            let message = StreamMessage::Fragment(StreamFragment {
                request_id,
                fragment_id: fragment_id as u8,
                raw_data: Vec::from(chunk),
            });
            self.stream_tx
                .send(MultiplexMessage::Stream(message))
                .await?;
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocols::{
        stream::{InboundStreamBuffer, StreamHeader},
        wire::{
            handshake::v1::ProtocolId::ConsensusRpcBcs,
            messaging::v1::{DirectSendMsg, ErrorCode, NetworkMessage, NotSupportedType},
        },
    };

    #[test]
    pub fn test_inbound_stream_buffer_new_stream() {
        // 构造入站重组缓冲区。
        let max_fragments = 10;
        let mut inbound_stream_buffer = InboundStreamBuffer::new(max_fragments);
        // 启动第一条 stream 应成功。
        let stream_header = create_stream_header(1, 5);
        assert!(inbound_stream_buffer.new_stream(stream_header).is_ok());
        // 第一条 stream 未完成时再启动新 stream，应返回错误并报告旧 stream 被丢弃。
        let another_stream_header = create_stream_header(2, 6);
        assert!(inbound_stream_buffer
            .new_stream(another_stream_header)
            .is_err());
    }

    #[test]
    pub fn test_inbound_stream_buffer_append_fragment() {
        // 构造入站重组缓冲区。
        let max_fragments = 10;
        let mut inbound_stream_buffer = InboundStreamBuffer::new(max_fragments);
        // 未收到 header 时追加 fragment 应失败。
        assert!(inbound_stream_buffer.stream.is_none());
        let stream_fragment = create_stream_fragment(1, 1);
        assert!(inbound_stream_buffer
            .append_fragment(stream_fragment)
            .is_err());
        // 启动一条包含 3 个 fragment 的 stream。
        let request_id = 1;
        let num_fragments = 3;
        let stream_header = create_stream_header(request_id, num_fragments);
        assert!(inbound_stream_buffer.new_stream(stream_header).is_ok());
        // 依次追加 fragment，只有最后一个会完成 stream。
        for fragment_id in 1..=num_fragments {
            // 追加当前 fragment。
            let stream_fragment = create_stream_fragment(request_id, fragment_id);
            let result = inbound_stream_buffer.append_fragment(stream_fragment);
            assert!(result.is_ok());
            // 检查当前 fragment 是否触发完整消息返回。
            let is_complete = result.unwrap().is_some();
            assert_eq!(is_complete, fragment_id == num_fragments);
        }
        // 完成后缓冲区应清空 active stream。
        assert!(inbound_stream_buffer.stream.is_none());
    }

    #[test]
    pub fn test_inbound_stream_creation() {
        // max_fragments 为 0 时创建失败。
        let stream_header = create_stream_header(1, 5);
        let inbound_stream = InboundStream::new(stream_header, 0);
        assert!(inbound_stream.is_err());
        // max_fragments 超过 u8 上限时创建失败。
        let stream_header = create_stream_header(1, 5);
        let inbound_stream = InboundStream::new(stream_header, 300);
        assert!(inbound_stream.is_err());
        // Error 消息不能被 stream 分片。
        let stream_header = StreamHeader {
            request_id: 1,
            num_fragments: 5,
            message: NetworkMessage::Error(ErrorCode::NotSupported(
                NotSupportedType::DirectSendMsg(ConsensusRpcBcs),
            )),
        };
        let inbound_stream = InboundStream::new(stream_header, 10);
        assert!(inbound_stream.is_err());
        // header 声明 0 个 fragment 时创建失败。
        let stream_header = create_stream_header(1, 0);
        let inbound_stream = InboundStream::new(stream_header, 10);
        assert!(inbound_stream.is_err());
        // header 声明的 fragment 数量超过本地上限时创建失败。
        let max_fragments = 10;
        let stream_header = create_stream_header(1, max_fragments + 1);
        let inbound_stream = InboundStream::new(stream_header, max_fragments as usize);
        assert!(inbound_stream.is_err());
    }

    #[test]
    pub fn test_inbound_stream_append_fragment() {
        // 构造一条合法入站 stream。
        let request_id = 1;
        let max_fragments = 100;
        let stream_header = create_stream_header(request_id, max_fragments);
        let mut inbound_stream = InboundStream::new(stream_header, max_fragments as usize).unwrap();
        // request id 不匹配时追加失败。
        let invalid_fragment = create_stream_fragment(2, 1);
        let result = inbound_stream.append_fragment(invalid_fragment);
        assert!(result.is_err());
        // fragment id 为 0 时追加失败。
        let zero_fragment_id = create_stream_fragment(request_id, 0);
        let result = inbound_stream.append_fragment(zero_fragment_id);
        assert!(result.is_err());
        // fragment id 超过声明数量时追加失败。
        let exceeding_fragment_id = create_stream_fragment(request_id, max_fragments + 1);
        let result = inbound_stream.append_fragment(exceeding_fragment_id);
        assert!(result.is_err());
        // fragment 乱序到达时追加失败。
        let out_of_order_fragment = create_stream_fragment(request_id, 2);
        let result = inbound_stream.append_fragment(out_of_order_fragment);
        assert!(result.is_err());
        // 按顺序追加合法 fragment，直到最后一个完成 stream。
        for fragment_id in 1..=max_fragments {
            // 追加当前合法 fragment。
            let valid_fragment = create_stream_fragment(request_id, fragment_id);
            let result = inbound_stream.append_fragment(valid_fragment);
            assert!(result.is_ok());
            // 只有最后一个 fragment 会返回完成状态。
            let is_complete = result.unwrap();
            assert_eq!(is_complete, fragment_id == max_fragments);
        }
    }

    #[test]
    pub fn test_inbound_stream_append_fragment_max() {
        // 覆盖 u8 上限 255 个 fragment 的合法 stream。
        let request_id = 1;
        let max_fragments = 255;
        let stream_header = create_stream_header(request_id, max_fragments);
        let mut inbound_stream = InboundStream::new(stream_header, max_fragments as usize).unwrap();
        // 顺序追加所有 fragment，并检查最后一个完成 stream。
        for fragment_id in 1..=max_fragments {
            // 追加当前合法 fragment。
            let valid_fragment = create_stream_fragment(request_id, fragment_id);
            let result = inbound_stream.append_fragment(valid_fragment);
            assert!(result.is_ok());
            // 只有最后一个 fragment 会返回完成状态。
            let is_complete = result.unwrap();
            assert_eq!(is_complete, fragment_id == max_fragments);
        }
        // stream 完成后再次追加相同最大 fragment id 应失败。
        let exceeding_fragment_id = create_stream_fragment(request_id, max_fragments);
        let result = inbound_stream.append_fragment(exceeding_fragment_id);
        assert!(result.is_err());
    }

    /// 创建测试用 stream fragment。
    fn create_stream_fragment(request_id: u32, fragment_id: u8) -> StreamFragment {
        StreamFragment {
            request_id,
            fragment_id,
            raw_data: vec![0; 10], // 测试用占位数据。
        }
    }

    /// 创建测试用 stream header。
    fn create_stream_header(request_id: u32, num_fragments: u8) -> StreamHeader {
        StreamHeader {
            request_id,
            num_fragments,
            message: NetworkMessage::DirectSendMsg(DirectSendMsg {
                protocol_id: ConsensusRpcBcs,
                priority: 0,
                raw_msg: vec![],
            }),
        }
    }
}
