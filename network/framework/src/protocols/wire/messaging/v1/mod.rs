// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! messaging v1 定义 Peer 之间在线路上传输的最小消息类型：RPC request/response、
//! DirectSend 和错误帧。`MultiplexMessageStream` 负责从长度分隔 frame 反序列化消息，
//! `MultiplexMessageSink` 负责序列化并写回 socket。
//! 反序列化失败、未知协议和写入失败都会被转换成显式错误，供 Peer 决定是否关闭连接。

use crate::protocols::{stream::StreamMessage, wire::handshake::v1::ProtocolId};
use bytes::Bytes;
use futures::{
    io::{AsyncRead, AsyncWrite},
    sink::Sink,
    stream::Stream,
};
use pin_project::pin_project;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{
    io,
    pin::Pin,
    task::{Context, Poll},
};
use thiserror::Error;
use tokio_util::{
    codec::{FramedRead, FramedWrite, LengthDelimitedCodec},
    compat::{Compat, FuturesAsyncReadCompatExt, FuturesAsyncWriteCompatExt},
};

#[cfg(test)]
mod test;

/// 网络上最基础的应用消息类型集合。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum NetworkMessage {
    Error(ErrorCode),
    RpcRequest(RpcRequest),
    RpcResponse(RpcResponse),
    DirectSendMsg(DirectSendMsg),
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum MultiplexMessage {
    Message(NetworkMessage),
    Stream(StreamMessage),
}

impl NetworkMessage {
    /// 返回不包含消息头的原始 payload 大小。
    pub fn data_len(&self) -> usize {
        match self {
            NetworkMessage::Error(_) => 0,
            NetworkMessage::RpcRequest(request) => request.raw_request.len(),
            NetworkMessage::RpcResponse(response) => response.raw_response.len(),
            NetworkMessage::DirectSendMsg(message) => message.raw_msg.len(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum ErrorCode {
    /// 按当前协议版本解析 NetworkMessage 失败。
    ParsingError(ParsingErrorType),
    /// 收到了当前连接不支持的协议消息。
    NotSupported(NotSupportedType),
}

impl ErrorCode {
    pub fn parsing_error(message: u8, protocol: u8) -> Self {
        ErrorCode::ParsingError(ParsingErrorType { message, protocol })
    }
}

/// 标记无法解析 header 的非法网络消息，并尽可能保留 header 字节。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ParsingErrorType {
    message: u8,
    protocol: u8,
}

/// 标记 header 可解析但本连接没有对应 handler 的消息。
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum NotSupportedType {
    RpcRequest(ProtocolId),
    DirectSendMsg(ProtocolId),
}

/// RPC 请求 id 的别名。
pub type RequestId = u32;

/// 消息优先级的别名，范围为 0..=255。
pub type Priority = u8;

pub trait IncomingRequest {
    fn protocol_id(&self) -> crate::ProtocolId;
    /// 返回原始 payload 字节切片，便于未来从 Vec 迁移到 Bytes 时保持 trait 稳定。
    fn data(&self) -> &[u8];

    /// 根据 ProtocolId 把序列化请求反序列化为应用层消息类型。
    fn to_message<TMessage: DeserializeOwned>(&self) -> anyhow::Result<TMessage> {
        self.protocol_id().from_bytes(self.data())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct RpcRequest {
    /// 上层应用协议标识。
    pub protocol_id: ProtocolId,
    /// 当前连接内的 RPC request id。
    pub request_id: RequestId,
    /// RPC 请求优先级，范围为 0..=255。
    pub priority: Priority,
    /// RPC 请求 payload，由应用层 handler 解析。
    #[serde(with = "serde_bytes")]
    pub raw_request: Vec<u8>,
}

impl IncomingRequest for RpcRequest {
    fn protocol_id(&self) -> crate::ProtocolId {
        self.protocol_id
    }

    fn data(&self) -> &[u8] {
        &self.raw_request
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct RpcResponse {
    /// 对应 RpcRequest 的 request id，原样复制。
    pub request_id: RequestId,
    /// RPC 响应优先级，通常与对应请求一致。
    pub priority: Priority,
    /// RPC 响应 payload。
    #[serde(with = "serde_bytes")]
    pub raw_response: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct DirectSendMsg {
    /// 上层应用协议标识。
    pub protocol_id: ProtocolId,
    /// DirectSend 消息优先级，范围为 0..=255。
    pub priority: Priority,
    /// DirectSend payload。
    #[serde(with = "serde_bytes")]
    pub raw_msg: Vec<u8>,
}

impl IncomingRequest for DirectSendMsg {
    fn protocol_id(&self) -> crate::ProtocolId {
        self.protocol_id
    }

    fn data(&self) -> &[u8] {
        &self.raw_msg
    }
}

/// 从 wire 读取并反序列化网络消息时可能产生的错误。
#[derive(Debug, Error)]
pub enum ReadError {
    #[error("network message stream: failed to deserialize network message frame: {0}, frame length: {1}, frame prefix: {2:?}")]
    DeserializeError(#[source] bcs::Error, usize, Bytes),

    #[error("network message stream: IO error while reading message: {0}")]
    IoError(#[from] io::Error),
}

/// 序列化并写出网络消息时可能产生的错误。
#[derive(Debug, Error)]
pub enum WriteError {
    #[error("network message sink: failed to serialize network message: {0}")]
    SerializeError(#[source] bcs::Error),

    #[error("network message sink: IO error while sending message: {0}")]
    IoError(#[from] io::Error),
}

/// 返回用于读写序列化 NetworkMessage frame 的 length-delimited codec。
pub fn network_message_frame_codec(max_frame_size: usize) -> LengthDelimitedCodec {
    LengthDelimitedCodec::builder()
        .max_frame_length(max_frame_size)
        .length_field_length(4)
        .big_endian()
        .new_codec()
}
#[pin_project]
pub struct MultiplexMessageStream<TReadSocket: AsyncRead + Unpin> {
    /// 长度分隔的读半边。
    ///
    /// pin 后直接委托 `poll_next`；底层 codec/socket 负责在没有完整 frame 时注册 wake。
    #[pin]
    framed_read: FramedRead<Compat<TReadSocket>, LengthDelimitedCodec>,
}

impl<TReadSocket: AsyncRead + Unpin> MultiplexMessageStream<TReadSocket> {
    pub fn new(socket: TReadSocket, max_frame_size: usize) -> Self {
        let frame_codec = network_message_frame_codec(max_frame_size);
        let compat_socket = socket.compat();
        let framed_read = FramedRead::new(compat_socket, frame_codec);
        Self { framed_read }
    }
}

impl<TReadSocket: AsyncRead + Unpin> Stream for MultiplexMessageStream<TReadSocket> {
    type Item = Result<MultiplexMessage, ReadError>;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        // 先让 length-delimited codec 聚合完整 frame；只有拿到完整 frame 后才做 BCS 反序列化。
        // `Pending` 不保留额外状态，wake 由 framed_read 绑定到底层 socket。
        match self.project().framed_read.poll_next(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                let frame = frame.freeze();

                match bcs::from_bytes(&frame) {
                    Ok(message) => Poll::Ready(Some(Ok(message))),
                    Err(err) => {
                        let mut frame = frame;
                        let frame_len = frame.len();
                        frame.truncate(8);
                        let err = ReadError::DeserializeError(err, frame_len, frame);
                        Poll::Ready(Some(Err(err)))
                    },
                }
            },
            Poll::Ready(Some(Err(err))) => Poll::Ready(Some(Err(ReadError::IoError(err)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}
#[pin_project]
pub struct MultiplexMessageSink<TWriteSocket: AsyncWrite> {
    /// 长度分隔的写半边。
    ///
    /// `poll_ready`/`poll_flush`/`poll_close` 全部委托给它，使背压和关闭语义与底层 socket 保持一致。
    #[pin]
    framed_write: FramedWrite<Compat<TWriteSocket>, LengthDelimitedCodec>,
}

impl<TWriteSocket: AsyncWrite> MultiplexMessageSink<TWriteSocket> {
    pub fn new(socket: TWriteSocket, max_frame_size: usize) -> Self {
        let frame_codec = network_message_frame_codec(max_frame_size);
        let compat_socket = socket.compat_write();
        let framed_write = FramedWrite::new(compat_socket, frame_codec);
        Self { framed_write }
    }
}

#[cfg(test)]
impl<TWriteSocket: AsyncWrite + Unpin> MultiplexMessageSink<TWriteSocket> {
    pub async fn send_raw_frame(&mut self, frame: Bytes) -> Result<(), WriteError> {
        use futures::sink::SinkExt;
        self.framed_write
            .send(frame)
            .await
            .map_err(WriteError::IoError)
    }
}

impl<TWriteSocket: AsyncWrite> Sink<&MultiplexMessage> for MultiplexMessageSink<TWriteSocket> {
    type Error = WriteError;

    fn poll_ready(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // writer task 在调用 `start_send` 前必须先通过 readiness；这里把 socket 背压透传给上层。
        self.project()
            .framed_write
            .poll_ready(cx)
            .map_err(WriteError::IoError)
    }

    fn start_send(self: Pin<&mut Self>, message: &MultiplexMessage) -> Result<(), Self::Error> {
        // 序列化在进入底层 sink 前完成；失败时不会写出部分 frame。
        let frame = bcs::to_bytes(message).map_err(WriteError::SerializeError)?;
        let frame = Bytes::from(frame);

        self.project()
            .framed_write
            .start_send(frame)
            .map_err(WriteError::IoError)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // flush 推进已经交给 framed_write 的 frame；Pending 时由底层写半边注册 wake。
        self.project()
            .framed_write
            .poll_flush(cx)
            .map_err(WriteError::IoError)
    }

    fn poll_close(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        // close 负责刷新并关闭写半边，Peer shutdown 会在有界 timeout 内轮询该 future。
        self.project()
            .framed_write
            .poll_close(cx)
            .map_err(WriteError::IoError)
    }
}
