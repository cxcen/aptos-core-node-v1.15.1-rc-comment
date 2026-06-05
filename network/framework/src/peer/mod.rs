// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `Peer` 管理单条已完成 transport/Noise/handshake 升级的连接。它拥有底层套接字、
//! outbound writer task、RPC/direct-send/stream 多路复用状态，以及发给 PeerManager 的连接
//! 终止通知。
//! 上层请求先进入 KLAST 队列，满时会保留最新消息并丢弃旧消息以施加背压；入站消息还会
//! 经过 per-peer rate limiter。drop 或 writer task 结束都会关闭连接方向，PeerManager 再通过
//! 连接通知清理连接元数据和 sender clone。

use crate::{
    counters::{
        self, network_application_inbound_traffic, network_application_outbound_traffic,
        DECLINED_LABEL, FAILED_LABEL, RECEIVED_LABEL, SENT_LABEL, UNKNOWN_LABEL,
    },
    logging::NetworkSchema,
    peer::rate_limiter::InboundMessageRateLimiter,
    peer_manager::{PeerManagerError, TransportNotification},
    protocols::{
        direct_send::Message,
        network::ReceivedMessage,
        rpc::{error::RpcError, InboundRpcs, OutboundRpcRequest, OutboundRpcs},
        stream::{InboundStreamBuffer, OutboundStream, StreamMessage},
        wire::messaging::v1::{
            DirectSendMsg, ErrorCode, MultiplexMessage, MultiplexMessageSink,
            MultiplexMessageStream, NetworkMessage, Priority, ReadError, WriteError,
        },
    },
    transport::{self, Connection, ConnectionMetadata},
    ProtocolId,
};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::network_id::{NetworkContext, PeerNetworkId};
use aptos_logger::prelude::*;
use aptos_short_hex_str::AsShortHexStr;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::PeerId;
use futures::{
    self,
    channel::oneshot,
    io::{AsyncRead, AsyncWrite},
    stream::StreamExt,
    SinkExt,
};
use futures_util::stream::select;
use serde::Serialize;
use std::{collections::HashMap, fmt, panic, sync::Arc, time::Duration};
use tokio::{runtime::Handle, time::timeout};
use tokio_util::compat::{
    FuturesAsyncReadCompatExt, TokioAsyncReadCompatExt, TokioAsyncWriteCompatExt,
};

#[cfg(test)]
mod test;

#[cfg(any(test, feature = "fuzzing"))]
pub mod fuzzing;

pub(crate) mod rate_limiter;

/// PeerManager 发给单个 Peer actor 的出站请求。
#[derive(Debug)]
pub enum PeerRequest {
    /// 向远端 peer 发送 RPC 请求。
    SendRpc(OutboundRpcRequest),
    /// 向远端 peer 发送 fire-and-forget direct-send 消息。
    SendDirectSend(Message),
}

/// 关闭网络连接的原因。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
pub enum DisconnectReason {
    ConnectionClosed,          // 连接被对端等来源正常关闭。
    InputOutputError,          // 连接读写消息时发生 I/O 错误。
    NetworkHealthCheckFailure, // 连接未通过网络健康检查，例如 ping。
    PeerMonitoringPingFailure, // 连接未通过 peer monitoring ping 检查。
    RequestedByPeerManager,    // PeerManager 主动要求关闭该连接。
    StaleConnection,           // 连接已经陈旧，例如 validator 离开 validator set。
}

impl DisconnectReason {
    /// 返回 disconnect reason 的指标/日志标签。
    pub fn get_label(&self) -> String {
        let label = match self {
            DisconnectReason::ConnectionClosed => "ConnectionClosed",
            DisconnectReason::InputOutputError => "InputOutputError",
            DisconnectReason::NetworkHealthCheckFailure => "NetworkHealthCheckFailure",
            DisconnectReason::PeerMonitoringPingFailure => "PeerMonitoringPingFailure",
            DisconnectReason::RequestedByPeerManager => "RequestedByPeerManager",
            DisconnectReason::StaleConnection => "StaleConnection",
        };
        label.to_string()
    }
}

impl fmt::Display for DisconnectReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.get_label())
    }
}

enum State {
    Connected,
    ShuttingDown(DisconnectReason),
}

/// Peer actor 管理一条已建立并完成握手的远端连接。
pub struct Peer<TSocket> {
    /// 当前 Peer actor 所属的网络实例。
    network_context: NetworkContext,
    /// 用于启动 writer/multiplex 子任务的 tokio executor。
    executor: Handle,
    /// 可 mock 的时间服务。
    time_service: TimeService,
    /// 当前连接的 metadata。
    connection_metadata: ConnectionMetadata,
    /// 底层连接 socket；start() 时会被 split 成读写两半。
    connection: Option<TSocket>,
    /// 用于通知 PeerManager 当前连接已经断开。
    connection_notifs_tx: aptos_channels::Sender<TransportNotification<TSocket>>,
    /// 接收 PeerManager 发来的出站消息/RPC 请求。
    peer_reqs_rx: aptos_channel::Receiver<ProtocolId, PeerRequest>,
    /// 入站消息按 ProtocolId 分发到对应上游应用 handler。
    upstream_handlers:
        Arc<HashMap<ProtocolId, aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>>>,
    /// 入站 RPC 队列，等待上游应用处理请求并生成响应。
    inbound_rpcs: InboundRpcs,
    /// 出站 RPC 队列，等待远端响应并通知上游调用方。
    outbound_rpcs: OutboundRpcs,
    /// actor 当前状态；ShuttingDown 会退出主循环并进入关闭流程。
    state: State,
    /// 单个入站或出站 frame 的最大大小。
    max_frame_size: usize,
    /// 单条入站或出站消息的最大大小。
    max_message_size: usize,
    /// 入站大消息 stream 的重组缓冲区。
    inbound_stream: InboundStreamBuffer,
    /// 可选的 per-peer 入站限流器。
    inbound_rate_limiter: Option<InboundMessageRateLimiter>,
}

impl<TSocket> Peer<TSocket>
where
    TSocket: AsyncRead + AsyncWrite + Send + 'static,
{
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        network_context: NetworkContext,
        executor: Handle,
        time_service: TimeService,
        connection: Connection<TSocket>,
        connection_notifs_tx: aptos_channels::Sender<TransportNotification<TSocket>>,
        peer_reqs_rx: aptos_channel::Receiver<ProtocolId, PeerRequest>,
        upstream_handlers: Arc<
            HashMap<ProtocolId, aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>>,
        >,
        inbound_rpc_timeout: Duration,
        max_concurrent_inbound_rpcs: u32,
        max_concurrent_outbound_rpcs: u32,
        max_frame_size: usize,
        max_message_size: usize,
        inbound_rate_limiter: Option<InboundMessageRateLimiter>,
    ) -> Self {
        let Connection {
            metadata: connection_metadata,
            socket,
        } = connection;
        let remote_peer_id = connection_metadata.remote_peer_id;
        let max_fragments = max_message_size / max_frame_size;
        // 先构造 RPC 子组件，再把原始 time_service 移入 Self，避免额外 clone。
        let inbound_rpcs = InboundRpcs::new(
            network_context,
            time_service.clone(),
            remote_peer_id,
            inbound_rpc_timeout,
            max_concurrent_inbound_rpcs,
        );
        let outbound_rpcs = OutboundRpcs::new(
            network_context,
            time_service.clone(),
            remote_peer_id,
            max_concurrent_outbound_rpcs,
        );
        Self {
            network_context,
            executor,
            time_service,
            connection_metadata,
            connection: Some(socket),
            connection_notifs_tx,
            peer_reqs_rx,
            upstream_handlers,
            inbound_rpcs,
            outbound_rpcs,
            state: State::Connected,
            max_frame_size,
            max_message_size,
            inbound_stream: InboundStreamBuffer::new(max_fragments),
            inbound_rate_limiter,
        }
    }

    fn remote_peer_id(&self) -> PeerId {
        self.connection_metadata.remote_peer_id
    }

    pub async fn start(mut self) {
        let remote_peer_id = self.remote_peer_id();
        trace!(
            NetworkSchema::new(&self.network_context)
                .connection_metadata(&self.connection_metadata),
            "{} Starting Peer actor for peer: {}",
            self.network_context,
            remote_peer_id.short_str()
        );
        // 把连接拆成读半和写半，Peer 主循环负责读，writer task 负责写。
        let (read_socket, write_socket) =
            tokio::io::split(self.connection.take().unwrap().compat());

        let mut reader =
            MultiplexMessageStream::new(read_socket.compat(), self.max_frame_size).fuse();
        let writer = MultiplexMessageSink::new(write_socket.compat_write(), self.max_frame_size);
        // 启动独立 writer task，并拿到写请求队列和关闭信号通道。
        let (mut write_reqs_tx, writer_close_tx) = Self::start_writer_task(
            &self.executor,
            self.time_service.clone(),
            self.connection_metadata.clone(),
            self.network_context,
            writer,
            self.max_frame_size,
            self.max_message_size,
        );

        // TODO: 将主事件循环拆成多个任务，例如单独处理请求、入站消息和关闭路径。
        // 当前 select 同时推进本地请求、socket 读取和 RPC 完成任务。任一输入通道关闭或 reader EOF
        // 都会切到 shutdown 状态；未完成 RPC 不会阻止连接关闭，只能通过 oneshot 取消反馈给调用方。
        let reason = loop {
            if let State::ShuttingDown(reason) = self.state {
                break reason;
            }

            futures::select! {
                maybe_request = self.peer_reqs_rx.next() => {
                    match maybe_request {
                        Some(request) => self.handle_outbound_request(request, &mut write_reqs_tx),
                        None => self.shutdown(DisconnectReason::RequestedByPeerManager),
                    }
                },
                maybe_message = reader.next() => {
                    match maybe_message {
                        Some(message) =>  {
                            if let Some(rate_limiter) = &mut self.inbound_rate_limiter {
                                if let Err(err) = rate_limiter.throttle(&message).await {
                                    warn!(
                                        NetworkSchema::new(&self.network_context)
                                            .connection_metadata(&self.connection_metadata),
                                        error = %err,
                                        "{} Error handling inbound message from peer {} during rate limiting! Dropping message!",
                                        self.network_context,
                                        remote_peer_id.short_str(),
                                    );
                                    continue;
                                }
                            }
                            // 通过 rate limiter 后再处理入站 multiplex message。
                            if let Err(err) = self.handle_inbound_message(message, &mut write_reqs_tx) {
                                warn!(
                                    NetworkSchema::new(&self.network_context)
                                        .connection_metadata(&self.connection_metadata),
                                    error = %err,
                                    "{} Error in handling inbound message from peer: {}, error: {}",
                                    self.network_context,
                                    remote_peer_id.short_str(),
                                    err
                                );
                            }
                        },
                        // reader 返回 None 表示远端正常关闭 socket。
                        None => self.shutdown(DisconnectReason::ConnectionClosed),
                    }
                },
                // 推进入站 RPC completion queue；应用层完成响应后写回远端。
                maybe_response = self.inbound_rpcs.next_completed_response() => {
                    // 提取 request id/protocol 仅用于错误日志。
                    let message_metadata = match &maybe_response {
                        Ok((response, protocol_id)) => Some((response.request_id, *protocol_id)),
                        _ => None,
                    };
                    // 把应用响应写入出站 writer 队列。
                    if let Err(error) = self.inbound_rpcs.send_outbound_response(&mut write_reqs_tx, maybe_response) {
                        // 应用层主动 drop RPC 响应通道较常见，使用 debug 降低日志噪声。
                        let network_schema = NetworkSchema::new(&self.network_context)
                            .connection_metadata(&self.connection_metadata);
                        let error_string = format!("{} Error in handling inbound rpc request (metadata: {:?}), error: {}", self.network_context,  message_metadata, error);
                        match error {
                            RpcError::UnexpectedResponseChannelCancel => {
                                debug!(
                                    network_schema,
                                    error = %error,
                                    "{}", error_string
                                );
                            },
                            error => {
                                warn!(
                                    network_schema,
                                    error = %error,
                                    "{}", error_string
                                );
                            }
                        }
                    }
                },
                // 推进出站 RPC completion queue，清理 pending map 并更新指标。
                (request_id, maybe_completed_request) = self.outbound_rpcs.next_completed_request() => {
                    self.outbound_rpcs.handle_completed_request(request_id, maybe_completed_request);
                }
            }
        };
        // 主循环退出后关闭 writer task，并通知 PeerManager 连接终止。
        self.do_shutdown(write_reqs_tx, writer_close_tx, reason)
            .await;
    }

    /// 在 executor 上启动出站 writer task。
    ///
    /// 返回两个通道：第一个用于提交待写 NetworkMessage；第二个用于要求 writer 关闭连接。
    /// close 信号到达时，尚未进入底层 sink 的排队消息会被丢弃，连接会尽快 flush/close。
    fn start_writer_task(
        executor: &Handle,
        time_service: TimeService,
        connection_metadata: ConnectionMetadata,
        network_context: NetworkContext,
        mut writer: MultiplexMessageSink<impl AsyncWrite + Unpin + Send + 'static>,
        max_frame_size: usize,
        max_message_size: usize,
    ) -> (
        aptos_channel::Sender<(), NetworkMessage>,
        oneshot::Sender<()>,
    ) {
        let remote_peer_id = connection_metadata.remote_peer_id;
        let (write_reqs_tx, mut write_reqs_rx): (aptos_channel::Sender<(), NetworkMessage>, _) =
            aptos_channel::new(
                QueueStyle::KLAST,
                1024,
                Some(&counters::PENDING_WIRE_MESSAGES),
            );
        let (close_tx, mut close_rx) = oneshot::channel();

        // writer 前分成普通消息和 stream fragment 两级通道：`write_reqs_rx` 接收 Peer 的本地请求，
        // multiplex task 再把大消息拆片。最外层 KLAST 对 DirectSend/RPC 写入施加背压，close oneshot
        // 用于 shutdown 时打断 writer 等待。
        let (mut msg_tx, msg_rx) = aptos_channels::new(1024, &counters::PENDING_MULTIPLEX_MESSAGE);
        let (stream_msg_tx, stream_msg_rx) =
            aptos_channels::new(1024, &counters::PENDING_MULTIPLEX_STREAM);
        let writer_task = async move {
            let mut stream = select(msg_rx, stream_msg_rx);
            let log_context =
                NetworkSchema::new(&network_context).connection_metadata(&connection_metadata);
            loop {
                futures::select! {
                    message = stream.select_next_some() => {
                        if let Err(err) = timeout(transport::TRANSPORT_TIMEOUT,writer.send(&message)).await {
                            warn!(
                                log_context,
                                error = %err,
                                "{} Error in sending message to peer: {}",
                                network_context,
                                remote_peer_id.short_str(),
                            );
                        }
                    }
                    _ = close_rx => {
                        break;
                    }
                }
            }
            info!(
                log_context,
                "{} Closing connection to peer: {}",
                network_context,
                remote_peer_id.short_str()
            );

            // close 信号到达后仍尝试 flush/close，给已进入底层 sink 的消息一次有界时间写出机会。
            // 超时或错误只影响关闭日志，PeerManager 会继续按断连路径清理元数据。
            let flush_and_close = async {
                writer.flush().await?;
                writer.close().await?;
                Ok(()) as Result<(), WriteError>
            };
            match time_service
                .timeout(transport::TRANSPORT_TIMEOUT, flush_and_close)
                .await
            {
                Err(_) => {
                    info!(
                        log_context,
                        "{} Timeout in flush/close of connection to peer: {}",
                        network_context,
                        remote_peer_id.short_str()
                    );
                },
                Ok(Err(err)) => {
                    info!(
                        log_context,
                        error = %err,
                        "{} Failure in flush/close of connection to peer: {}, error: {}",
                        network_context,
                        remote_peer_id.short_str(),
                        err
                    );
                },
                Ok(Ok(())) => {
                    info!(
                        log_context,
                        "{} Closed connection to peer: {}",
                        network_context,
                        remote_peer_id.short_str()
                    );
                },
            }
        };
        let multiplex_task = async move {
            let mut outbound_stream =
                OutboundStream::new(max_frame_size, max_message_size, stream_msg_tx);
            while let Some(message) = write_reqs_rx.next().await {
                // 大消息拆分为 stream header/fragments，普通消息直接进入 writer 通道。两个路径都
                // 通过有界 channel 把 writer 背压传回这里；失败说明 writer 已经关闭或正在关闭。
                let result = if outbound_stream.should_stream(&message) {
                    outbound_stream.stream_message(message).await
                } else {
                    msg_tx
                        .send(MultiplexMessage::Message(message))
                        .await
                        .map_err(|_| anyhow::anyhow!("Writer task ended"))
                };
                if let Err(err) = result {
                    warn!(
                        error = %err,
                        "{} Error in sending message to peer: {}",
                        network_context,
                        remote_peer_id.short_str(),
                    );
                }
            }
        };
        executor.spawn(writer_task);
        executor.spawn(multiplex_task);
        (write_reqs_tx, close_tx)
    }

    fn handle_inbound_network_message(
        &mut self,
        message: NetworkMessage,
    ) -> Result<(), PeerManagerError> {
        match &message {
            NetworkMessage::DirectSendMsg(direct) => {
                let data_len = direct.raw_msg.len();
                network_application_inbound_traffic(
                    self.network_context,
                    direct.protocol_id,
                    data_len as u64,
                );
                match self.upstream_handlers.get(&direct.protocol_id) {
                    None => {
                        counters::direct_send_messages(&self.network_context, UNKNOWN_LABEL).inc();
                        counters::direct_send_bytes(&self.network_context, UNKNOWN_LABEL)
                            .inc_by(data_len as u64);
                    },
                    Some(handler) => {
                        let key = (self.connection_metadata.remote_peer_id, direct.protocol_id);
                        let sender = self.connection_metadata.remote_peer_id;
                        let network_id = self.network_context.network_id();
                        let sender = PeerNetworkId::new(network_id, sender);
                        match handler.push(key, ReceivedMessage::new(message, sender)) {
                            Err(_err) => {
                                // aptos_channel 当前不会返回 Err；保留分支便于未来切换通道实现。
                                counters::direct_send_messages(
                                    &self.network_context,
                                    DECLINED_LABEL,
                                )
                                .inc();
                                counters::direct_send_bytes(&self.network_context, DECLINED_LABEL)
                                    .inc_by(data_len as u64);
                            },
                            Ok(_) => {
                                counters::direct_send_messages(
                                    &self.network_context,
                                    RECEIVED_LABEL,
                                )
                                .inc();
                                counters::direct_send_bytes(&self.network_context, RECEIVED_LABEL)
                                    .inc_by(data_len as u64);
                            },
                        }
                    },
                }
            },
            NetworkMessage::Error(error_msg) => {
                warn!(
                    NetworkSchema::new(&self.network_context)
                        .connection_metadata(&self.connection_metadata),
                    error_msg = ?error_msg,
                    "{} Peer {} sent an error message: {:?}",
                    self.network_context,
                    self.remote_peer_id().short_str(),
                    error_msg,
                );
            },
            NetworkMessage::RpcRequest(request) => {
                match self.upstream_handlers.get(&request.protocol_id) {
                    None => {
                        counters::direct_send_messages(&self.network_context, UNKNOWN_LABEL).inc();
                        counters::direct_send_bytes(&self.network_context, UNKNOWN_LABEL)
                            .inc_by(request.raw_request.len() as u64);
                    },
                    Some(handler) => {
                        let sender = self.connection_metadata.remote_peer_id;
                        let network_id = self.network_context.network_id();
                        let sender = PeerNetworkId::new(network_id, sender);
                        if let Err(err) = self
                            .inbound_rpcs
                            .handle_inbound_request(handler, ReceivedMessage::new(message, sender))
                        {
                            warn!(
                                NetworkSchema::new(&self.network_context)
                                    .connection_metadata(&self.connection_metadata),
                                error = %err,
                                "{} Error handling inbound rpc request: {}",
                                self.network_context,
                                err
                            );
                        }
                    },
                }
            },
            NetworkMessage::RpcResponse(_) => {
                // match 已经确认类型，重新取出 response 以把 message 所有权交给 outbound_rpcs。
                let NetworkMessage::RpcResponse(response) = message else {
                    unreachable!("NetworkMessage type changed between match and let")
                };
                self.outbound_rpcs.handle_inbound_response(response)
            },
        };
        Ok(())
    }

    fn handle_inbound_stream_message(
        &mut self,
        message: StreamMessage,
    ) -> Result<(), PeerManagerError> {
        match message {
            StreamMessage::Header(header) => {
                self.inbound_stream.new_stream(header)?;
            },
            StreamMessage::Fragment(fragment) => {
                if let Some(message) = self.inbound_stream.append_fragment(fragment)? {
                    self.handle_inbound_network_message(message)?;
                }
            },
        }
        Ok(())
    }

    fn handle_inbound_message(
        &mut self,
        message: Result<MultiplexMessage, ReadError>,
        write_reqs_tx: &mut aptos_channel::Sender<(), NetworkMessage>,
    ) -> Result<(), PeerManagerError> {
        trace!(
            NetworkSchema::new(&self.network_context)
                .connection_metadata(&self.connection_metadata),
            "{} Received message from peer {}",
            self.network_context,
            self.remote_peer_id().short_str()
        );

        let message = match message {
            Ok(message) => message,
            Err(err) => match err {
                ReadError::DeserializeError(_, _, ref frame_prefix) => {
                    // 反序列化错误可恢复：通知远端解析失败并保留连接。
                    let message_type = frame_prefix.as_ref().first().unwrap_or(&0);
                    let protocol_id = frame_prefix.as_ref().get(1).unwrap_or(&0);
                    let error_code = ErrorCode::parsing_error(*message_type, *protocol_id);
                    let message = NetworkMessage::Error(error_code);

                    write_reqs_tx.push((), message)?;
                    return Err(err.into());
                },
                ReadError::IoError(_) => {
                    // I/O 错误通常不可恢复，进入断连流程。
                    self.shutdown(DisconnectReason::InputOutputError);
                    return Err(err.into());
                },
            },
        };

        match message {
            MultiplexMessage::Message(message) => self.handle_inbound_network_message(message),
            MultiplexMessage::Stream(message) => self.handle_inbound_stream_message(message),
        }
    }

    fn handle_outbound_request(
        &mut self,
        request: PeerRequest,
        write_reqs_tx: &mut aptos_channel::Sender<(), NetworkMessage>,
    ) {
        trace!(
            "Peer {} PeerRequest::{:?}",
            self.remote_peer_id().short_str(),
            request
        );
        match request {
            // DirectSend 只需要更新指标并写入出站 writer 队列。
            PeerRequest::SendDirectSend(message) => {
                // 构造 wire 层 DirectSendMsg。
                let message_len = message.mdata.len();
                let protocol_id = message.protocol_id;
                let message = NetworkMessage::DirectSendMsg(DirectSendMsg {
                    protocol_id,
                    priority: Priority::default(),
                    raw_msg: Vec::from(message.mdata.as_ref()),
                });

                match write_reqs_tx.push((), message) {
                    Ok(_) => {
                        self.update_outbound_direct_send_metrics(protocol_id, message_len as u64);
                    },
                    Err(e) => {
                        counters::direct_send_messages(&self.network_context, FAILED_LABEL).inc();
                        warn!(
                            NetworkSchema::new(&self.network_context)
                                .connection_metadata(&self.connection_metadata),
                            error = ?e,
                            "Failed to send direct send message for protocol {} to peer: {}. Error: {:?}",
                            protocol_id,
                            self.remote_peer_id().short_str(),
                            e,
                        );
                    },
                }
            },
            PeerRequest::SendRpc(request) => {
                let protocol_id = request.protocol_id;
                if let Err(e) = self
                    .outbound_rpcs
                    .handle_outbound_request(request, write_reqs_tx)
                {
                    sample!(
                        SampleRate::Duration(Duration::from_secs(10)),
                        warn!(
                            NetworkSchema::new(&self.network_context)
                                .connection_metadata(&self.connection_metadata),
                            error = %e,
                            "[sampled] Failed to send outbound rpc request for protocol {} to peer: {}. Error: {}",
                            protocol_id,
                            self.remote_peer_id().short_str(),
                            e,
                        )
                    );
                }
            },
        }
    }

    /// 更新出站 direct-send 的消息数、字节数和应用层出站流量指标。
    fn update_outbound_direct_send_metrics(&mut self, protocol_id: ProtocolId, data_len: u64) {
        // 更新 direct-send 发送指标。
        counters::direct_send_messages(&self.network_context, SENT_LABEL).inc();
        counters::direct_send_bytes(&self.network_context, SENT_LABEL).inc_by(data_len);
        // 同步更新通用网络应用流量指标。
        network_application_outbound_traffic(self.network_context, protocol_id, data_len);
    }

    fn shutdown(&mut self, reason: DisconnectReason) {
        // 切到 ShuttingDown 后，Peer 主循环会退出并执行 do_shutdown。
        self.state = State::ShuttingDown(reason);
    }

    async fn do_shutdown(
        mut self,
        write_req_tx: aptos_channel::Sender<(), NetworkMessage>,
        writer_close_tx: oneshot::Sender<()>,
        reason: DisconnectReason,
    ) {
        // 先 drop Peer 持有的写请求 sender，使 multiplex task 看到输入结束；随后用 close oneshot
        // 要求 writer flush/close。二者配合保证 shutdown 不再接收新出站消息。
        drop(write_req_tx);
        if let Err(e) = writer_close_tx.send(()) {
            info!(
                NetworkSchema::new(&self.network_context)
                    .connection_metadata(&self.connection_metadata),
                error = ?e,
                "{} Failed to send close instruction to writer task. It must already be terminating/terminated. Error: {:?}",
                self.network_context,
                e
            );
        }

        let remote_peer_id = self.remote_peer_id();
        // 通知 PeerManager 当前 Peer actor 对应的连接已经断开。
        if let Err(e) = self
            .connection_notifs_tx
            .send(TransportNotification::Disconnected(
                self.connection_metadata.clone(),
                reason,
            ))
            .await
        {
            warn!(
                NetworkSchema::new(&self.network_context)
                    .connection_metadata(&self.connection_metadata),
                error = ?e,
                "{} Failed to notify upstream about disconnection of peer: {}; error: {:?}",
                self.network_context,
                remote_peer_id.short_str(),
                e
            );
        }

        trace!(
            NetworkSchema::new(&self.network_context)
                .connection_metadata(&self.connection_metadata),
            "{} Peer actor for '{}' terminated",
            self.network_context,
            remote_peer_id.short_str()
        );
    }
}
