// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! RPC 协议在同一条对端连接上维护出站请求编号、响应 oneshot 和入站请求
//! 队列。发送方受 pending RPC 数量和 channel 容量背压，超时会移除等待项；接收方把请求交给
//! 应用处理，再把响应按原请求编号写回。poll 分支必须同时推进入站消息和已完成请求，
//! 避免某一侧队列长期占用 wake。

use crate::{
    counters::{
        self, network_application_inbound_traffic, network_application_outbound_traffic,
        CANCELED_LABEL, DECLINED_LABEL, EXPIRED_LABEL, FAILED_LABEL, INBOUND_LABEL, OUTBOUND_LABEL,
        RECEIVED_LABEL, REQUEST_LABEL, RESPONSE_LABEL, SENT_LABEL,
    },
    logging::NetworkSchema,
    protocols::{
        network::{ReceivedMessage, SerializedRequest},
        wire::messaging::v1::{NetworkMessage, Priority, RequestId, RpcRequest, RpcResponse},
    },
    ProtocolId,
};
use anyhow::anyhow;
use aptos_channels::aptos_channel;
use aptos_config::network_id::NetworkContext;
use aptos_id_generator::{IdGenerator, U32IdGenerator};
use aptos_logger::prelude::*;
use aptos_short_hex_str::AsShortHexStr;
use aptos_time_service::{timeout, TimeService, TimeServiceTrait};
use aptos_types::PeerId;
use bytes::Bytes;
use error::RpcError;
use futures::{
    channel::oneshot,
    future::{BoxFuture, FusedFuture, FutureExt},
    stream::{FuturesUnordered, StreamExt},
};
use serde::Serialize;
use std::{cmp::PartialEq, collections::HashMap, fmt::Debug, sync::Arc, time::Duration};

pub mod error;

/// 入站 RPC 请求及其响应通道。
#[derive(Debug)]
pub struct InboundRpcRequest {
    /// 应由哪个上层应用模块处理该请求，例如 ConsensusRpcBcs 会分发给 consensus。
    pub protocol_id: ProtocolId,
    /// 发送方传来的序列化请求体；网络层只把它当作不透明字节。
    pub data: Bytes,
    /// 上层应用通过该通道把 RPC 响应或处理错误交回网络 RPC 层。
    ///
    /// 调用方需要能处理发送失败，因为网络层可能已经超时并丢弃了该请求。
    pub res_tx: oneshot::Sender<Result<Bytes, RpcError>>,
}

impl SerializedRequest for InboundRpcRequest {
    fn protocol_id(&self) -> ProtocolId {
        self.protocol_id
    }

    fn data(&self) -> &Bytes {
        &self.data
    }
}

/// 出站 RPC 请求及其响应通道。
#[derive(Debug, Serialize)]
pub struct OutboundRpcRequest {
    /// 远端应处理该请求的应用协议。
    pub protocol_id: ProtocolId,
    /// 即将发送给远端的序列化请求体；RPC 层不解析其内容。
    #[serde(skip)]
    pub data: Bytes,
    /// RPC 层通过该通道把远端响应或协议错误返回给上层调用方。
    #[serde(skip)]
    pub res_tx: oneshot::Sender<Result<Bytes, RpcError>>,
    /// 整个 RPC 调用的超时时间，超时后会向上层返回 RpcError::TimedOut。
    pub timeout: Duration,
}

impl SerializedRequest for OutboundRpcRequest {
    fn protocol_id(&self) -> ProtocolId {
        self.protocol_id
    }

    fn data(&self) -> &Bytes {
        &self.data
    }
}

impl PartialEq for InboundRpcRequest {
    fn eq(&self, other: &Self) -> bool {
        self.protocol_id == other.protocol_id && self.data == other.data
    }
}

/// 处理从 wire 收到的入站 RPC 请求，并等待应用层生成响应。
///
/// 每个 Peer actor 拥有一个 InboundRpcs，用于限制该连接上的并发入站 RPC 数量。
pub struct InboundRpcs {
    /// 当前 Peer actor 所属的网络实例。
    network_context: NetworkContext,
    /// 可 mock 的时间服务，用于入站 RPC 超时。
    time_service: TimeService,
    /// 当前连接的远端 peer id，主要用于日志。
    remote_peer_id: PeerId,
    /// 等待应用层响应的入站 RPC completion queue。
    inbound_rpc_tasks:
        FuturesUnordered<BoxFuture<'static, Result<(RpcResponse, ProtocolId), RpcError>>>,
    /// 入站请求交给应用层后的兜底超时。
    inbound_rpc_timeout: Duration,
    /// 单个远端 peer 允许的最大并发入站 RPC 数量。
    max_concurrent_inbound_rpcs: u32,
}

impl InboundRpcs {
    pub fn new(
        network_context: NetworkContext,
        time_service: TimeService,
        remote_peer_id: PeerId,
        inbound_rpc_timeout: Duration,
        max_concurrent_inbound_rpcs: u32,
    ) -> Self {
        Self {
            network_context,
            time_service,
            remote_peer_id,
            inbound_rpc_tasks: FuturesUnordered::new(),
            inbound_rpc_timeout,
            max_concurrent_inbound_rpcs,
        }
    }

    /// 处理 wire 上收到的新 RpcRequest。
    pub fn handle_inbound_request(
        &mut self,
        peer_notifs_tx: &aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>,
        mut request: ReceivedMessage,
    ) -> Result<(), RpcError> {
        let network_context = &self.network_context;
        // completion queue 达到容量时直接拒绝新入站请求，避免无限占用内存。
        if self.inbound_rpc_tasks.len() as u32 == self.max_concurrent_inbound_rpcs {
            // 记录因并发上限被拒绝的入站请求。
            counters::rpc_messages(
                network_context,
                REQUEST_LABEL,
                INBOUND_LABEL,
                DECLINED_LABEL,
            )
            .inc();
            return Err(RpcError::TooManyPending(self.max_concurrent_inbound_rpcs));
        }

        let peer_id = request.sender.peer_id();
        let NetworkMessage::RpcRequest(rpc_request) = &request.message else {
            return Err(RpcError::InvalidRpcResponse);
        };
        let protocol_id = rpc_request.protocol_id;
        let request_id = rpc_request.request_id;
        let priority = rpc_request.priority;

        trace!(
            NetworkSchema::new(network_context).remote_peer(&self.remote_peer_id),
            "{} Received inbound rpc request from peer {} with request_id {} and protocol_id {}",
            network_context,
            self.remote_peer_id.short_str(),
            request_id,
            protocol_id,
        );
        self.update_inbound_rpc_request_metrics(protocol_id, rpc_request.raw_request.len() as u64);

        let timer =
            counters::inbound_rpc_handler_latency(network_context, protocol_id).start_timer();
        let (response_tx, response_rx) = oneshot::channel();
        request.rpc_replier = Some(Arc::new(response_tx));

        // 应用层入站队列是 inbound RPC 的第一道背压边界。只有 request 成功进入队列后，
        // 才登记等待应用回包的 timeout future；push 失败时不会留下悬空 oneshot。
        if let Err(err) = peer_notifs_tx.push((peer_id, protocol_id), request) {
            counters::rpc_messages(network_context, REQUEST_LABEL, INBOUND_LABEL, FAILED_LABEL)
                .inc();
            return Err(err.into());
        }

        // response_rx 是应用处理任务和 Peer writer 之间的 handover。应用 drop、超时和显式
        // 错误都会在这里收敛成 `RpcError`，避免 inbound RPC 永久占用并发槽位。
        let inbound_rpc_task = self
            .time_service
            .timeout(self.inbound_rpc_timeout, response_rx)
            .map(move |result| {
                let maybe_response = match result {
                    Ok(Ok(Ok(response_bytes))) => {
                        let rpc_response = RpcResponse {
                            request_id,
                            priority,
                            raw_response: Vec::from(response_bytes.as_ref()),
                        };
                        Ok((rpc_response, protocol_id))
                    },
                    Ok(Ok(Err(err))) => Err(err),
                    Ok(Err(oneshot::Canceled)) => Err(RpcError::UnexpectedResponseChannelCancel),
                    Err(timeout::Elapsed) => Err(RpcError::TimedOut),
                };
                match maybe_response {
                    // 只记录成功请求的处理延迟，失败和超时不污染 latency 分布。
                    Ok(_) => timer.stop_and_record(),
                    Err(_) => timer.stop_and_discard(),
                };
                maybe_response
            })
            .boxed();
        // 任务由 Peer actor 在 next_completed_response() 中持续推进。
        self.inbound_rpc_tasks.push(inbound_rpc_task);

        Ok(())
    }

    /// 更新入站 RPC request 的消息数、字节数和应用层入站流量指标。
    fn update_inbound_rpc_request_metrics(&self, protocol_id: ProtocolId, data_len: u64) {
        counters::rpc_messages(
            &self.network_context,
            REQUEST_LABEL,
            INBOUND_LABEL,
            RECEIVED_LABEL,
        )
        .inc();
        counters::rpc_bytes(
            &self.network_context,
            REQUEST_LABEL,
            INBOUND_LABEL,
            RECEIVED_LABEL,
        )
        .inc_by(data_len);
        // 同步更新通用网络应用流量指标。
        network_application_inbound_traffic(self.network_context, protocol_id, data_len);
    }

    /// 供 Peer actor 驱动 pending 入站 RPC 任务；返回 FusedFuture 以兼容 futures::select!。
    pub fn next_completed_response(
        &mut self,
    ) -> impl FusedFuture<Output = Result<(RpcResponse, ProtocolId), RpcError>> + '_ {
        self.inbound_rpc_tasks.select_next_some()
    }

    /// 处理应用层完成的入站 RPC 响应，并把响应写入出站队列。
    pub fn send_outbound_response(
        &mut self,
        write_reqs_tx: &mut aptos_channel::Sender<(), NetworkMessage>,
        maybe_response: Result<(RpcResponse, ProtocolId), RpcError>,
    ) -> Result<(), RpcError> {
        let network_context = &self.network_context;
        let (response, protocol_id) = match maybe_response {
            Ok(response) => response,
            Err(err) => {
                counters::rpc_messages(
                    network_context,
                    RESPONSE_LABEL,
                    OUTBOUND_LABEL,
                    FAILED_LABEL,
                )
                .inc();
                return Err(err);
            },
        };
        let res_len = response.raw_response.len() as u64;
        // 将 RPC response 发回远端 peer。
        trace!(
            NetworkSchema::new(network_context).remote_peer(&self.remote_peer_id),
            "{} Sending rpc response to peer {} for request_id {}",
            network_context,
            self.remote_peer_id.short_str(),
            response.request_id,
        );
        let message = NetworkMessage::RpcResponse(response);
        write_reqs_tx.push((), message)?;
        // 成功入队后再更新出站 response 指标。
        self.update_outbound_rpc_response_metrics(protocol_id, res_len);

        Ok(())
    }

    /// 更新出站 RPC response 的消息数、字节数和应用层出站流量指标。
    fn update_outbound_rpc_response_metrics(&self, protocol_id: ProtocolId, data_len: u64) {
        counters::rpc_messages(
            &self.network_context,
            RESPONSE_LABEL,
            OUTBOUND_LABEL,
            SENT_LABEL,
        )
        .inc();
        counters::rpc_bytes(
            &self.network_context,
            RESPONSE_LABEL,
            OUTBOUND_LABEL,
            SENT_LABEL,
        )
        .inc_by(data_len);
        // 同步更新通用网络应用流量指标。
        network_application_outbound_traffic(self.network_context, protocol_id, data_len);
    }
}

/// 处理应用层发起的出站 RPC 请求。
///
/// 每个 Peer actor 拥有一个 OutboundRpcs，用于分配 request id、等待远端响应并限制并发量。
pub struct OutboundRpcs {
    /// 当前 Peer actor 所属的网络实例。
    network_context: NetworkContext,
    /// 可 mock 的时间服务，用于出站 RPC 超时。
    time_service: TimeService,
    /// 当前连接的远端 peer id，主要用于日志。
    remote_peer_id: PeerId,
    /// 为该连接上的出站 RPC 生成本地 request id。
    request_id_gen: U32IdGenerator,
    /// 出站 RPC completion queue，任务完成时会返回 request id 和成功/失败结果。
    outbound_rpc_tasks:
        FuturesUnordered<BoxFuture<'static, (RequestId, Result<(f64, u64), RpcError>)>>,
    /// request id 到远端响应通知通道的映射，收到 RpcResponse 时用它唤醒对应任务。
    pending_outbound_rpcs: HashMap<RequestId, (ProtocolId, oneshot::Sender<RpcResponse>)>,
    /// 单个远端 peer 允许的最大并发出站 RPC 数量。
    max_concurrent_outbound_rpcs: u32,
}

impl OutboundRpcs {
    pub fn new(
        network_context: NetworkContext,
        time_service: TimeService,
        remote_peer_id: PeerId,
        max_concurrent_outbound_rpcs: u32,
    ) -> Self {
        Self {
            network_context,
            time_service,
            remote_peer_id,
            request_id_gen: U32IdGenerator::new(),
            outbound_rpc_tasks: FuturesUnordered::new(),
            pending_outbound_rpcs: HashMap::new(),
            max_concurrent_outbound_rpcs,
        }
    }

    /// 处理上层应用发起的新出站 RPC。
    pub fn handle_outbound_request(
        &mut self,
        request: OutboundRpcRequest,
        write_reqs_tx: &mut aptos_channel::Sender<(), NetworkMessage>,
    ) -> Result<(), RpcError> {
        let network_context = &self.network_context;
        let peer_id = &self.remote_peer_id;
        // 拆出请求上下文，后续 request_id 和 pending map 只绑定这一次调用。
        let OutboundRpcRequest {
            protocol_id,
            data: request_data,
            timeout,
            res_tx: mut application_response_tx,
        } = request;
        let req_len = request_data.len() as u64;
        // 上层已经取消等待时直接丢弃，不再占用 writer 队列和 pending map。
        if application_response_tx.is_canceled() {
            counters::rpc_messages(
                network_context,
                REQUEST_LABEL,
                OUTBOUND_LABEL,
                CANCELED_LABEL,
            )
            .inc();
            return Err(RpcError::UnexpectedResponseChannelCancel);
        }
        // completion queue 达到容量时拒绝新出站请求。
        if self.outbound_rpc_tasks.len() == self.max_concurrent_outbound_rpcs as usize {
            counters::rpc_messages(
                network_context,
                REQUEST_LABEL,
                OUTBOUND_LABEL,
                DECLINED_LABEL,
            )
            .inc();
            // 通知应用层该请求因并发上限被拒绝。
            let err = Err(RpcError::TooManyPending(self.max_concurrent_outbound_rpcs));
            let _ = application_response_tx.send(err);
            return Err(RpcError::TooManyPending(self.max_concurrent_outbound_rpcs));
        }

        let request_id = self.request_id_gen.next();

        trace!(
            NetworkSchema::new(network_context).remote_peer(peer_id),
            "{} Sending outbound rpc request with request_id {} and protocol_id {} to {}",
            network_context,
            request_id,
            protocol_id,
            peer_id.short_str(),
        );
        let timer =
            counters::outbound_rpc_request_latency(network_context, protocol_id).start_timer();
        let message = NetworkMessage::RpcRequest(RpcRequest {
            protocol_id,
            request_id,
            priority: Priority::default(),
            raw_request: Vec::from(request_data.as_ref()),
        });

        // 先进入 per-peer writer 队列，才登记 pending response。若 writer 队列已关闭或背压拒绝，
        // 该 RPC 不会占用 `pending_outbound_rpcs`，调用方会通过返回错误观察到失败。
        write_reqs_tx.push((), message)?;
        self.update_outbound_rpc_request_metrics(protocol_id, req_len);
        let (response_tx, response_rx) = oneshot::channel::<RpcResponse>();
        self.pending_outbound_rpcs
            .insert(request_id, (protocol_id, response_tx));

        // response_rx 由入站 RpcResponse 消费；application_response_tx 是调用方等待的 oneshot。
        // 两者任一侧被 drop 都会取消本次 RPC 的后续交接，完成任务会清理 pending map。
        let wait_for_response = self
            .time_service
            .timeout(timeout, response_rx)
            .map(|result| match result {
                Ok(Ok(response)) => Ok(Bytes::from(response.raw_response)),
                Ok(Err(oneshot::Canceled)) => Err(RpcError::UnexpectedResponseChannelCancel),
                Err(timeout::Elapsed) => Err(RpcError::TimedOut),
            });
        let notify_application = async move {
            let mut cancellation = application_response_tx.cancellation().fuse();
            tokio::pin!(wait_for_response);

            futures::select! {
                maybe_response = wait_for_response => {
                    // TODO(philiphayes): 整理 RpcError 分层；这里实际需要区分本地超时、远端拒绝和通道关闭。
                    let result_copy = match &maybe_response {
                        Ok(response) => Ok(response.len() as u64),
                        Err(err) => Err(RpcError::Error(anyhow!(err.to_string()))),
                    };
                    application_response_tx.send(maybe_response).map_err(|_| RpcError::UnexpectedResponseChannelCancel)?;
                    result_copy
                }
                _ = cancellation => Err(RpcError::UnexpectedResponseChannelCancel),
            }
        };

        let outbound_rpc_task = async move {
            // 始终返回 request_id，完成处理时用于清理 pending_outbound_rpcs。
            match notify_application.await {
                Ok(response_len) => {
                    let latency = timer.stop_and_record();
                    (request_id, Ok((latency, response_len)))
                },
                Err(err) => {
                    // 失败、取消或超时时不记录成功 latency。
                    timer.stop_and_discard();
                    (request_id, Err(err))
                },
            }
        };

        self.outbound_rpc_tasks.push(outbound_rpc_task.boxed());
        Ok(())
    }

    /// 更新出站 RPC request 的消息数、字节数和应用层出站流量指标。
    fn update_outbound_rpc_request_metrics(&mut self, protocol_id: ProtocolId, data_len: u64) {
        counters::rpc_messages(
            &self.network_context,
            REQUEST_LABEL,
            OUTBOUND_LABEL,
            SENT_LABEL,
        )
        .inc();
        counters::rpc_bytes(
            &self.network_context,
            REQUEST_LABEL,
            OUTBOUND_LABEL,
            SENT_LABEL,
        )
        .inc_by(data_len);
        // 同步更新通用网络应用流量指标。
        network_application_outbound_traffic(self.network_context, protocol_id, data_len);
    }

    /// 供 Peer actor 驱动 pending 出站 RPC 任务；返回 FusedFuture 以兼容 futures::select!。
    pub fn next_completed_request(
        &mut self,
    ) -> impl FusedFuture<Output = (RequestId, Result<(f64, u64), RpcError>)> + '_ {
        self.outbound_rpc_tasks.select_next_some()
    }

    /// 处理出站 RPC completion queue 中已经完成的任务，并清理状态、更新指标。
    pub fn handle_completed_request(
        &mut self,
        request_id: RequestId,
        result: Result<(f64, u64), RpcError>,
    ) {
        // 超时或取消时 request_id 仍可能在 map 中；正常收到响应时已在 handle_inbound_response 中移除。
        let _ = self.pending_outbound_rpcs.remove(&request_id);

        let network_context = &self.network_context;
        let peer_id = &self.remote_peer_id;

        match result {
            Ok((latency, request_len)) => {
                counters::rpc_messages(
                    network_context,
                    RESPONSE_LABEL,
                    INBOUND_LABEL,
                    RECEIVED_LABEL,
                )
                .inc();
                counters::rpc_bytes(
                    network_context,
                    RESPONSE_LABEL,
                    INBOUND_LABEL,
                    RECEIVED_LABEL,
                )
                .inc_by(request_len);

                trace!(
                    NetworkSchema::new(network_context).remote_peer(peer_id),
                    "{} Received response for request_id {} from peer {} \
                     with {:.6} seconds of latency",
                    network_context,
                    request_id,
                    peer_id.short_str(),
                    latency,
                );
            },
            Err(error) => {
                if let RpcError::UnexpectedResponseChannelCancel = error {
                    // 应用层主动 drop 响应通道很常见，例如 state sync subscription 超时。
                    counters::rpc_messages(
                        network_context,
                        REQUEST_LABEL,
                        OUTBOUND_LABEL,
                        CANCELED_LABEL,
                    )
                    .inc();
                } else {
                    counters::rpc_messages(
                        network_context,
                        REQUEST_LABEL,
                        OUTBOUND_LABEL,
                        FAILED_LABEL,
                    )
                    .inc();
                    sample!(
                        SampleRate::Duration(Duration::from_secs(10)),
                        warn!(
                            NetworkSchema::new(network_context).remote_peer(peer_id),
                            "[sampled] {} Error making outbound RPC request to {} (request_id {}). Error: {}",
                            network_context,
                            peer_id.short_str(),
                            request_id,
                            error
                        )
                    );
                }
            },
        }
    }

    pub fn handle_inbound_response(&mut self, response: RpcResponse) {
        let network_context = &self.network_context;
        let peer_id = &self.remote_peer_id;
        let request_id = response.request_id;

        // 只有仍在 pending map 中的 request_id 才能完成 RPC。若本地已经超时、调用方已取消、
        // 或远端发送了未知 request_id，下面的 send 会失败或找不到项，最终只更新取消指标。
        let is_canceled = if let Some((protocol_id, response_tx)) =
            self.pending_outbound_rpcs.remove(&request_id)
        {
            self.update_inbound_rpc_response_metrics(
                protocol_id,
                response.raw_response.len() as u64,
            );
            response_tx.send(response).is_err()
        } else {
            true
        };

        if is_canceled {
            trace!(
                NetworkSchema::new(network_context).remote_peer(peer_id),
                request_id = request_id,
                "{} Received response for expired request_id {} from {}. Discarding.",
                network_context,
                request_id,
                peer_id.short_str(),
            );
            counters::rpc_messages(
                network_context,
                RESPONSE_LABEL,
                INBOUND_LABEL,
                EXPIRED_LABEL,
            )
            .inc();
        } else {
            trace!(
                NetworkSchema::new(network_context).remote_peer(peer_id),
                request_id = request_id,
                "{} Notified pending outbound rpc task of inbound response for request_id {} from {}",
                network_context,
                request_id,
                peer_id.short_str(),
            );
        }
    }

    /// 更新入站 RPC response 的消息数、字节数和应用层入站流量指标。
    fn update_inbound_rpc_response_metrics(&self, protocol_id: ProtocolId, data_len: u64) {
        counters::rpc_messages(
            &self.network_context,
            RESPONSE_LABEL,
            INBOUND_LABEL,
            RECEIVED_LABEL,
        )
        .inc();
        counters::rpc_bytes(
            &self.network_context,
            RESPONSE_LABEL,
            INBOUND_LABEL,
            RECEIVED_LABEL,
        )
        .inc_by(data_len);
        // 同步更新通用网络应用流量指标。
        network_application_inbound_traffic(self.network_context, protocol_id, data_len);
    }
}
