// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! PeerManager 是网络栈的连接所有权中心。transport task 负责监听/拨号并上报
//! `TransportNotification`，主循环维护 peer 到 sender 的映射、连接元数据、rate limiter 和
//! 发给应用层的连接通知。
//! `PeerManagerRequestSender` 可以被应用 clone，但 clone 只共享请求队列入口，不延长某条
//! 套接字的生命周期；真正的连接存活由 Peer task 和 sender map 决定。shutdown 时请求队列、
//! transport 任务和 per-peer writer 依次结束，drop 边界通过 channel 关闭向调用方显式暴露。

use crate::{
    constants,
    counters::{self},
    logging::*,
    peer::{rate_limiter::InboundMessageRateLimiter, DisconnectReason, Peer, PeerRequest},
    transport::{
        Connection, ConnectionId, ConnectionMetadata, TSocket as TransportTSocket,
        TRANSPORT_TIMEOUT,
    },
    ProtocolId,
};
use aptos_channels::{self, aptos_channel, message_queues::QueueStyle};
use aptos_config::{
    config::{AccessControlPolicy, RateLimitConfig},
    network_id::{NetworkContext, PeerNetworkId},
};
use aptos_logger::prelude::*;
use aptos_netcore::transport::{ConnectionOrigin, Transport};
use aptos_short_hex_str::AsShortHexStr;
use aptos_time_service::{TimeService, TimeServiceTrait};
use aptos_types::{network_address::NetworkAddress, PeerId};
use futures::{
    channel::oneshot,
    io::{AsyncRead, AsyncWrite, AsyncWriteExt},
    sink::SinkExt,
    stream::StreamExt,
};
use rand::{rngs::OsRng, seq::SliceRandom};
use std::{
    collections::{hash_map::Entry, HashMap},
    marker::PhantomData,
    sync::Arc,
    time::Duration,
};
use tokio::runtime::Handle;

pub mod builder;
pub mod conn_notifs_channel;
mod error;
mod senders;
#[cfg(test)]
mod tests;
mod transport;
mod types;

pub use self::error::PeerManagerError;
use crate::{
    application::{error::Error, storage::PeersAndMetadata},
    peer_manager::transport::{TransportHandler, TransportRequest},
    protocols::network::{ReceivedMessage, SerializedRequest},
};
use aptos_config::config::PeerRole;
use aptos_types::account_address::AccountAddress;
pub use senders::*;
pub use types::*;

/// 负责处理并维护与其他 peers 的连接。
///
/// PeerManager 拥有 active peer map 和 per-peer request sender；TransportHandler 只负责
/// 产生连接事件，单个 Peer actor 负责该连接上的读写循环。
pub struct PeerManager<TTransport, TSocket>
where
    TTransport: Transport,
    TSocket: AsyncRead + AsyncWrite,
{
    network_context: NetworkContext,
    /// tokio executor 句柄，用于启动 transport、peer 和连接关闭任务。
    executor: Handle,
    /// 时间服务句柄，便于测试中 mock 超时和计时。
    time_service: TimeService,
    /// 用于监听入站连接的地址。
    listen_addr: NetworkAddress,
    /// 监听 `listen_addr` 的 connection listener。
    transport_handler: Option<TransportHandler<TTransport, TSocket>>,
    /// PeerId 到对应连接 metadata 和 Peer request sender 的映射。
    active_peers: HashMap<
        PeerId,
        (
            ConnectionMetadata,
            aptos_channel::Sender<ProtocolId, PeerRequest>,
        ),
    >,
    /// 可信 peers 和连接 metadata 的共享存储。
    peers_and_metadata: Arc<PeersAndMetadata>,
    /// 接收其他 actor 发来的 outbound request。
    requests_rx: aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
    /// RPC 和 DirectSend 协议的上游 handler；按 `(PeerId, ProtocolId)` 公平投递。
    upstream_handlers:
        Arc<HashMap<ProtocolId, aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>>>,
    /// 用于广播 NewPeer/LostPeer 通知的 handlers。
    connection_event_handlers: Vec<conn_notifs_channel::Sender>,
    /// 发往 ConnectionHandler actor 的 Dial 请求通道。
    transport_reqs_tx: aptos_channels::Sender<TransportRequest>,
    /// 连接事件发送端。
    transport_notifs_tx: aptos_channels::Sender<TransportNotification<TSocket>>,
    /// 连接请求接收端。
    connection_reqs_rx: aptos_channel::Receiver<PeerId, ConnectionRequest>,
    /// 连接事件接收端。
    transport_notifs_rx: aptos_channels::Receiver<TransportNotification<TSocket>>,
    /// 尚未完成的 disconnect 请求，按 connection id 等待 transport 断连通知。
    outstanding_disconnect_requests:
        HashMap<ConnectionId, oneshot::Sender<Result<(), PeerManagerError>>>,
    /// 固定该 PeerManager 实例对应的 transport 类型。
    phantom_transport: PhantomData<TTransport>,
    /// actor 间通道大小。
    channel_size: usize,
    /// 最大网络 frame size。
    max_frame_size: usize,
    /// 最大网络 message size。
    max_message_size: usize,
    /// 入站连接数量限制，独立于 outbound connections。
    inbound_connection_limit: usize,
    /// peer 连接访问控制策略。
    access_control_policy: Option<Arc<AccessControlPolicy>>,
    /// 可通过驱逐低优先级连接绕过入站连接限制的优先 peers。
    priority_inbound_peers: Vec<PeerId>,
    /// 每个 peer 入站网络流量的 rate limiting 配置。
    inbound_rate_limit_config: Option<RateLimitConfig>,
}

impl<TTransport, TSocket> PeerManager<TTransport, TSocket>
where
    TTransport: Transport<Output = Connection<TSocket>> + Send + 'static,
    TSocket: TransportTSocket,
{
    /// 构造新的 PeerManager actor。
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        executor: Handle,
        time_service: TimeService,
        transport: TTransport,
        network_context: NetworkContext,
        listen_addr: NetworkAddress,
        peers_and_metadata: Arc<PeersAndMetadata>,
        requests_rx: aptos_channel::Receiver<(PeerId, ProtocolId), PeerManagerRequest>,
        connection_reqs_rx: aptos_channel::Receiver<PeerId, ConnectionRequest>,
        upstream_handlers: HashMap<
            ProtocolId,
            aptos_channel::Sender<(PeerId, ProtocolId), ReceivedMessage>,
        >,
        connection_event_handlers: Vec<conn_notifs_channel::Sender>,
        channel_size: usize,
        max_frame_size: usize,
        max_message_size: usize,
        inbound_connection_limit: usize,
        access_control_policy: Option<Arc<AccessControlPolicy>>,
        priority_inbound_peers: Vec<PeerId>,
        inbound_rate_limit_config: Option<RateLimitConfig>,
    ) -> Self {
        let (transport_notifs_tx, transport_notifs_rx) = aptos_channels::new(
            channel_size,
            &counters::PENDING_CONNECTION_HANDLER_NOTIFICATIONS,
        );
        let (transport_reqs_tx, transport_reqs_rx) =
            aptos_channels::new(channel_size, &counters::PENDING_PEER_MANAGER_DIAL_REQUESTS);
        // TODO: 现在 socket 只能在 tokio runtime 内监听，这里需要继续整理 runtime 边界。
        let transport_notifs_tx_clone = transport_notifs_tx.clone();
        let _guard = executor.enter();
        let (transport_handler, listen_addr) = TransportHandler::new(
            network_context,
            time_service.clone(),
            transport,
            listen_addr,
            transport_reqs_rx,
            transport_notifs_tx_clone,
        );

        Self {
            network_context,
            executor,
            time_service,
            listen_addr,
            transport_handler: Some(transport_handler),
            active_peers: HashMap::new(),
            peers_and_metadata,
            requests_rx,
            connection_reqs_rx,
            transport_reqs_tx,
            transport_notifs_tx,
            transport_notifs_rx,
            outstanding_disconnect_requests: HashMap::new(),
            phantom_transport: PhantomData,
            upstream_handlers: Arc::new(upstream_handlers),
            connection_event_handlers,
            channel_size,
            max_frame_size,
            max_message_size,
            inbound_connection_limit,
            access_control_policy,
            priority_inbound_peers,
            inbound_rate_limit_config,
        }
    }

    pub fn update_connected_peers_metrics(&self) {
        let total = self.active_peers.len();
        let inbound = self
            .active_peers
            .iter()
            .filter(|(_, (metadata, _))| metadata.origin == ConnectionOrigin::Inbound)
            .count();
        let outbound = total.saturating_sub(inbound);

        counters::connections(&self.network_context, ConnectionOrigin::Inbound).set(inbound as i64);
        counters::connections(&self.network_context, ConnectionOrigin::Outbound)
            .set(outbound as i64);
    }

    fn sample_connected_peers(&self) {
        // 每分钟最多采样一次最终状态，并保持 peers 排序稳定，降低日志噪声。
        sample!(SampleRate::Duration(Duration::from_secs(60)), {
            let peers: Vec<_> = self
                .active_peers
                .values()
                .map(|(connection, _)| {
                    (
                        connection.remote_peer_id,
                        connection.addr.clone(),
                        connection.origin,
                    )
                })
                .collect();
            info!(
                NetworkSchema::new(&self.network_context),
                peers = ?peers,
                "Current connected peers"
            )
        });
    }

    /// 返回当前监听入站连接的 `NetworkAddress`。
    pub fn listen_addr(&self) -> &NetworkAddress {
        &self.listen_addr
    }

    /// 根据 allow/block list 判断 peer 连接是否允许。
    ///
    /// 允许时返回 Ok；拒绝时返回可写入日志的原因字符串。
    fn check_peer_access_lists(&self, peer_id: &PeerId) -> Result<(), String> {
        // 根据访问控制策略检查 peer 是否允许连接。
        if let Some(access_control_policy) = &self.access_control_policy {
            if !access_control_policy.is_peer_allowed(peer_id) {
                // 根据策略类型构造不同错误说明。
                let error = match access_control_policy.as_ref() {
                    AccessControlPolicy::AllowList(_) => {
                        format!(
                            "Peer {} is not in the network allow list!",
                            peer_id.short_str()
                        )
                    },
                    AccessControlPolicy::BlockList(_) => {
                        format!("Peer {} is in the network block list!", peer_id.short_str())
                    },
                };
                return Err(error);
            }
        }
        // 默认允许所有 peers。
        Ok(())
    }

    /// 判断 peer 是否在 priority inbound peer 集合中。
    fn is_priority_inbound_peer(&self, peer_id: &PeerId) -> bool {
        self.priority_inbound_peers.contains(peer_id)
    }

    /// 尝试寻找可驱逐 peer，为 priority peer 腾出入站连接名额。
    ///
    /// 返回可驱逐 peer id；如果没有合适候选则返回 None。
    fn try_evict_peer_for_priority(&self) -> Option<PeerId> {
        // 可驱逐候选必须是 inbound、unknown role 且非 priority peer。
        let evictable_peers: Vec<PeerId> = self
            .active_peers
            .iter()
            .filter(|(peer_id, (metadata, _))| {
                metadata.origin == ConnectionOrigin::Inbound
                    && metadata.role == PeerRole::Unknown
                    && !self.is_priority_inbound_peer(peer_id)
            })
            .map(|(peer_id, _)| *peer_id)
            .collect();
        // 从候选中随机选一个，避免总是驱逐同一 peer。
        evictable_peers.choose(&mut OsRng).copied()
    }

    /// 按 peer id 执行断连的内部统一实现。
    ///
    /// 显式 disconnect 请求和 priority eviction 都复用该路径；`resp_tx` 存在时会在收到
    /// transport 断连通知后回复调用方。
    fn disconnect_peer_internal(
        &mut self,
        peer_id: PeerId,
        disconnect_reason: DisconnectReason,
        resp_tx: Option<oneshot::Sender<Result<(), PeerManagerError>>>,
    ) {
        // 更新 connection disconnect 指标。
        counters::update_network_connection_operation_metrics(
            &self.network_context,
            counters::DISCONNECT_LABEL.into(),
            disconnect_reason.get_label(),
        );
        // 向 peer 发送关闭信号并 drop peer request sender。
        if let Some((conn_metadata, sender)) = self.active_peers.remove(&peer_id) {
            let connection_id = conn_metadata.connection_id;
            self.remove_peer_from_metadata(conn_metadata.remote_peer_id, connection_id);
            // drop sender 会触发对应 Peer actor 的 disconnect 流程。
            drop(sender);
            // 如果调用方需要等待结果，则记录 outstanding disconnect request。
            if let Some(resp_tx) = resp_tx {
                self.outstanding_disconnect_requests
                    .insert(connection_id, resp_tx);
            }
            // 更新连接数指标。
            self.update_connected_peers_metrics();
        } else {
            info!(
                NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                "{} Connection with peer: {} was already closed",
                self.network_context,
                peer_id.short_str(),
            );
            // 如果调用方等待结果，立即返回 NotConnected。
            if let Some(resp_tx) = resp_tx {
                if let Err(err) = resp_tx.send(Err(PeerManagerError::NotConnected(peer_id))) {
                    info!(
                        NetworkSchema::new(&self.network_context),
                        error = ?err,
                        "{} Failed to notify that connection was already closed for peer {}: {:?}",
                        self.network_context,
                        peer_id,
                        err
                    );
                }
            }
        }
    }

    /// 为 priority eviction 按 peer id 断开连接。
    fn disconnect_peer_for_priority_connection(&mut self, peer_id: PeerId) {
        // 内部驱逐不需要等待断连响应。
        self.disconnect_peer_internal(peer_id, DisconnectReason::RequestedByPeerManager, None);

        info!(
            NetworkSchema::new(&self.network_context),
            peer_id = peer_id,
            "Disconnected peer for priority eviction"
        );
        // 更新 priority eviction 指标。
        counters::update_priority_peer_evictions(&self.network_context);
    }

    /// 启动监听并运行 PeerManager 主循环。
    pub async fn start(mut self) {
        // 启动入站连接监听。
        info!(
            NetworkSchema::new(&self.network_context),
            "Start listening for incoming connections on {}", self.listen_addr
        );
        self.start_connection_listener();
        loop {
            ::futures::select! {
                connection_event = self.transport_notifs_rx.select_next_some() => {
                    self.handle_connection_event(connection_event);
                }
                connection_request = self.connection_reqs_rx.select_next_some() => {
                    self.handle_outbound_connection_request(connection_request).await;
                }
                request = self.requests_rx.select_next_some() => {
                    self.handle_outbound_request(request).await;
                }
                complete => {
                    // 所有输入 stream 都结束时 PeerManager 才退出；正常节点生命周期中通常由 runtime
                    // shutdown 或 sender 全部 drop 触发。
                    break;
                }
            }
        }

        warn!(
            NetworkSchema::new(&self.network_context),
            "PeerManager actor terminated"
        );
    }

    fn handle_connection_event(&mut self, event: TransportNotification<TSocket>) {
        trace!(
            NetworkSchema::new(&self.network_context),
            transport_notification = format!("{:?}", event),
            "{} TransportNotification::{:?}",
            self.network_context,
            event
        );
        self.sample_connected_peers();
        match event {
            TransportNotification::NewConnection(conn) => {
                self.handle_new_connection_event(conn);
            },
            TransportNotification::Disconnected(lost_conn_metadata, reason) => {
                // 保留历史排查背景：
                // https://github.com/aptos-labs/aptos-core/issues/3128#issuecomment-605351504 讨论了
                // 断连日志采样和可观测性。这里先记录断连，再按 connection id 清理 active map。
                info!(
                    NetworkSchema::new(&self.network_context)
                        .connection_metadata_with_address(&lost_conn_metadata),
                    disconnection_reason = reason,
                    "{} Connection {} closed due to {}",
                    self.network_context,
                    lost_conn_metadata,
                    reason
                );
                let peer_id = lost_conn_metadata.remote_peer_id;
                if let Entry::Occupied(entry) = self.active_peers.entry(peer_id) {
                    let (conn_metadata, _) = entry.get();
                    let connection_id = conn_metadata.connection_id;
                    if connection_id == lost_conn_metadata.connection_id {
                        entry.remove();
                        self.remove_peer_from_metadata(peer_id, connection_id);
                    }
                }
                self.update_connected_peers_metrics();
                if let Some(oneshot_tx) = self
                    .outstanding_disconnect_requests
                    .remove(&lost_conn_metadata.connection_id)
                {
                    // 主动断连请求在这里完成 handover。若请求方已超时或 drop，send 失败只记录日志；
                    // 连接和 metadata 清理已经在上面完成。
                    if let Err(send_err) = oneshot_tx.send(Ok(())) {
                        info!(
                            NetworkSchema::new(&self.network_context),
                            error = ?send_err,
                            "{} Failed to notify upstream client of closed connection for peer {}: {:?}",
                            self.network_context,
                            peer_id,
                            send_err
                        );
                    }
                }
                // 如果该 peer 已无任何 active connection，则通知上游；该通知可能冗余，但不影响正确性。
                if !self.active_peers.contains_key(&peer_id) {
                    let notif = ConnectionNotification::LostPeer(
                        lost_conn_metadata,
                        self.network_context.network_id(),
                    );
                    self.send_conn_notification(peer_id, notif);
                }
            },
        }
    }

    /// 处理新连接事件。
    fn handle_new_connection_event(&mut self, conn: Connection<TSocket>) {
        // 获取 trusted peers，用于入站连接限制和 peer role 判断。
        let trusted_peers = match self
            .peers_and_metadata
            .get_trusted_peers(&self.network_context.network_id())
        {
            Ok(trusted_peers) => trusted_peers,
            Err(error) => {
                error!(
                    NetworkSchema::new(&self.network_context)
                        .connection_metadata_with_address(&conn.metadata),
                    "Failed to get trusted peers for network context: {:?}, error: {:?}",
                    self.network_context,
                    error
                );
                return;
            },
        };
        // 检查 allow/block list。
        if let Err(error) = self.check_peer_access_lists(&conn.metadata.remote_peer_id) {
            warn!(
                NetworkSchema::new(&self.network_context)
                    .connection_metadata_with_address(&conn.metadata),
                "{} Connection rejected by allow/block list: {}", self.network_context, error
            );
            counters::connections_rejected(&self.network_context, conn.metadata.origin).inc();
            self.disconnect(conn);
            return;
        }
        if conn.metadata.origin == ConnectionOrigin::Inbound {
            if conn.metadata.role == PeerRole::Unknown {
                // TODO: 将该状态维护在更便宜的位置，避免 DDoS 场景下反复付出查找成本。
                let unknown_inbound_conns = self
                    .active_peers
                    .iter()
                    .filter(|(peer_id, (metadata, _))| {
                        metadata.origin == ConnectionOrigin::Inbound
                            && trusted_peers
                                .get(peer_id)
                                .is_none_or(|peer| peer.role == PeerRole::Unknown)
                    })
                    .count();
                // 只拒绝过量的 unknown inbound connections。outbound connections 已由
                // ConnectivityManager 控制；已有连接还需要经过 simultaneous dial tie-breaking。
                if !self
                    .active_peers
                    .contains_key(&conn.metadata.remote_peer_id)
                    && unknown_inbound_conns + 1 > self.inbound_connection_limit
                {
                    // priority peer 可以尝试驱逐非 priority unknown peer。
                    if self.is_priority_inbound_peer(&conn.metadata.remote_peer_id) {
                        // 尝试驱逐一个非 priority unknown peer。
                        if let Some(peer_id_to_evict) = self.try_evict_peer_for_priority() {
                            info!(
                                NetworkSchema::new(&self.network_context)
                                    .connection_metadata_with_address(&conn.metadata),
                                "{} Evicting peer: {}, to make room for priority peer: {}!",
                                self.network_context,
                                peer_id_to_evict.short_str(),
                                conn.metadata.remote_peer_id.short_str(),
                            );
                            // 执行驱逐断连。
                            self.disconnect_peer_for_priority_connection(peer_id_to_evict);
                        } else {
                            // 所有槽位都被其他 priority peers 占用，不能再接纳。
                            warn!(
                                NetworkSchema::new(&self.network_context)
                                    .connection_metadata_with_address(&conn.metadata),
                                "{} Cannot accept priority peer: {}. All slots occupied by priority peers!",
                                self.network_context,
                                conn.metadata.remote_peer_id.short_str()
                            );
                            counters::connections_rejected(
                                &self.network_context,
                                conn.metadata.origin,
                            )
                            .inc();
                            self.disconnect(conn);
                            return;
                        }
                    } else {
                        // 非 priority peer 超过入站限制时直接拒绝。
                        info!(
                            NetworkSchema::new(&self.network_context)
                                .connection_metadata_with_address(&conn.metadata),
                            "{} Connection rejected due to connection limit: {}",
                            self.network_context,
                            conn.metadata
                        );
                        counters::connections_rejected(&self.network_context, conn.metadata.origin)
                            .inc();
                        self.disconnect(conn);
                        return;
                    }
                }
            }
        }
        // 接纳新 peer 并更新连接指标。
        info!(
            NetworkSchema::new(&self.network_context)
                .connection_metadata_with_address(&conn.metadata),
            "{} New connection established: {}", self.network_context, conn.metadata
        );
        if let Err(error) = self.add_peer(conn) {
            warn!(
                NetworkSchema::new(&self.network_context),
                "Failed to add peer. Error: {:?}", error
            )
        }
        self.update_connected_peers_metrics();
    }

    fn remove_peer_from_metadata(&mut self, peer_id: AccountAddress, connection_id: ConnectionId) {
        let peer_network_id = PeerNetworkId::new(self.network_context.network_id(), peer_id);
        if let Err(error) = self
            .peers_and_metadata
            .remove_peer_metadata(peer_network_id, connection_id)
        {
            warn!(
                NetworkSchema::new(&self.network_context),
                "Failed to remove peer from peers and metadata. Peer: {:?}, error: {:?}",
                peer_network_id,
                error
            );
        }
    }

    async fn handle_outbound_connection_request(&mut self, request: ConnectionRequest) {
        trace!(
            NetworkSchema::new(&self.network_context),
            peer_manager_request = request,
            "{} PeerManagerRequest::{:?}",
            self.network_context,
            request
        );
        self.sample_connected_peers();
        match request {
            ConnectionRequest::DialPeer(requested_peer_id, addr, response_tx) => {
                // 只拨打当前尚未连接的 peer。
                if let Some((curr_connection, _)) = self.active_peers.get(&requested_peer_id) {
                    let error = PeerManagerError::AlreadyConnected(curr_connection.addr.clone());
                    debug!(
                        NetworkSchema::new(&self.network_context)
                            .connection_metadata_with_address(curr_connection),
                        "{} Already connected to Peer {} with connection {:?}. Not dialing address {}",
                        self.network_context,
                        requested_peer_id.short_str(),
                        curr_connection,
                        addr
                    );
                    if let Err(send_err) = response_tx.send(Err(error)) {
                        info!(
                            NetworkSchema::new(&self.network_context)
                                .remote_peer(&requested_peer_id),
                            "{} Failed to notify that peer is already connected for Peer {}: {:?}",
                            self.network_context,
                            requested_peer_id.short_str(),
                            send_err
                        );
                    }
                } else {
                    // 更新 connection dial 指标。
                    counters::update_network_connection_operation_metrics(
                        &self.network_context,
                        counters::DIAL_LABEL.into(),
                        counters::DIAL_PEER_LABEL.into(),
                    );
                    // 向 transport actor 发送拨号请求。
                    let request = TransportRequest::DialPeer(requested_peer_id, addr, response_tx);
                    self.transport_reqs_tx.send(request).await.unwrap();
                };
            },
            ConnectionRequest::DisconnectPeer(peer_id, disconnect_reason, resp_tx) => {
                self.disconnect_peer_internal(peer_id, disconnect_reason, Some(resp_tx));
            },
        }
    }

    /// 向 peer 发送 outbound RPC 或 DirectSend request。
    async fn handle_outbound_request(&mut self, request: PeerManagerRequest) {
        trace!(
            NetworkSchema::new(&self.network_context),
            peer_manager_request = request,
            "{} PeerManagerRequest::{:?}",
            self.network_context,
            request
        );
        self.sample_connected_peers();
        let (peer_id, protocol_id, peer_request) = match request {
            PeerManagerRequest::SendDirectSend(peer_id, msg) => {
                (peer_id, msg.protocol_id(), PeerRequest::SendDirectSend(msg))
            },
            PeerManagerRequest::SendRpc(peer_id, req) => {
                (peer_id, req.protocol_id(), PeerRequest::SendRpc(req))
            },
        };

        if let Some((conn_metadata, sender)) = self.active_peers.get_mut(&peer_id) {
            if let Err(err) = sender.push(protocol_id, peer_request) {
                info!(
                    NetworkSchema::new(&self.network_context).connection_metadata(conn_metadata),
                    protocol_id = %protocol_id,
                    error = ?err,
                    "{} Failed to forward outbound message to downstream actor. Error: {:?}",
                    self.network_context, err
                );
            }
        } else {
            warn!(
                NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                protocol_id = %protocol_id,
                "{} Can't send message to peer.  Peer {} is currently not connected",
                self.network_context,
                peer_id.short_str()
            );
        }
    }

    fn start_connection_listener(&mut self) {
        let transport_handler = self
            .transport_handler
            .take()
            .expect("Transport handler already taken");
        self.executor.spawn(transport_handler.listen());
    }

    /// 同时拨号时的确定性 tie-breaking。
    ///
    /// 如果两个 peers 同时互拨，需要决定保留哪条连接、丢弃哪条连接。这里通过比较本地
    /// `PeerId` 和远端 `PeerId`，并让较大 `PeerId` 作为 dialer 的连接胜出来保持确定性。
    ///
    /// 返回 true 表示应丢弃已有连接；返回 false 表示应丢弃新连接。
    fn simultaneous_dial_tie_breaking(
        own_peer_id: PeerId,
        remote_peer_id: PeerId,
        existing_origin: ConnectionOrigin,
        new_origin: ConnectionOrigin,
    ) -> bool {
        match (existing_origin, new_origin) {
            // 远端再次拨入时，保留新连接并丢弃旧连接。
            (ConnectionOrigin::Inbound, ConnectionOrigin::Inbound) => true,
            // 正常情况下不会重复主动拨打同一 peer；若发生则丢弃旧连接。
            (ConnectionOrigin::Outbound, ConnectionOrigin::Outbound) => true,
            (ConnectionOrigin::Inbound, ConnectionOrigin::Outbound) => remote_peer_id < own_peer_id,
            (ConnectionOrigin::Outbound, ConnectionOrigin::Inbound) => own_peer_id < remote_peer_id,
        }
    }

    fn disconnect(&mut self, connection: Connection<TSocket>) {
        let network_context = self.network_context;
        let time_service = self.time_service.clone();
        // 关闭并丢弃 connection；失败只影响清理日志，不重新插入 active map。
        let drop_fut = async move {
            let mut connection = connection;
            let peer_id = connection.metadata.remote_peer_id;
            if let Err(e) = time_service
                .timeout(TRANSPORT_TIMEOUT, connection.socket.close())
                .await
            {
                warn!(
                    NetworkSchema::new(&network_context)
                        .remote_peer(&peer_id),
                    error = %e,
                    "{} Closing connection with Peer {} failed with error: {}",
                    network_context,
                    peer_id.short_str(),
                    e
                );
            };
        };
        self.executor.spawn(drop_fut);
    }

    fn add_peer(&mut self, connection: Connection<TSocket>) -> Result<(), Error> {
        let conn_meta = connection.metadata.clone();
        let peer_id = conn_meta.remote_peer_id;
        // 自拨号应在 Noise/transport 层已被拒绝；如果仍到达这里，立即断开。
        if self.network_context.peer_id() == peer_id {
            debug_assert!(false, "Self dials shouldn't happen");
            warn!(
                NetworkSchema::new(&self.network_context)
                    .connection_metadata_with_address(&conn_meta),
                "Received self-dial, disconnecting it"
            );
            self.disconnect(connection);
            return Ok(());
        }

        let mut send_new_peer_notification = true;
        // 检查并处理 simultaneous dialing。
        if let Entry::Occupied(active_entry) = self.active_peers.entry(peer_id) {
            let (curr_conn_metadata, _) = active_entry.get();
            if Self::simultaneous_dial_tie_breaking(
                self.network_context.peer_id(),
                peer_id,
                curr_conn_metadata.origin,
                conn_meta.origin,
            ) {
                let (_, peer_handle) = active_entry.remove();
                // 丢弃旧 sender 会关闭旧 Peer 的请求队列，旧 Peer 在主循环中观察到 None 后走
                // shutdown；新的连接随后接管 active map。
                drop(peer_handle);
                info!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    "{} Closing existing connection with Peer {} to mitigate simultaneous dial",
                    self.network_context,
                    peer_id.short_str()
                );
                send_new_peer_notification = false;
            } else {
                info!(
                    NetworkSchema::new(&self.network_context).remote_peer(&peer_id),
                    "{} Closing incoming connection with Peer {} to mitigate simultaneous dial",
                    self.network_context,
                    peer_id.short_str()
                );
                self.disconnect(connection);
                return Ok(());
            }
        }

        // TODO: 指标中补充远端 peer 标签，方便定位单 peer 断连原因。
        // PeerManager 到单个 Peer 的请求队列使用 FIFO，保留同一连接上的 RPC/DirectSend 顺序。
        // 队列关闭是连接关闭信号，Peer 会在读取到 None 后自行通知断连。
        let (peer_reqs_tx, peer_reqs_rx) = aptos_channel::new(
            QueueStyle::FIFO,
            self.channel_size,
            Some(&counters::PENDING_NETWORK_REQUESTS),
        );
        let inbound_rate_limiter = self.inbound_rate_limit_config.as_ref().and_then(|config| {
            InboundMessageRateLimiter::new(
                config.inbound_messages_per_second,
                config.inbound_bytes_per_second,
                self.time_service.clone(),
            )
        });
        // 为该连接初始化新的 Peer actor。
        let peer = Peer::new(
            self.network_context,
            self.executor.clone(),
            self.time_service.clone(),
            connection,
            self.transport_notifs_tx.clone(),
            peer_reqs_rx,
            self.upstream_handlers.clone(),
            Duration::from_millis(constants::INBOUND_RPC_TIMEOUT_MS),
            constants::MAX_CONCURRENT_INBOUND_RPCS,
            constants::MAX_CONCURRENT_OUTBOUND_RPCS,
            self.max_frame_size,
            self.max_message_size,
            inbound_rate_limiter,
        );
        self.executor.spawn(peer.start());
        // 保存连接 metadata 到 peers_and_metadata 和 active_peers。
        // 先插入 peers_and_metadata 需要 clone，随后把 conn_meta move 进 active_peers，避免额外克隆。
        self.peers_and_metadata.insert_connection_metadata(
            PeerNetworkId::new(self.network_context.network_id(), peer_id),
            conn_meta.clone(),
        )?;
        // 在消费 conn_meta 前先发送 NewPeer 通知。
        if send_new_peer_notification {
            let notif = ConnectionNotification::NewPeer(
                conn_meta.clone(),
                self.network_context.network_id(),
            );
            self.send_conn_notification(peer_id, notif);
        }
        self.active_peers.insert(peer_id, (conn_meta, peer_reqs_tx));

        Ok(())
    }

    /// 向所有 connection event handlers 发送 `ConnectionNotification`，失败时记录 warn。
    fn send_conn_notification(&mut self, peer_id: PeerId, notification: ConnectionNotification) {
        for handler in self.connection_event_handlers.iter_mut() {
            if let Err(e) = handler.push(peer_id, notification.clone()) {
                warn!(
                    NetworkSchema::new(&self.network_context)
                        .remote_peer(&peer_id),
                    error = ?e,
                    connection_notification = notification,
                    "{} Failed to send notification {} to handler for peer: {}. Error: {:?}",
                    self.network_context,
                    notification,
                    peer_id.short_str(),
                    e
                );
            }
        }
    }
}
