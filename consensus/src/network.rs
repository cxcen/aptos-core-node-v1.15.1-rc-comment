// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_storage::tracing::{observe_block, BlockStage},
    counters,
    dag::{
        DAGMessage, DAGNetworkMessage, DAGRpcResult, ProofNotifier, RpcWithFallback,
        TDAGNetworkSender,
    },
    logging::{LogEvent, LogSchema},
    monitor,
    network_interface::{ConsensusMsg, ConsensusNetworkClient, RPC},
    pipeline::commit_reliable_broadcast::CommitMessage,
    quorum_store::types::{Batch, BatchMsg, BatchRequest, BatchResponse},
    rand::{
        rand_gen::network_messages::RandGenMessage,
        secret_sharing::network_messages::SecretShareNetworkMessage,
    },
};
use anyhow::{anyhow, bail, ensure};
use aptos_channels::{self, aptos_channel, message_queues::QueueStyle};
use aptos_config::network_id::NetworkId;
use aptos_consensus_types::{
    block_retrieval::{BlockRetrievalRequest, BlockRetrievalRequestV1, BlockRetrievalResponse},
    common::Author,
    opt_proposal_msg::OptProposalMsg,
    order_vote_msg::OrderVoteMsg,
    pipeline::{commit_decision::CommitDecision, commit_vote::CommitVote},
    proof_of_store::{
        BatchInfo, BatchInfoExt, ProofOfStore, ProofOfStoreMsg, SignedBatchInfo, SignedBatchInfoMsg,
    },
    proposal_msg::ProposalMsg,
    round_timeout::RoundTimeoutMsg,
    sync_info::SyncInfo,
    vote_msg::VoteMsg,
};
use aptos_logger::prelude::*;
use aptos_network::{
    application::interface::{NetworkClient, NetworkServiceEvents},
    protocols::{network::Event, rpc::error::RpcError},
    ProtocolId,
};
use aptos_reliable_broadcast::{RBMessage, RBNetworkSender};
use aptos_types::{
    account_address::AccountAddress, epoch_change::EpochChangeProof,
    ledger_info::LedgerInfoWithSignatures, validator_verifier::ValidatorVerifier,
};
use async_trait::async_trait;
use bytes::Bytes;
use fail::fail_point;
use futures::{
    channel::oneshot,
    stream::{select, select_all},
    SinkExt, Stream, StreamExt,
};
use serde::{de::DeserializeOwned, Serialize};
use std::{
    collections::HashMap,
    mem::{discriminant, Discriminant},
    sync::Arc,
    time::Duration,
};
use tokio::time::timeout;

pub trait TConsensusMsg: Sized + Serialize + DeserializeOwned {
    fn epoch(&self) -> u64;

    fn from_network_message(msg: ConsensusMsg) -> anyhow::Result<Self>;

    fn into_network_message(self) -> ConsensusMsg;
}

#[derive(Debug)]
pub struct RpcResponder {
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

impl RpcResponder {
    pub fn respond<R>(self, response: R) -> anyhow::Result<()>
    where
        R: TConsensusMsg,
    {
        let rpc_response = self
            .protocol
            .to_bytes(&response.into_network_message())
            .map(Bytes::from)
            .map_err(RpcError::Error);

        self.response_sender
            .send(rpc_response)
            .map_err(|_| anyhow::anyhow!("unable to respond to rpc"))
    }
}

/// 注意：
/// 1. 原 [`IncomingBlockRetrievalRequest`](DeprecatedIncomingBlockRetrievalRequest)
///    已重命名为 `DeprecatedIncomingBlockRetrievalRequest`。
/// 2. `DeprecatedIncomingBlockRetrievalRequest` 正在被新的 [`IncomingBlockRetrievalRequest`]
///    替代；新结构的 `req` 字段支持 [`BlockRetrievalRequest`] enum。
///
/// 后续请使用 [`IncomingBlockRetrievalRequest`]。更多细节见 [`BlockRetrievalRequestV1`] 上方说明。
/// TODO @bchocho @hariria: 所有节点升级到使用 enum `BlockRetrievalRequest` 后可移除。
#[derive(Debug)]
pub struct DeprecatedIncomingBlockRetrievalRequest {
    pub req: BlockRetrievalRequestV1,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

/// block retrieval RPC 的内部请求结构；callback 用于携带响应。
#[derive(Debug)]
pub struct IncomingBlockRetrievalRequest {
    pub req: BlockRetrievalRequest,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

#[derive(Debug)]
pub struct IncomingBatchRetrievalRequest {
    pub req: BatchRequest,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

#[derive(Debug)]
pub struct IncomingDAGRequest {
    pub req: DAGNetworkMessage,
    pub sender: Author,
    pub responder: RpcResponder,
}

#[derive(Debug)]
pub struct IncomingCommitRequest {
    pub req: CommitMessage,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

#[derive(Debug)]
pub struct IncomingRandGenRequest {
    pub req: RandGenMessage,
    pub sender: Author,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

#[derive(Debug)]
pub struct IncomingSecretShareRequest {
    pub req: SecretShareNetworkMessage,
    #[allow(unused)]
    pub sender: Author,
    pub protocol: ProtocolId,
    pub response_sender: oneshot::Sender<Result<Bytes, RpcError>>,
}

#[derive(Debug)]
pub enum IncomingRpcRequest {
    /// 注意：为兼容 `IncomingBlockRetrievalRequestV2`，该旧变体会在两个 release 内逐步淘汰。
    /// TODO @bchocho @hariria: 所有节点升级到使用 enum `BlockRetrievalRequest` 后可移除。
    DeprecatedBlockRetrieval(DeprecatedIncomingBlockRetrievalRequest),
    BatchRetrieval(IncomingBatchRetrievalRequest),
    DAGRequest(IncomingDAGRequest),
    CommitRequest(IncomingCommitRequest),
    RandGenRequest(IncomingRandGenRequest),
    BlockRetrieval(IncomingBlockRetrievalRequest),
    SecretShareRequest(IncomingSecretShareRequest),
}

impl IncomingRpcRequest {
    /// TODO @bchocho @hariria: 所有节点升级到使用 enum `BlockRetrievalRequest` 后可移除。
    pub fn epoch(&self) -> Option<u64> {
        match self {
            IncomingRpcRequest::BatchRetrieval(req) => Some(req.req.epoch()),
            IncomingRpcRequest::DAGRequest(req) => Some(req.req.epoch()),
            IncomingRpcRequest::RandGenRequest(req) => Some(req.req.epoch()),
            IncomingRpcRequest::CommitRequest(req) => req.req.epoch(),
            IncomingRpcRequest::DeprecatedBlockRetrieval(_) => None,
            IncomingRpcRequest::BlockRetrieval(_) => None,
            IncomingRpcRequest::SecretShareRequest(req) => Some(req.req.epoch()),
        }
    }
}

/// 将 network proxy 的接收队列集中放在一起的辅助结构。
///
/// `NetworkTask::new` 启动时返回它，epoch manager 再把不同队列交给 consensus、
/// quorum store 和 RPC 处理器。
pub struct NetworkReceivers {
    /// 为每个 `(Author, MessageType)` key 提供缓冲。
    pub consensus_messages: aptos_channel::Receiver<
        (AccountAddress, Discriminant<ConsensusMsg>),
        (AccountAddress, ConsensusMsg),
    >,
    pub quorum_store_messages: aptos_channel::Receiver<
        (AccountAddress, Discriminant<ConsensusMsg>),
        (AccountAddress, ConsensusMsg),
    >,
    pub rpc_rx: aptos_channel::Receiver<
        (AccountAddress, Discriminant<IncomingRpcRequest>),
        (AccountAddress, IncomingRpcRequest),
    >,
}

#[async_trait::async_trait]
pub trait QuorumStoreSender: Send + Clone {
    async fn request_batch(
        &self,
        request: BatchRequest,
        recipient: Author,
        timeout: Duration,
    ) -> anyhow::Result<BatchResponse>;

    async fn send_signed_batch_info_msg(
        &self,
        signed_batch_infos: Vec<SignedBatchInfo<BatchInfo>>,
        recipients: Vec<Author>,
    );

    async fn send_signed_batch_info_msg_v2(
        &self,
        signed_batch_infos: Vec<SignedBatchInfo<BatchInfoExt>>,
        recipients: Vec<Author>,
    );

    async fn broadcast_batch_msg(&mut self, batches: Vec<Batch<BatchInfo>>);

    async fn broadcast_batch_msg_v2(&mut self, batches: Vec<Batch<BatchInfoExt>>);

    async fn broadcast_proof_of_store_msg(&mut self, proof_of_stores: Vec<ProofOfStore<BatchInfo>>);

    async fn broadcast_proof_of_store_msg_v2(
        &mut self,
        proof_of_stores: Vec<ProofOfStore<BatchInfoExt>>,
    );

    async fn send_proof_of_store_msg_to_self(
        &mut self,
        proof_of_stores: Vec<ProofOfStore<BatchInfoExt>>,
    );
}

/// consensus 消息的实际发送端。
///
/// 它封装 direct-send、RPC 和 self-loopback。发送到网络 channel 成功只表示消息已进入
/// 网络层队列，不代表已经送达远端。
#[derive(Clone)]
pub struct NetworkSender {
    author: Author,
    pub(crate) consensus_network_client: ConsensusNetworkClient<NetworkClient<ConsensusMsg>>,
    // self sender/receiver 提供本地 loopback；底层 networking API 不支持直接发给自己。
    self_sender: aptos_channels::UnboundedSender<Event<ConsensusMsg>>,
    validators: Arc<ValidatorVerifier>,
    time_service: aptos_time_service::TimeService,
}

impl NetworkSender {
    pub fn new(
        author: Author,
        consensus_network_client: ConsensusNetworkClient<NetworkClient<ConsensusMsg>>,
        self_sender: aptos_channels::UnboundedSender<Event<ConsensusMsg>>,
        validators: Arc<ValidatorVerifier>,
    ) -> Self {
        NetworkSender {
            author,
            consensus_network_client,
            self_sender,
            validators,
            time_service: aptos_time_service::TimeService::real(),
        }
    }

    /// 从指定 peer 拉取从给定 id 开始向父链回溯的若干 blocks。
    ///
    /// 返回的 future 在收到并验证 `BlockRetrievalResponse` 后完成。
    pub async fn request_block(
        &self,
        retrieval_request: BlockRetrievalRequest,
        from: Author,
        timeout: Duration,
    ) -> anyhow::Result<BlockRetrievalResponse> {
        fail_point!("consensus::send::any", |_| {
            Err(anyhow::anyhow!("Injected error in request_block"))
        });
        fail_point!("consensus::send::block_retrieval", |_| {
            Err(anyhow::anyhow!("Injected error in request_block"))
        });

        ensure!(from != self.author, "Retrieve block from self");
        let msg = ConsensusMsg::BlockRetrievalRequest(Box::new(retrieval_request.clone()));
        counters::CONSENSUS_SENT_MSGS
            .with_label_values(&[msg.name()])
            .inc();
        let response_msg = monitor!("block_retrieval", self.send_rpc(from, msg, timeout).await)?;
        let response = match response_msg {
            ConsensusMsg::BlockRetrievalResponse(resp) => *resp,
            _ => return Err(anyhow!("Invalid response to request")),
        };

        // 按原始 retrieval request 校验响应。
        response
            .verify(retrieval_request, &self.validators)
            .map_err(|e| {
                error!(
                    SecurityEvent::InvalidRetrievedBlock,
                    request_block_response = response,
                    error = ?e,
                );
                e
            })?;

        Ok(response)
    }

    pub async fn send_rpc_to_self(
        &self,
        msg: ConsensusMsg,
        timeout_duration: Duration,
    ) -> anyhow::Result<ConsensusMsg> {
        let (tx, rx) = oneshot::channel();
        let protocol = RPC[0];
        let self_msg = Event::RpcRequest(self.author, msg.clone(), RPC[0], tx);
        self.self_sender.clone().send(self_msg).await?;
        if let Ok(Ok(Ok(bytes))) = timeout(timeout_duration, rx).await {
            let response_msg =
                tokio::task::spawn_blocking(move || protocol.from_bytes(&bytes)).await??;
            Ok(response_msg)
        } else {
            bail!("self rpc failed");
        }
    }

    pub async fn send_rpc(
        &self,
        receiver: Author,
        msg: ConsensusMsg,
        timeout_duration: Duration,
    ) -> anyhow::Result<ConsensusMsg> {
        fail_point!("consensus::send::any", |_| {
            Err(anyhow::anyhow!("Injected error in send_rpc"))
        });
        counters::CONSENSUS_SENT_MSGS
            .with_label_values(&[msg.name()])
            .inc();
        if receiver == self.author() {
            self.send_rpc_to_self(msg, timeout_duration).await
        } else {
            Ok(monitor!(
                "send_rpc",
                self.consensus_network_client
                    .send_rpc(receiver, msg, timeout_duration)
                    .await
            )?)
        }
    }

    /// 尝试向所有 validator 广播消息。
    ///
    /// future 在消息进入网络内部 mpsc channel 后完成，用于提供背压；
    /// 这不表示消息已经发出或送达。
    async fn broadcast(&self, msg: ConsensusMsg) {
        fail_point!("consensus::send::any", |_| ());
        // 发给自己的消息走本地 loopback，不经过网络层。
        let self_msg = Event::Message(self.author, msg.clone());
        let mut self_sender = self.self_sender.clone();
        if let Err(err) = self_sender.send(self_msg).await {
            error!("Error broadcasting to self: {:?}", err);
        }

        #[cfg(feature = "failpoints")]
        {
            let msg_ref = &msg;
            fail_point!("consensus::send::broadcast_self_only", |maybe_msg_name| {
                if let Some(msg_name) = maybe_msg_name {
                    if msg_ref.name() != &msg_name {
                        self.broadcast_without_self(msg_ref.clone());
                    }
                }
            });
        }

        self.broadcast_without_self(msg);
    }

    pub fn broadcast_secret_share(&self, msg: ConsensusMsg) {
        fail_point!("consensus::send::broadcast_secret_share", |_| ());
        self.broadcast_without_self(msg);
    }

    pub fn broadcast_without_self(&self, msg: ConsensusMsg) {
        fail_point!("consensus::send::any", |_| ());

        let self_author = self.author;
        let mut other_validators: Vec<_> = self
            .validators
            .get_ordered_account_addresses_iter()
            .filter(|author| author != &self_author)
            .collect();
        self.sort_peers_by_latency(&mut other_validators);

        counters::CONSENSUS_SENT_MSGS
            .with_label_values(&[msg.name()])
            .inc_by(other_validators.len() as u64);
        // 通过 direct-send 广播给其他 validators。
        if let Err(err) = self
            .consensus_network_client
            .send_to_many(other_validators, msg)
        {
            warn!(error = ?err, "Error broadcasting message");
        }
    }

    /// 尝试向指定 recipients 发送消息。
    async fn send(&self, msg: ConsensusMsg, recipients: Vec<Author>) {
        fail_point!("consensus::send::any", |_| ());
        let network_sender = self.consensus_network_client.clone();
        let mut self_sender = self.self_sender.clone();
        for peer in recipients {
            if self.author == peer {
                let self_msg = Event::Message(self.author, msg.clone());
                if let Err(err) = self_sender.send(self_msg).await {
                    warn!(error = ?err, "Error delivering a self msg");
                }
                continue;
            }
            counters::CONSENSUS_SENT_MSGS
                .with_label_values(&[msg.name()])
                .inc();
            if let Err(e) = network_sender.send_to(peer, msg.clone()) {
                warn!(
                    remote_peer = peer,
                    error = ?e, "Failed to send a msg {:?} to peer", msg
                );
            }
        }
    }

    pub async fn broadcast_proposal(&self, proposal_msg: ProposalMsg) {
        fail_point!("consensus::send::broadcast_proposal", |_| ());
        let msg = ConsensusMsg::ProposalMsg(Box::new(proposal_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_opt_proposal(&self, proposal_msg: OptProposalMsg) {
        fail_point!("consensus::send::broadcast_opt_proposal", |_| ());
        let msg = ConsensusMsg::OptProposalMsg(Box::new(proposal_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_sync_info(&self, sync_info_msg: SyncInfo) {
        fail_point!("consensus::send::broadcast_sync_info", |_| ());
        let msg = ConsensusMsg::SyncInfo(Box::new(sync_info_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_timeout_vote(&self, timeout_vote_msg: VoteMsg) {
        fail_point!("consensus::send::broadcast_timeout_vote", |_| ());
        let msg = ConsensusMsg::VoteMsg(Box::new(timeout_vote_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_epoch_change(&self, epoch_change_proof: EpochChangeProof) {
        fail_point!("consensus::send::broadcast_epoch_change", |_| ());
        let msg = ConsensusMsg::EpochChangeProof(Box::new(epoch_change_proof));
        self.broadcast(msg).await
    }

    #[allow(dead_code)]
    pub async fn send_commit_vote(
        &self,
        commit_vote: CommitVote,
        recipient: Author,
    ) -> anyhow::Result<()> {
        fail_point!("consensus::send::commit_vote", |_| Ok(()));
        let msg = ConsensusMsg::CommitMessage(Box::new(CommitMessage::Vote(commit_vote)));
        self.send_rpc(recipient, msg, Duration::from_millis(500))
            .await
            .map(|_| ())
    }

    pub async fn broadcast_vote(&self, vote_msg: VoteMsg) {
        fail_point!("consensus::send::vote", |_| ());
        let msg = ConsensusMsg::VoteMsg(Box::new(vote_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_round_timeout(&self, round_timeout: RoundTimeoutMsg) {
        fail_point!("consensus::send::round_timeout", |_| ());
        let msg = ConsensusMsg::RoundTimeoutMsg(Box::new(round_timeout));
        self.broadcast(msg).await
    }

    pub async fn broadcast_order_vote(&self, order_vote_msg: OrderVoteMsg) {
        fail_point!("consensus::send::order_vote", |_| ());
        let msg = ConsensusMsg::OrderVoteMsg(Box::new(order_vote_msg));
        self.broadcast(msg).await
    }

    pub async fn broadcast_commit_vote(&self, commit_vote_msg: CommitVote) {
        fail_point!("consensus::send::commit_vote", |_| ());
        let msg = ConsensusMsg::CommitVoteMsg(Box::new(commit_vote_msg));
        self.broadcast(msg).await
    }

    /// 将 vote 发送给选定 recipients。
    ///
    /// recipients 通常是下一 round proposer 候选；接收端会在 vote 队列中看到新 vote。
    ///
    /// future 在消息进入网络内部 mpsc channel 后完成，只反映本地背压，不表示已发送、
    /// 已送达或远端无网络故障。
    pub async fn send_vote(&self, vote_msg: VoteMsg, recipients: Vec<Author>) {
        fail_point!("consensus::send::vote", |_| ());
        let msg = ConsensusMsg::VoteMsg(Box::new(vote_msg));
        self.send(msg, recipients).await
    }

    #[cfg(feature = "failpoints")]
    pub async fn send_proposal(&self, proposal_msg: ProposalMsg, recipients: Vec<Author>) {
        fail_point!("consensus::send::proposal", |_| ());
        let msg = ConsensusMsg::ProposalMsg(Box::new(proposal_msg));
        self.send(msg, recipients).await
    }

    pub async fn send_epoch_change(&self, proof: EpochChangeProof) {
        fail_point!("consensus::send::epoch_change", |_| ());
        let msg = ConsensusMsg::EpochChangeProof(Box::new(proof));
        self.send(msg, vec![self.author]).await
    }

    /// 将 commit proof 发送给本地 buffer manager。
    pub async fn send_commit_proof(&self, ledger_info: LedgerInfoWithSignatures) {
        fail_point!("consensus::send::commit_decision", |_| ());
        let msg = ConsensusMsg::CommitMessage(Box::new(CommitMessage::Decision(
            CommitDecision::new(ledger_info),
        )));
        let _ = self
            .send_rpc(self.author, msg, Duration::from_millis(500))
            .await;
    }

    pub fn author(&self) -> Author {
        self.author
    }

    pub fn sort_peers_by_latency(&self, peers: &mut [Author]) {
        self.consensus_network_client.sort_peers_by_latency(peers);
    }
}

#[async_trait::async_trait]
impl QuorumStoreSender for NetworkSender {
    async fn request_batch(
        &self,
        request: BatchRequest,
        recipient: Author,
        timeout: Duration,
    ) -> anyhow::Result<BatchResponse> {
        fail_point!("consensus::send::request_batch", |_| Err(anyhow!("failed")));
        let request_digest = request.digest();
        let msg = ConsensusMsg::BatchRequestMsg(Box::new(request));
        let response = self.send_rpc(recipient, msg, timeout).await?;
        match response {
            // TODO: 已废弃，预计再过一个 release 后移除（可能是 v1.11）。
            ConsensusMsg::BatchResponse(batch) => {
                batch.verify_with_digest(request_digest)?;
                Ok(BatchResponse::Batch(*batch))
            },
            ConsensusMsg::BatchResponseV2(maybe_batch) => {
                match maybe_batch.as_ref() {
                    BatchResponse::Batch(batch) => {
                        batch.verify_with_digest(request_digest)?;
                    },
                    BatchResponse::BatchV2(batch) => {
                        batch.verify_with_digest(request_digest)?;
                    },
                    BatchResponse::NotFound(_) => {
                        // `NotFound(ledger_info)` 稍后会用 ValidatorVerifier 验证。
                    },
                }
                Ok(*maybe_batch)
            },
            _ => Err(anyhow!("Invalid batch response")),
        }
    }

    async fn send_signed_batch_info_msg(
        &self,
        signed_batch_infos: Vec<SignedBatchInfo<BatchInfo>>,
        recipients: Vec<Author>,
    ) {
        fail_point!("consensus::send::signed_batch_info", |_| ());
        let msg =
            ConsensusMsg::SignedBatchInfo(Box::new(SignedBatchInfoMsg::new(signed_batch_infos)));
        self.send(msg, recipients).await
    }

    async fn send_signed_batch_info_msg_v2(
        &self,
        signed_batch_infos: Vec<SignedBatchInfo<BatchInfoExt>>,
        recipients: Vec<Author>,
    ) {
        fail_point!("consensus::send::signed_batch_info", |_| ());
        let msg = ConsensusMsg::SignedBatchInfoMsgV2(Box::new(SignedBatchInfoMsg::new(
            signed_batch_infos,
        )));
        self.send(msg, recipients).await
    }

    async fn broadcast_batch_msg(&mut self, batches: Vec<Batch<BatchInfo>>) {
        fail_point!("consensus::send::broadcast_batch", |_| ());
        let msg = ConsensusMsg::BatchMsg(Box::new(BatchMsg::new(batches)));
        self.broadcast(msg).await
    }

    async fn broadcast_batch_msg_v2(&mut self, batches: Vec<Batch<BatchInfoExt>>) {
        fail_point!("consensus::send::broadcast_batch", |_| ());
        let msg = ConsensusMsg::BatchMsgV2(Box::new(BatchMsg::new(batches)));
        self.broadcast(msg).await
    }

    async fn broadcast_proof_of_store_msg(&mut self, proofs: Vec<ProofOfStore<BatchInfo>>) {
        fail_point!("consensus::send::proof_of_store", |_| ());
        let msg = ConsensusMsg::ProofOfStoreMsg(Box::new(ProofOfStoreMsg::new(proofs)));
        self.broadcast(msg).await
    }

    async fn broadcast_proof_of_store_msg_v2(&mut self, proofs: Vec<ProofOfStore<BatchInfoExt>>) {
        fail_point!("consensus::send::proof_of_store", |_| ());
        let msg = ConsensusMsg::ProofOfStoreMsgV2(Box::new(ProofOfStoreMsg::new(proofs)));
        self.broadcast(msg).await
    }

    async fn send_proof_of_store_msg_to_self(&mut self, proofs: Vec<ProofOfStore<BatchInfoExt>>) {
        fail_point!("consensus::send::proof_of_store", |_| ());
        let msg = ConsensusMsg::ProofOfStoreMsgV2(Box::new(ProofOfStoreMsg::new(proofs)));
        self.send(msg, vec![self.author]).await
    }
}

#[async_trait]
impl TDAGNetworkSender for NetworkSender {
    async fn send_rpc(
        &self,
        receiver: Author,
        message: DAGMessage,
        timeout: Duration,
    ) -> anyhow::Result<DAGRpcResult> {
        self.send_rpc(receiver, message.into_network_message(), timeout)
            .await
            .map_err(|e| anyhow!("invalid rpc response: {}", e))
            .and_then(TConsensusMsg::from_network_message)
    }

    /// 给定候选 responders，向其中一部分发送 RPC；失败时可回退到更多 responders。
    async fn send_rpc_with_fallbacks(
        self: Arc<Self>,
        responders: Vec<Author>,
        message: DAGMessage,
        retry_interval: Duration,
        rpc_timeout: Duration,
        min_concurrent_responders: u32,
        max_concurrent_responders: u32,
    ) -> RpcWithFallback {
        RpcWithFallback::new(
            responders,
            message,
            retry_interval,
            rpc_timeout,
            self.clone(),
            self.time_service.clone(),
            min_concurrent_responders,
            max_concurrent_responders,
        )
    }
}

#[async_trait]
impl<Req: TConsensusMsg + RBMessage + 'static, Res: TConsensusMsg + RBMessage + 'static>
    RBNetworkSender<Req, Res> for NetworkSender
{
    async fn send_rb_rpc_raw(
        &self,
        receiver: Author,
        raw_message: Bytes,
        timeout: Duration,
    ) -> anyhow::Result<Res> {
        let response_msg = self
            .consensus_network_client
            .send_rpc_raw(receiver, raw_message, timeout)
            .await
            .map_err(|e| anyhow!("invalid rpc response: {}", e))?;
        tokio::task::spawn_blocking(|| TConsensusMsg::from_network_message(response_msg)).await?
    }

    async fn send_rb_rpc(
        &self,
        receiver: Author,
        message: Req,
        timeout: Duration,
    ) -> anyhow::Result<Res> {
        let consensus_msg = message.into_network_message();
        let response_msg = self.send_rpc(receiver, consensus_msg, timeout).await?;
        tokio::task::spawn_blocking(|| TConsensusMsg::from_network_message(response_msg)).await?
    }

    fn to_bytes_by_protocol(
        &self,
        peers: Vec<Author>,
        message: Req,
    ) -> anyhow::Result<HashMap<Author, Bytes>> {
        let consensus_msg = message.into_network_message();
        self.consensus_network_client
            .to_bytes_by_protocol(peers, consensus_msg)
    }

    fn sort_peers_by_latency(&self, peers: &mut [Author]) {
        self.sort_peers_by_latency(peers);
    }
}

#[async_trait]
impl ProofNotifier for NetworkSender {
    async fn send_epoch_change(&self, proof: EpochChangeProof) {
        self.send_epoch_change(proof).await
    }

    async fn send_commit_proof(&self, ledger_info: LedgerInfoWithSignatures) {
        self.send_commit_proof(ledger_info).await
    }
}

pub struct NetworkTask {
    consensus_messages_tx: aptos_channel::Sender<
        (AccountAddress, Discriminant<ConsensusMsg>),
        (AccountAddress, ConsensusMsg),
    >,
    quorum_store_messages_tx: aptos_channel::Sender<
        (AccountAddress, Discriminant<ConsensusMsg>),
        (AccountAddress, ConsensusMsg),
    >,
    rpc_tx: aptos_channel::Sender<
        (AccountAddress, Discriminant<IncomingRpcRequest>),
        (AccountAddress, IncomingRpcRequest),
    >,
    all_events: Box<dyn Stream<Item = Event<ConsensusMsg>> + Send + Unpin>,
}

impl NetworkTask {
    /// 建立初始网络事件流，并返回各子系统接收队列。
    pub fn new(
        network_service_events: NetworkServiceEvents<ConsensusMsg>,
        self_receiver: aptos_channels::UnboundedReceiver<Event<ConsensusMsg>>,
    ) -> (NetworkTask, NetworkReceivers) {
        let (consensus_messages_tx, consensus_messages) = aptos_channel::new(
            QueueStyle::FIFO,
            10,
            Some(&counters::CONSENSUS_CHANNEL_MSGS),
        );
        let (quorum_store_messages_tx, quorum_store_messages) = aptos_channel::new(
            QueueStyle::FIFO,
            // TODO: 根据 quorum store 消息背压情况调整该容量。
            50,
            Some(&counters::QUORUM_STORE_CHANNEL_MSGS),
        );
        let (rpc_tx, rpc_rx) =
            aptos_channel::new(QueueStyle::FIFO, 10, Some(&counters::RPC_CHANNEL_MSGS));

        // 验证 network events 构造正确，consensus 当前只消费 validator network。
        let network_and_events = network_service_events.into_network_and_events();
        if (network_and_events.values().len() != 1)
            || !network_and_events.contains_key(&NetworkId::Validator)
        {
            panic!("The network has not been setup correctly for consensus!");
        }

        // 将网络事件和本地 loopback 事件合并为单个 stream。
        let network_events: Vec<_> = network_and_events.into_values().collect();
        let network_events = select_all(network_events).fuse();
        let all_events = Box::new(select(network_events, self_receiver));

        (
            NetworkTask {
                consensus_messages_tx,
                quorum_store_messages_tx,
                rpc_tx,
                all_events,
            },
            NetworkReceivers {
                consensus_messages,
                quorum_store_messages,
                rpc_rx,
            },
        )
    }

    fn push_msg(
        peer_id: AccountAddress,
        msg: ConsensusMsg,
        tx: &aptos_channel::Sender<
            (AccountAddress, Discriminant<ConsensusMsg>),
            (AccountAddress, ConsensusMsg),
        >,
    ) {
        if let Err(e) = tx.push((peer_id, discriminant(&msg)), (peer_id, msg)) {
            warn!(
                remote_peer = peer_id,
                error = ?e, "Error pushing consensus msg",
            );
        }
    }

    pub async fn start(mut self) {
        while let Some(message) = self.all_events.next().await {
            monitor!("network_main_loop", match message {
                Event::Message(peer_id, msg) => {
                    counters::CONSENSUS_RECEIVED_MSGS
                        .with_label_values(&[msg.name()])
                        .inc();
                    match msg {
                        quorum_store_msg @ (ConsensusMsg::SignedBatchInfo(_)
                        | ConsensusMsg::SignedBatchInfoMsgV2(_)
                        | ConsensusMsg::BatchMsg(_)
                        | ConsensusMsg::BatchMsgV2(_)
                        | ConsensusMsg::ProofOfStoreMsg(_)
                        | ConsensusMsg::ProofOfStoreMsgV2(_)) => {
                            Self::push_msg(
                                peer_id,
                                quorum_store_msg,
                                &self.quorum_store_messages_tx,
                            );
                        },
                        // 迁移到 RPC 后可移除该 direct-send 兼容路径。
                        ConsensusMsg::CommitVoteMsg(commit_vote) => {
                            let (tx, _rx) = oneshot::channel();
                            let req_with_callback =
                                IncomingRpcRequest::CommitRequest(IncomingCommitRequest {
                                    req: CommitMessage::Vote(*commit_vote),
                                    protocol: RPC[0],
                                    response_sender: tx,
                                });
                            if let Err(e) = self.rpc_tx.push(
                                (peer_id, discriminant(&req_with_callback)),
                                (peer_id, req_with_callback),
                            ) {
                                warn!(error = ?e, "aptos channel closed");
                            };
                        },
                        ConsensusMsg::CommitDecisionMsg(commit_decision) => {
                            let (tx, _rx) = oneshot::channel();
                            let req_with_callback =
                                IncomingRpcRequest::CommitRequest(IncomingCommitRequest {
                                    req: CommitMessage::Decision(*commit_decision),
                                    protocol: RPC[0],
                                    response_sender: tx,
                                });
                            if let Err(e) = self.rpc_tx.push(
                                (peer_id, discriminant(&req_with_callback)),
                                (peer_id, req_with_callback),
                            ) {
                                warn!(error = ?e, "aptos channel closed");
                            };
                        },
                        consensus_msg @ (ConsensusMsg::ProposalMsg(_)
                        | ConsensusMsg::OptProposalMsg(_)
                        | ConsensusMsg::VoteMsg(_)
                        | ConsensusMsg::RoundTimeoutMsg(_)
                        | ConsensusMsg::OrderVoteMsg(_)
                        | ConsensusMsg::SyncInfo(_)
                        | ConsensusMsg::EpochRetrievalRequest(_)
                        | ConsensusMsg::EpochChangeProof(_)) => {
                            if let ConsensusMsg::ProposalMsg(proposal) = &consensus_msg {
                                observe_block(
                                    proposal.proposal().timestamp_usecs(),
                                    BlockStage::NETWORK_RECEIVED,
                                );
                                info!(
                                    LogSchema::new(LogEvent::NetworkReceiveProposal)
                                        .remote_peer(peer_id),
                                    block_round = proposal.proposal().round(),
                                    block_hash = proposal.proposal().id(),
                                );
                            }
                            if let ConsensusMsg::OptProposalMsg(proposal) = &consensus_msg {
                                observe_block(
                                    proposal.timestamp_usecs(),
                                    BlockStage::NETWORK_RECEIVED,
                                );
                                observe_block(
                                    proposal.timestamp_usecs(),
                                    BlockStage::NETWORK_RECEIVED_OPT_PROPOSAL,
                                );
                                debug!(
                                    LogSchema::new(LogEvent::NetworkReceiveOptProposal)
                                        .remote_peer(peer_id),
                                    block_author = proposal.proposer(),
                                    block_epoch = proposal.epoch(),
                                    block_round = proposal.round(),
                                );
                            }
                            Self::push_msg(peer_id, consensus_msg, &self.consensus_messages_tx);
                        },
                        // TODO: 移除这里为了进入 RPC 队列而构造的 dummy responder。
                        ConsensusMsg::RandGenMessage(req) => {
                            let (tx, _rx) = oneshot::channel();
                            let req_with_callback =
                                IncomingRpcRequest::RandGenRequest(IncomingRandGenRequest {
                                    req,
                                    sender: peer_id,
                                    protocol: RPC[0],
                                    response_sender: tx,
                                });
                            if let Err(e) = self.rpc_tx.push(
                                (peer_id, discriminant(&req_with_callback)),
                                (peer_id, req_with_callback),
                            ) {
                                warn!(error = ?e, "aptos channel closed");
                            };
                        },
                        // TODO: 移除这里为了进入 RPC 队列而构造的 dummy responder。
                        ConsensusMsg::SecretShareMsg(req) => {
                            let (tx, _rx) = oneshot::channel();
                            let req_with_callback = IncomingRpcRequest::SecretShareRequest(
                                IncomingSecretShareRequest {
                                    req,
                                    sender: peer_id,
                                    protocol: RPC[0],
                                    response_sender: tx,
                                },
                            );
                            if let Err(e) = self.rpc_tx.push(
                                (peer_id, discriminant(&req_with_callback)),
                                (peer_id, req_with_callback),
                            ) {
                                warn!(error = ?e, "aptos channel closed");
                            };
                        },
                        // 仅 RPC 或响应类变体，不应作为 direct-send 出现。
                        ConsensusMsg::DeprecatedBlockRetrievalRequest(_)
                        | ConsensusMsg::BlockRetrievalResponse(_)
                        | ConsensusMsg::BlockRetrievalRequest(_)
                        | ConsensusMsg::BatchRequestMsg(_)
                        | ConsensusMsg::BatchResponse(_)
                        | ConsensusMsg::BatchResponseV2(_)
                        | ConsensusMsg::DAGMessage(_)
                        | ConsensusMsg::CommitMessage(_) => {
                            warn!(remote_peer = peer_id, "Unexpected direct send msg");
                            continue;
                        },
                    }
                },
                Event::RpcRequest(peer_id, msg, protocol, callback) => {
                    counters::CONSENSUS_RECEIVED_MSGS
                        .with_label_values(&[msg.name()])
                        .inc();
                    let req = match msg {
                        // TODO @bchocho @hariria: `BlockRetrievalRequest` enum 发布后重新评估废弃时间。
                        ConsensusMsg::DeprecatedBlockRetrievalRequest(request) => {
                            debug!(
                                remote_peer = peer_id,
                                event = LogEvent::ReceiveBlockRetrieval,
                                "{}",
                                request
                            );
                            IncomingRpcRequest::DeprecatedBlockRetrieval(
                                DeprecatedIncomingBlockRetrievalRequest {
                                    req: *request,
                                    protocol,
                                    response_sender: callback,
                                },
                            )
                        },
                        ConsensusMsg::BlockRetrievalRequest(request) => {
                            debug!(
                                remote_peer = peer_id,
                                event = LogEvent::ReceiveBlockRetrieval,
                                "{:?}",
                                request
                            );
                            IncomingRpcRequest::BlockRetrieval(IncomingBlockRetrievalRequest {
                                req: *request,
                                protocol,
                                response_sender: callback,
                            })
                        },
                        ConsensusMsg::BatchRequestMsg(request) => {
                            debug!(
                                remote_peer = peer_id,
                                event = LogEvent::ReceiveBatchRetrieval,
                                "{}",
                                request
                            );
                            IncomingRpcRequest::BatchRetrieval(IncomingBatchRetrievalRequest {
                                req: *request,
                                protocol,
                                response_sender: callback,
                            })
                        },
                        ConsensusMsg::DAGMessage(req) => {
                            IncomingRpcRequest::DAGRequest(IncomingDAGRequest {
                                req,
                                sender: peer_id,
                                responder: RpcResponder {
                                    protocol,
                                    response_sender: callback,
                                },
                            })
                        },
                        ConsensusMsg::CommitMessage(req) => {
                            IncomingRpcRequest::CommitRequest(IncomingCommitRequest {
                                req: *req,
                                protocol,
                                response_sender: callback,
                            })
                        },
                        ConsensusMsg::RandGenMessage(req) => {
                            IncomingRpcRequest::RandGenRequest(IncomingRandGenRequest {
                                req,
                                sender: peer_id,
                                protocol,
                                response_sender: callback,
                            })
                        },
                        ConsensusMsg::SecretShareMsg(req) => {
                            IncomingRpcRequest::SecretShareRequest(IncomingSecretShareRequest {
                                req,
                                sender: peer_id,
                                protocol,
                                response_sender: callback,
                            })
                        },
                        // 仅 direct-send 或响应类变体，不应作为 RPC 请求出现。
                        ConsensusMsg::ProposalMsg(_)
                        | ConsensusMsg::OptProposalMsg(_)
                        | ConsensusMsg::VoteMsg(_)
                        | ConsensusMsg::OrderVoteMsg(_)
                        | ConsensusMsg::RoundTimeoutMsg(_)
                        | ConsensusMsg::SyncInfo(_)
                        | ConsensusMsg::EpochRetrievalRequest(_)
                        | ConsensusMsg::EpochChangeProof(_)
                        | ConsensusMsg::CommitVoteMsg(_)
                        | ConsensusMsg::CommitDecisionMsg(_)
                        | ConsensusMsg::SignedBatchInfo(_)
                        | ConsensusMsg::SignedBatchInfoMsgV2(_)
                        | ConsensusMsg::BatchMsg(_)
                        | ConsensusMsg::BatchMsgV2(_)
                        | ConsensusMsg::ProofOfStoreMsg(_)
                        | ConsensusMsg::ProofOfStoreMsgV2(_)
                        | ConsensusMsg::BlockRetrievalResponse(_)
                        | ConsensusMsg::BatchResponse(_)
                        | ConsensusMsg::BatchResponseV2(_) => {
                            warn!(remote_peer = peer_id, "Unexpected RPC msg: {:?}", msg);
                            continue;
                        },
                    };
                    if let Err(e) = self
                        .rpc_tx
                        .push((peer_id, discriminant(&req)), (peer_id, req))
                    {
                        warn!(error = ?e, "aptos channel closed");
                    };
                },
            });
        }
    }
}
