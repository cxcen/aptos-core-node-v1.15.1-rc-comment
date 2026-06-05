// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Consensus 与 Network 层之间的接口。

use crate::{
    dag::DAGNetworkMessage,
    pipeline,
    quorum_store::types::{Batch, BatchMsg, BatchRequest, BatchResponse},
    rand::{
        rand_gen::network_messages::RandGenMessage,
        secret_sharing::network_messages::SecretShareNetworkMessage,
    },
};
use aptos_config::network_id::{NetworkId, PeerNetworkId};
use aptos_consensus_types::{
    block_retrieval::{BlockRetrievalRequest, BlockRetrievalRequestV1, BlockRetrievalResponse},
    epoch_retrieval::EpochRetrievalRequest,
    opt_proposal_msg::OptProposalMsg,
    order_vote_msg::OrderVoteMsg,
    pipeline::{commit_decision::CommitDecision, commit_vote::CommitVote},
    proof_of_store::{BatchInfo, BatchInfoExt, ProofOfStoreMsg, SignedBatchInfoMsg},
    proposal_msg::ProposalMsg,
    round_timeout::RoundTimeoutMsg,
    sync_info::SyncInfo,
    vote_msg::VoteMsg,
};
use aptos_network::{
    application::{error::Error, interface::NetworkClientInterface},
    ProtocolId,
};
use aptos_types::{epoch_change::EpochChangeProof, PeerId};
use bytes::Bytes;
pub use pipeline::commit_reliable_broadcast::CommitMessage;
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, time::Duration};

/// consensus 网络上传输的消息类型。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub enum ConsensusMsg {
    /// 已废弃：后续请使用 [`ConsensusMsg::BlockRetrievalRequest`]。
    /// 该变体从 `BlockRetrievalRequest` 改名为 `DeprecatedBlockRetrievalRequest`，
    /// 用于按起始 block id 拉取固定长度 block 链的旧 RPC。
    DeprecatedBlockRetrievalRequest(Box<BlockRetrievalRequestV1>),
    /// 携带 block retrieval 返回的 blocks 和状态。
    BlockRetrievalResponse(Box<BlockRetrievalResponse>),
    /// 请求从 current_epoch 到 target_epoch 的 EpochChangeProof。
    EpochRetrievalRequest(Box<EpochRetrievalRequest>),
    /// proposal 消息，携带 proposer election 和投票处理所需的信息。
    ProposalMsg(Box<ProposalMsg>),
    /// 基础同步元数据。
    SyncInfo(Box<SyncInfo>),
    /// 连续递增 epoch 的 LedgerInfo 列表，用于证明一段 epoch change。
    EpochChangeProof(Box<EpochChangeProof>),
    /// voter 收到 proposal 后发送的 vote 消息。
    VoteMsg(Box<VoteMsg>),
    /// validator 执行后发送的 commit vote，针对 committed state hash root 投票。
    CommitVoteMsg(Box<CommitVote>),
    /// validator 收集不少于 2f + 1 commit vote 后发送的 commit decision。
    /// 它不在关键路径上，但能帮助慢节点快速确认执行结果。
    CommitDecisionMsg(Box<CommitDecision>),
    /// Quorum Store：发送交易 batch。
    BatchMsg(Box<BatchMsg<BatchInfo>>),
    /// Quorum Store：请求已完成 batch 的 payload。
    BatchRequestMsg(Box<BatchRequest>),
    /// Quorum Store：batch 请求响应。
    BatchResponse(Box<Batch<BatchInfo>>),
    /// Quorum Store：发送已签名 batch digest，表示对该 batch 投票，并承诺保存到过期。
    SignedBatchInfo(Box<SignedBatchInfoMsg<BatchInfo>>),
    /// Quorum Store：广播 ProofOfStore，即收到 2f+1 票的 digest。
    ProofOfStoreMsg(Box<ProofOfStoreMsg<BatchInfo>>),
    /// DAG 协议消息。
    DAGMessage(DAGNetworkMessage),
    /// commit 消息。
    CommitMessage(Box<CommitMessage>),
    /// randomness generation 消息。
    RandGenMessage(RandGenMessage),
    /// Quorum Store：V2 batch 请求响应。
    BatchResponseV2(Box<BatchResponse>),
    /// validator 收到某 block 的 QC 后广播的 order vote。
    OrderVoteMsg(Box<OrderVoteMsg>),
    /// validator 判定当前 round timeout 后广播的消息。
    RoundTimeoutMsg(Box<RoundTimeoutMsg>),
    /// 使用 epoch/round 从给定 block id 开始拉取固定长度 block 链的 RPC。
    BlockRetrievalRequest(Box<BlockRetrievalRequest>),
    /// optimistic proposal 及其 sync info。
    OptProposalMsg(Box<OptProposalMsg>),
    /// Quorum Store：发送带 BatchInfoExt 的交易 batch。
    BatchMsgV2(Box<BatchMsg<BatchInfoExt>>),
    /// Quorum Store：发送带 BatchInfoExt 的已签名 batch digest，表示投票并承诺保存到过期。
    SignedBatchInfoMsgV2(Box<SignedBatchInfoMsg<BatchInfoExt>>),
    /// Quorum Store：广播带 BatchInfoExt 的 ProofOfStore。
    ProofOfStoreMsgV2(Box<ProofOfStoreMsg<BatchInfoExt>>),
    /// Secret share 消息：用于每个 consensus round 的 secret sharing。
    SecretShareMsg(SecretShareNetworkMessage),
}

/// consensus 网络消息辅助方法。
impl ConsensusMsg {
    /// 返回 `ConsensusMsg` 类型名字符串。
    /// TODO @bchocho @hariria: 所有节点升级到使用 enum `BlockRetrievalRequest` 后可移除旧分支。
    pub fn name(&self) -> &str {
        match self {
            ConsensusMsg::DeprecatedBlockRetrievalRequest(_) => "DeprecatedBlockRetrievalRequest",
            ConsensusMsg::BlockRetrievalResponse(_) => "BlockRetrievalResponse",
            ConsensusMsg::EpochRetrievalRequest(_) => "EpochRetrievalRequest",
            ConsensusMsg::ProposalMsg(_) => "ProposalMsg",
            ConsensusMsg::OptProposalMsg(_) => "OptProposalMsg",
            ConsensusMsg::SyncInfo(_) => "SyncInfo",
            ConsensusMsg::EpochChangeProof(_) => "EpochChangeProof",
            ConsensusMsg::VoteMsg(_) => "VoteMsg",
            ConsensusMsg::OrderVoteMsg(_) => "OrderVoteMsg",
            ConsensusMsg::CommitVoteMsg(_) => "CommitVoteMsg",
            ConsensusMsg::CommitDecisionMsg(_) => "CommitDecisionMsg",
            ConsensusMsg::BatchMsg(_) => "BatchMsg",
            ConsensusMsg::BatchRequestMsg(_) => "BatchRequestMsg",
            ConsensusMsg::BatchResponse(_) => "BatchResponse",
            ConsensusMsg::SignedBatchInfo(_) => "SignedBatchInfo",
            ConsensusMsg::ProofOfStoreMsg(_) => "ProofOfStoreMsg",
            ConsensusMsg::DAGMessage(_) => "DAGMessage",
            ConsensusMsg::CommitMessage(_) => "CommitMessage",
            ConsensusMsg::RandGenMessage(_) => "RandGenMessage",
            ConsensusMsg::BatchResponseV2(_) => "BatchResponseV2",
            ConsensusMsg::RoundTimeoutMsg(_) => "RoundTimeoutV2",
            ConsensusMsg::BlockRetrievalRequest(_) => "BlockRetrievalRequest",
            ConsensusMsg::BatchMsgV2(_) => "BatchMsgV2",
            ConsensusMsg::SignedBatchInfoMsgV2(_) => "SignedBatchInfoMsgV2",
            ConsensusMsg::ProofOfStoreMsgV2(_) => "ProofOfStoreMsgV2",
            ConsensusMsg::SecretShareMsg(_) => "SecretShareMsg",
        }
    }
}

/// Consensus 调用 Networking layer 的接口。
///
/// 它是 `NetworkClient<ConsensusMsg>` 的薄包装，便于 clone 后交给独立 task。
/// RPC 返回的 future 封装了从发送请求、接收响应到反序列化的完整流程，因此通常应在
/// 单独 async task 中调用；这要求 `ConsensusNetworkClient` 可 `Clone` 且 `Send`。
#[derive(Clone)]
pub struct ConsensusNetworkClient<NetworkClient> {
    network_client: NetworkClient,
}

/// 支持的 RPC 协议，按优先级从高到低排列。
pub const RPC: &[ProtocolId] = &[
    ProtocolId::ConsensusRpcCompressed,
    ProtocolId::ConsensusRpcBcs,
    ProtocolId::ConsensusRpcJson,
];

/// 支持的 direct-send 协议，按优先级从高到低排列。
pub const DIRECT_SEND: &[ProtocolId] = &[
    ProtocolId::ConsensusDirectSendCompressed,
    ProtocolId::ConsensusDirectSendBcs,
    ProtocolId::ConsensusDirectSendJson,
];

impl<NetworkClient: NetworkClientInterface<ConsensusMsg>> ConsensusNetworkClient<NetworkClient> {
    /// 创建新的 consensus network client。
    pub fn new(network_client: NetworkClient) -> Self {
        Self { network_client }
    }

    /// 向单个目标 peer 发送消息。
    pub fn send_to(&self, peer: PeerId, message: ConsensusMsg) -> Result<(), Error> {
        let peer_network_id = self.get_peer_network_id_for_peer(peer);
        self.network_client.send_to_peer(message, peer_network_id)
    }

    /// 向多个目标 peers 发送同一消息。
    pub fn send_to_many(&self, peers: Vec<PeerId>, message: ConsensusMsg) -> Result<(), Error> {
        let peer_network_ids: Vec<PeerNetworkId> = peers
            .into_iter()
            .map(|peer| self.get_peer_network_id_for_peer(peer))
            .collect();
        self.network_client.send_to_peers(message, peer_network_ids)
    }

    /// 向目标 peer 发送 RPC。
    pub async fn send_rpc(
        &self,
        peer: PeerId,
        message: ConsensusMsg,
        rpc_timeout: Duration,
    ) -> Result<ConsensusMsg, Error> {
        let peer_network_id = self.get_peer_network_id_for_peer(peer);
        self.network_client
            .send_to_peer_rpc(message, rpc_timeout, peer_network_id)
            .await
    }

    pub async fn send_rpc_raw(
        &self,
        peer: PeerId,
        message: Bytes,
        rpc_timeout: Duration,
    ) -> Result<ConsensusMsg, Error> {
        let peer_network_id = self.get_peer_network_id_for_peer(peer);
        self.network_client
            .send_to_peer_rpc_raw(message, rpc_timeout, peer_network_id)
            .await
    }

    pub fn to_bytes_by_protocol(
        &self,
        peers: Vec<PeerId>,
        message: ConsensusMsg,
    ) -> anyhow::Result<HashMap<PeerId, Bytes>> {
        let peer_network_ids: Vec<PeerNetworkId> = peers
            .into_iter()
            .map(|peer| self.get_peer_network_id_for_peer(peer))
            .collect();
        Ok(self
            .network_client
            .to_bytes_by_protocol(peer_network_ids, message)?
            .into_iter()
            .map(|(peer_network_id, bytes)| (peer_network_id.peer_id(), bytes))
            .collect())
    }

    // TODO: 这里不应暴露固定映射；后续迁移调用方直接处理 peer 与 network id。
    fn get_peer_network_id_for_peer(&self, peer: PeerId) -> PeerNetworkId {
        PeerNetworkId::new(NetworkId::Validator, peer)
    }

    pub fn sort_peers_by_latency(&self, peers: &mut [PeerId]) {
        self.network_client
            .sort_peers_by_latency(NetworkId::Validator, peers);
    }
}
