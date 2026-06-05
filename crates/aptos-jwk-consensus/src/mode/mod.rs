// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::types::JWKConsensusMsg;
use aptos_types::jwks::{ProviderJWKs, QuorumCertifiedUpdate};
use std::hash::Hash;

/// 抽象 per-issuer mode 与 per-key mode 的差异。
///
/// 两种模式共享 `UpdateCertifier` 和 observation aggregation，但 reliable broadcast request、
/// consensus session key 以及 QC 完成后的日志/路由方式不同。
pub trait TConsensusMode: Send + Sync + 'static {
    type ReliableBroadcastRequest: Clone
        + Sync
        + Send
        + Into<JWKConsensusMsg>
        + TryFrom<JWKConsensusMsg>;
    type ConsensusSessionKey: Eq + Hash + Clone + Send;
    fn log_certify_start(epoch: u64, payload: &ProviderJWKs);
    fn new_rb_request(
        epoch: u64,
        payload: &ProviderJWKs,
    ) -> anyhow::Result<Self::ReliableBroadcastRequest>;
    fn log_certify_done(epoch: u64, qc: &QuorumCertifiedUpdate);
    fn session_key_from_qc(qc: &QuorumCertifiedUpdate)
        -> anyhow::Result<Self::ConsensusSessionKey>;
}

pub mod per_issuer;
pub mod per_key;
