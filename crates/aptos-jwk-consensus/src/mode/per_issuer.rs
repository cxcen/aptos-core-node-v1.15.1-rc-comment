// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{mode::TConsensusMode, types::ObservedUpdateRequest};
use aptos_logger::info;
use aptos_types::jwks::{Issuer, ProviderJWKs, QuorumCertifiedUpdate};

pub struct PerIssuerMode {}

impl TConsensusMode for PerIssuerMode {
    /// per-issuer session key 直接使用 issuer。
    type ConsensusSessionKey = Issuer;
    /// reliable broadcast 请求询问 peer 对某 issuer 的最新观测。
    type ReliableBroadcastRequest = ObservedUpdateRequest;

    fn log_certify_start(epoch: u64, payload: &ProviderJWKs) {
        info!(
            epoch = epoch,
            issuer = String::from_utf8(payload.issuer.clone()).ok(),
            version = payload.version,
            "Start certifying update."
        );
    }

    fn new_rb_request(epoch: u64, payload: &ProviderJWKs) -> anyhow::Result<ObservedUpdateRequest> {
        Ok(ObservedUpdateRequest {
            epoch,
            issuer: payload.issuer.clone(),
        })
    }

    fn log_certify_done(epoch: u64, qc: &QuorumCertifiedUpdate) {
        info!(
            epoch = epoch,
            issuer = String::from_utf8(qc.update.issuer.clone()).ok(),
            version = qc.update.version,
            "Certified update obtained."
        );
    }

    fn session_key_from_qc(qc: &QuorumCertifiedUpdate) -> anyhow::Result<Issuer> {
        Ok(qc.update.issuer.clone())
    }
}
