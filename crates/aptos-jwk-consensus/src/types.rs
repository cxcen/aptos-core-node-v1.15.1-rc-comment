// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::bls12381::Signature;
use aptos_enum_conversion_derive::EnumConversion;
use aptos_reliable_broadcast::RBMessage;
use aptos_types::{
    account_address::AccountAddress,
    jwks::{Issuer, KeyLevelUpdate, ProviderJWKs, QuorumCertifiedUpdate, KID},
};
use aptos_validator_transaction_pool::TxnGuard;
use futures_util::future::AbortHandle;
use serde::{Deserialize, Serialize};
use std::fmt::Debug;

/// JWK consensus 在 validator network/RB 中传递的消息。
///
/// per-key mode 复用 `ObservationResponse`，因为响应 payload 仍会转换成 issuer-level
/// `ObservedUpdate` 表示。
#[derive(Clone, Debug, EnumConversion, Deserialize, Serialize, PartialEq)]
pub enum JWKConsensusMsg {
    ObservationRequest(ObservedUpdateRequest),
    ObservationResponse(ObservedUpdateResponse),
    KeyLevelObservationRequest(ObservedKeyLevelUpdateRequest),
    // per-key mode 复用 `ObservationResponse`，不再定义单独的 `KeyLevelObservationResponse`。
}

impl JWKConsensusMsg {
    pub fn name(&self) -> &str {
        match self {
            JWKConsensusMsg::ObservationRequest(_) => "ObservationRequest",
            JWKConsensusMsg::ObservationResponse(_) => "ObservationResponse",
            JWKConsensusMsg::KeyLevelObservationRequest(_) => "KeyLevelObservationResponse",
        }
    }

    pub fn epoch(&self) -> u64 {
        match self {
            JWKConsensusMsg::ObservationRequest(request) => request.epoch,
            JWKConsensusMsg::ObservationResponse(response) => response.epoch,
            JWKConsensusMsg::KeyLevelObservationRequest(request) => request.epoch,
        }
    }
}

impl RBMessage for JWKConsensusMsg {}

/// validator 对某个 provider JWK 集合的签名观测。
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ObservedUpdate {
    pub author: AccountAddress,
    pub observed: ProviderJWKs,
    pub signature: Signature,
}

/// validator 对某个 key-level update 的签名观测。
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub struct ObservedKeyLevelUpdate {
    pub author: AccountAddress,
    pub observed: KeyLevelUpdate,
    pub signature: Signature,
}

/// per-issuer reliable broadcast request。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ObservedUpdateRequest {
    pub epoch: u64,
    pub issuer: Issuer,
}

/// peer 返回的 observation response，携带 epoch 和签名观测。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ObservedUpdateResponse {
    pub epoch: u64,
    pub update: ObservedUpdate,
}

/// per-key reliable broadcast request。
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
pub struct ObservedKeyLevelUpdateRequest {
    pub epoch: u64,
    pub issuer: Issuer,
    pub kid: KID,
}

/// `JWKManager` 启动 QC update 构建流程后持有的 abort guard。
///
/// 一旦该 guard 被 drop，对应 reliable broadcast/certification task 会被取消；因此它定义了
/// `ConsensusState::InProgress` 的生命周期边界。
#[derive(Clone, Debug)]
pub struct QuorumCertProcessGuard {
    pub handle: AbortHandle,
}

impl QuorumCertProcessGuard {
    pub fn new(handle: AbortHandle) -> Self {
        Self { handle }
    }

    #[cfg(test)]
    pub fn dummy() -> Self {
        let (handle, _) = AbortHandle::new_pair();
        Self { handle }
    }
}

impl Drop for QuorumCertProcessGuard {
    fn drop(&mut self) {
        let QuorumCertProcessGuard { handle } = self;
        handle.abort();
    }
}

/// 单个 issuer 或 `(issuer, kid)` 的 JWK consensus 状态机。
///
/// `NotStarted` 表示尚无本地 proposal；`InProgress` 持有本地 proposal 和 abort guard；
/// `Finished` 持有写入 validator transaction pool 的 guard 与 quorum certificate。
#[derive(Debug, Clone, Default)]
pub enum ConsensusState<T: Debug + Clone + Eq + PartialEq> {
    #[default]
    NotStarted,
    InProgress {
        my_proposal: T,
        abort_handle_wrapper: QuorumCertProcessGuard,
    },
    Finished {
        vtxn_guard: TxnGuard,
        my_proposal: T,
        quorum_certified: QuorumCertifiedUpdate,
    },
}

impl<T: Debug + Clone + Eq + PartialEq> PartialEq for ConsensusState<T> {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (ConsensusState::NotStarted, ConsensusState::NotStarted) => true,
            (
                ConsensusState::InProgress {
                    my_proposal: update_0,
                    ..
                },
                ConsensusState::InProgress {
                    my_proposal: update_1,
                    ..
                },
            ) if update_0 == update_1 => true,
            (
                ConsensusState::Finished {
                    my_proposal: update_0,
                    ..
                },
                ConsensusState::Finished {
                    my_proposal: update_1,
                    ..
                },
            ) if update_0 == update_1 => true,
            _ => false,
        }
    }
}

impl<T: Debug + Clone + Eq + PartialEq> Eq for ConsensusState<T> {}

impl<T: Debug + Clone + Eq + PartialEq> ConsensusState<T> {
    pub fn name(&self) -> &str {
        match self {
            ConsensusState::NotStarted => "NotStarted",
            ConsensusState::InProgress { .. } => "InProgress",
            ConsensusState::Finished { .. } => "Finished",
        }
    }

    #[cfg(test)]
    pub fn my_proposal_cloned(&self) -> T {
        match self {
            ConsensusState::InProgress { my_proposal, .. }
            | ConsensusState::Finished { my_proposal, .. } => my_proposal.clone(),
            _ => panic!("my_proposal unavailable"),
        }
    }
}
