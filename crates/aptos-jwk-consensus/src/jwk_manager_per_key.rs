// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    jwk_observer::JWKObserver,
    mode::per_key::PerKeyMode,
    network::IncomingRpcRequest,
    types::{
        ConsensusState, JWKConsensusMsg, ObservedKeyLevelUpdate, ObservedKeyLevelUpdateRequest,
        ObservedUpdate, ObservedUpdateResponse, QuorumCertProcessGuard,
    },
    update_certifier::{TUpdateCertifier, UpdateCertifier},
    TConsensusManager,
};
use anyhow::{anyhow, bail, Context, Result};
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_crypto::{bls12381::PrivateKey, SigningKey};
use aptos_logger::{debug, error, info, warn};
use aptos_reliable_broadcast::ReliableBroadcast;
use aptos_types::{
    account_address::AccountAddress,
    epoch_state::EpochState,
    jwks::{
        jwk::JWK, AllProvidersJWKs, Issuer, KeyLevelUpdate, OIDCProvider, ObservedJWKs,
        ObservedJWKsUpdated, ProviderJWKsIndexed, QuorumCertifiedUpdate, SupportedOIDCProviders,
        KID,
    },
    validator_txn::{Topic, ValidatorTransaction},
};
use aptos_validator_transaction_pool::VTxnPoolState;
use futures_channel::oneshot;
use futures_util::{future::join_all, FutureExt, StreamExt};
use std::{
    collections::{HashMap, HashSet},
    sync::Arc,
    time::Duration,
};
use tokio_retry::strategy::ExponentialBackoff;

/// 执行 per-key JWK consensus session 的 manager。
///
/// 与 per-issuer 模式不同，本模式为每个 `(issuer, kid)` 独立认证 upsert/delete 更新。它会把
/// key-level update 临时转换为 issuer-level `ProviderJWKs` 表示以复用 reliable broadcast 和
/// quorum certificate 格式；认证边界仍然是 validator 对同一观测结果的签名聚合。
pub struct KeyLevelConsensusManager {
    /// 当前 validator 与 epoch 元数据。
    my_addr: AccountAddress,
    epoch_state: Arc<EpochState>,

    /// 在与 peer 分享 JWK observation 前用于签名的 consensus key。
    consensus_key: Arc<PrivateKey>,

    /// 收集 peer key-level JWK observation 并聚合成 quorum-certified update 的子流程。
    update_certifier: Arc<dyn TUpdateCertifier<PerKeyMode>>,

    /// quorum-certified JWK update 可用后，用它写入 validator transaction pool。
    vtxn_pool: VTxnPoolState,

    /// 最近一次链上 JWK 状态，按 issuer/kid 建索引。
    onchain_jwks: HashMap<Issuer, ProviderJWKsIndexed>,

    /// 所有 `(issuer, kid)` 的 JWK consensus 状态。
    states_by_key: HashMap<(Issuer, KID), ConsensusState<ObservedKeyLevelUpdate>>,

    /// 是否已经收到 CLOSE 命令；收到后退出事件循环并关闭 observer。
    stopped: bool,

    qc_update_tx: aptos_channel::Sender<(Issuer, KID), QuorumCertifiedUpdate>,
    qc_update_rx: aptos_channel::Receiver<(Issuer, KID), QuorumCertifiedUpdate>,
    jwk_observers: Vec<JWKObserver>,
}

impl KeyLevelConsensusManager {
    pub fn new(
        consensus_key: Arc<PrivateKey>,
        my_addr: AccountAddress,
        epoch_state: Arc<EpochState>,
        rb: ReliableBroadcast<JWKConsensusMsg, ExponentialBackoff>,
        vtxn_pool: VTxnPoolState,
    ) -> Self {
        let update_certifier = Arc::new(UpdateCertifier::new(rb));

        let (qc_update_tx, qc_update_rx) = aptos_channel::new(QueueStyle::KLAST, 1, None);
        Self {
            consensus_key,
            my_addr,
            epoch_state,
            update_certifier,
            vtxn_pool,
            onchain_jwks: HashMap::default(),
            states_by_key: HashMap::default(),
            stopped: false,
            qc_update_tx,
            qc_update_rx,
            jwk_observers: vec![],
        }
    }

    async fn tear_down(&mut self, ack_tx: Option<oneshot::Sender<()>>) -> Result<()> {
        self.stopped = true;
        let futures = std::mem::take(&mut self.jwk_observers)
            .into_iter()
            .map(JWKObserver::shutdown)
            .collect::<Vec<_>>();
        join_all(futures).await;
        if let Some(tx) = ack_tx {
            let _ = tx.send(());
        }
        Ok(())
    }

    /// 由 observer 周期性触发，按 key 比较本地观测和链上缓存。
    ///
    /// 对每个 `kid` 独立判断 no-op、upsert 或 delete；相同 key 的相同目标更新不会重复启动
    /// consensus。
    pub fn process_new_observation(&mut self, issuer: Issuer, jwks: Vec<JWK>) -> Result<()> {
        debug!(
            epoch = self.epoch_state.epoch,
            issuer = String::from_utf8(issuer.clone()).ok(),
            "Processing new observation."
        );
        let observed_jwks_by_kid: HashMap<KID, JWK> =
            jwks.into_iter().map(|jwk| (jwk.id(), jwk)).collect();
        let effectively_onchain = self
            .onchain_jwks
            .get(&issuer)
            .cloned()
            .unwrap_or_else(|| ProviderJWKsIndexed::new(issuer.clone()));
        let all_kids: HashSet<KID> = effectively_onchain
            .jwks
            .keys()
            .chain(observed_jwks_by_kid.keys())
            .cloned()
            .collect();
        for kid in all_kids {
            let onchain = effectively_onchain.jwks.get(&kid);
            let observed = observed_jwks_by_kid.get(&kid);
            match (onchain, observed) {
                (Some(x), Some(y)) => {
                    if x == y {
                        // 没有变化，丢弃该 key 还在进行中的本地 consensus 状态。
                        self.states_by_key.remove(&(issuer.clone(), kid.clone()));
                    } else {
                        // 检测到已有 key 的 upsert 更新。
                        let update = KeyLevelUpdate {
                            issuer: issuer.clone(),
                            base_version: effectively_onchain.version,
                            kid: kid.clone(),
                            to_upsert: Some(y.clone()),
                        };
                        self.maybe_start_consensus(update)
                            .context("process_new_observation failed at upsert consensus init")?;
                    }
                },
                (None, Some(y)) => {
                    // 检测到新 key 的 insert 更新。
                    let update = KeyLevelUpdate {
                        issuer: issuer.clone(),
                        base_version: effectively_onchain.version,
                        kid: kid.clone(),
                        to_upsert: Some(y.clone()),
                    };
                    self.maybe_start_consensus(update)
                        .context("process_new_observation failed at upsert consensus init")?;
                },
                (Some(_), None) => {
                    // 检测到已有 key 的 delete 更新。
                    let update = KeyLevelUpdate {
                        issuer: issuer.clone(),
                        base_version: effectively_onchain.version,
                        kid: kid.clone(),
                        to_upsert: None,
                    };
                    self.maybe_start_consensus(update)
                        .context("process_new_observation failed at deletion consensus init")?;
                },
                (None, None) => {
                    unreachable!("`kid` in `union(A, B)` but `kid` not in `A` and not in `B`?")
                },
            }
        }

        Ok(())
    }

    fn maybe_start_consensus(&mut self, update: KeyLevelUpdate) -> Result<()> {
        let consensus_already_started = match self
            .states_by_key
            .get(&(update.issuer.clone(), update.kid.clone()))
            .cloned()
        {
            Some(ConsensusState::InProgress { my_proposal, .. })
            | Some(ConsensusState::Finished { my_proposal, .. }) => {
                my_proposal.observed.to_upsert == update.to_upsert
            },
            _ => false,
        };

        if consensus_already_started {
            return Ok(());
        }

        let issuer_level_repr = update
            .try_as_issuer_level_repr()
            .context("initiate_key_level_consensus failed at repr conversion")?;
        let signature = self
            .consensus_key
            .sign(&issuer_level_repr)
            .context("crypto material error occurred during signing")?;

        let update_translated = update
            .try_as_issuer_level_repr()
            .context("maybe_start_consensus failed at update translation")?;
        let abort_handle = self
            .update_certifier
            .start_produce(
                self.epoch_state.clone(),
                update_translated,
                self.qc_update_tx.clone(),
            )
            .context("maybe_start_consensus failed at update_certifier.start_produce")?;

        self.states_by_key.insert(
            (update.issuer.clone(), update.kid.clone()),
            ConsensusState::InProgress {
                my_proposal: ObservedKeyLevelUpdate {
                    author: self.my_addr,
                    observed: update,
                    signature,
                },
                abort_handle_wrapper: QuorumCertProcessGuard {
                    handle: abort_handle,
                },
            },
        );

        Ok(())
    }

    /// 在启动或收到 on-chain JWK updated event 时调用。
    ///
    /// 新链上状态会成为后续 per-key diff 的基线；若某 issuer 的链上 version 变化，则该 issuer
    /// 下已有 in-flight key-level certification 会被丢弃，避免基于旧 base_version 继续提交。
    pub fn reset_with_on_chain_state(&mut self, on_chain_state: AllProvidersJWKs) -> Result<()> {
        info!(
            epoch = self.epoch_state.epoch,
            "reset_with_on_chain_state starting."
        );

        let new_onchain_jwks = on_chain_state.indexed().context(
            "KeyLevelJWKManager::reset_with_on_chain_state failed at onchain state indexing",
        )?;
        // 对已有 `(issuer, kid) -> state`，只有 issuer 的链上 version 未变化时才保留。
        self.states_by_key.retain(|(issuer, _), _| {
            new_onchain_jwks
                .get(issuer)
                .map(|jwks| jwks.version)
                .unwrap_or_default()
                == self
                    .onchain_jwks
                    .get(issuer)
                    .map(|jwks| jwks.version)
                    .unwrap_or_default()
        });

        self.onchain_jwks = new_onchain_jwks;

        info!(
            epoch = self.epoch_state.epoch,
            "reset_with_on_chain_state finished."
        );
        Ok(())
    }

    pub fn process_peer_request(&mut self, rpc_req: IncomingRpcRequest) -> Result<()> {
        let IncomingRpcRequest {
            msg,
            mut response_sender,
            ..
        } = rpc_req;
        match msg {
            JWKConsensusMsg::KeyLevelObservationRequest(request) => {
                let ObservedKeyLevelUpdateRequest { issuer, kid, .. } = request;
                let consensus_state = self
                    .states_by_key
                    .entry((issuer.clone(), kid.clone()))
                    .or_default();
                let response: Result<JWKConsensusMsg> = match &consensus_state {
                    ConsensusState::NotStarted => {
                        debug!(
                            issuer = String::from_utf8(issuer.clone()).ok(),
                            kid = String::from_utf8(kid.clone()).ok(),
                            "key-level jwk consensus not started"
                        );
                        return Ok(());
                    },
                    ConsensusState::InProgress { my_proposal, .. }
                    | ConsensusState::Finished { my_proposal, .. } => Ok(
                        JWKConsensusMsg::ObservationResponse(ObservedUpdateResponse {
                            epoch: self.epoch_state.epoch,
                            update: ObservedUpdate {
                                author: self.my_addr,
                                observed: my_proposal
                                    .observed
                                    .try_as_issuer_level_repr()
                                    .context("process_peer_request failed with repr conversion")?,
                                signature: my_proposal.signature.clone(),
                            },
                        }),
                    ),
                };
                response_sender.send(response);
                Ok(())
            },
            _ => {
                bail!("unexpected rpc: {}", msg.name());
            },
        }
    }

    /// `update_certifier` 产出 certified key-level update 后触发。
    ///
    /// 只有对应 key 处于 `InProgress` 时才接受该结果；成功后写入 per-key topic 的 validator
    /// transaction pool 并转为 `Finished`。
    pub fn process_quorum_certified_update(
        &mut self,
        issuer_level_repr: QuorumCertifiedUpdate,
    ) -> Result<()> {
        let key_level_update =
            KeyLevelUpdate::try_from_issuer_level_repr(&issuer_level_repr.update)
                .context("process_quorum_certified_update failed with repr err")?;
        let issuer = &key_level_update.issuer;
        let issuer_str = String::from_utf8(issuer.clone()).ok();
        let kid = &key_level_update.kid;
        let kid_str = String::from_utf8(kid.clone()).ok();
        info!(
            epoch = self.epoch_state.epoch,
            issuer = issuer_str,
            kid = kid_str,
            base_version = key_level_update.base_version,
            "KeyLevelJWKManager processing certified key-level update."
        );
        let state = self
            .states_by_key
            .entry((issuer.clone(), kid.clone()))
            .or_default();
        match state {
            ConsensusState::InProgress { my_proposal, .. } => {
                let topic = Topic::JWK_CONSENSUS_PER_KEY_MODE {
                    issuer: issuer.clone(),
                    kid: kid.clone(),
                };
                let txn = ValidatorTransaction::ObservedJWKUpdate(issuer_level_repr.clone());
                let vtxn_guard = self.vtxn_pool.put(topic, Arc::new(txn), None);
                *state = ConsensusState::Finished {
                    vtxn_guard,
                    my_proposal: my_proposal.clone(),
                    quorum_certified: issuer_level_repr,
                };
                info!(
                    epoch = self.epoch_state.epoch,
                    issuer = issuer_str,
                    kid = kid_str,
                    base_version = key_level_update.base_version,
                    "certified key-level update accepted."
                );
                Ok(())
            },
            _ => Err(anyhow!(
                "qc update not expected for issuer {:?} in state {}",
                String::from_utf8(issuer.clone()),
                state.name()
            )),
        }
    }
}

#[async_trait::async_trait]
impl TConsensusManager for KeyLevelConsensusManager {
    async fn run(
        self: Box<Self>,
        oidc_providers: Option<SupportedOIDCProviders>,
        observed_jwks: Option<ObservedJWKs>,
        mut jwk_updated_rx: aptos_channel::Receiver<(), ObservedJWKsUpdated>,
        mut rpc_req_rx: aptos_channel::Receiver<
            AccountAddress,
            (AccountAddress, IncomingRpcRequest),
        >,
        close_rx: oneshot::Receiver<oneshot::Sender<()>>,
    ) {
        let mut this = self;
        this.reset_with_on_chain_state(observed_jwks.unwrap_or_default().into_providers_jwks())
            .unwrap();

        let (local_observation_tx, mut local_observation_rx) =
            aptos_channel::new(QueueStyle::KLAST, 100, None);

        this.jwk_observers = oidc_providers
            .unwrap_or_default()
            .into_provider_vec()
            .into_iter()
            .filter_map(|provider| {
                let OIDCProvider { name, config_url } = provider;
                let maybe_issuer = String::from_utf8(name);
                let maybe_config_url = String::from_utf8(config_url);
                match (maybe_issuer, maybe_config_url) {
                    (Ok(issuer), Ok(config_url)) => Some(JWKObserver::spawn(
                        this.epoch_state.epoch,
                        this.my_addr,
                        issuer,
                        config_url,
                        Duration::from_secs(10),
                        local_observation_tx.clone(),
                    )),
                    (maybe_issuer, maybe_config_url) => {
                        warn!(
                            "unable to spawn observer, issuer={:?}, config_url={:?}",
                            maybe_issuer, maybe_config_url
                        );
                        None
                    },
                }
            })
            .collect();

        let mut close_rx = close_rx.into_stream();

        while !this.stopped {
            let handle_result = tokio::select! {
                jwk_updated = jwk_updated_rx.select_next_some() => {
                    let ObservedJWKsUpdated { jwks, .. } = jwk_updated;
                    this.reset_with_on_chain_state(jwks)
                },
                (_sender, msg) = rpc_req_rx.select_next_some() => {
                    this.process_peer_request(msg)
                },
                qc_update = this.qc_update_rx.select_next_some() => {
                    this.process_quorum_certified_update(qc_update)
                },
                (issuer, jwks) = local_observation_rx.select_next_some() => {
                    this.process_new_observation(issuer, jwks)
                },
                ack_tx = close_rx.select_next_some() => {
                    this.tear_down(ack_tx.ok()).await
                }
            };

            if let Err(e) = handle_result {
                error!(
                    epoch = this.epoch_state.epoch,
                    "KeyLevelJWKManager error from handling: {e:#}"
                );
            }
        }
    }
}
