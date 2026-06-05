// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    jwk_manager::IssuerLevelConsensusManager,
    jwk_manager_per_key::KeyLevelConsensusManager,
    network::{IncomingRpcRequest, NetworkReceivers, NetworkSender},
    network_interface::JWKConsensusNetworkClient,
    types::JWKConsensusMsg,
    update_certifier::UpdateCertifier,
    TConsensusManager,
};
use anyhow::{anyhow, Result};
use aptos_bounded_executor::BoundedExecutor;
use aptos_channels::{aptos_channel, message_queues::QueueStyle};
use aptos_config::config::SafetyRulesConfig;
use aptos_consensus_types::common::Author;
use aptos_event_notifications::{
    EventNotification, EventNotificationListener, ReconfigNotification,
    ReconfigNotificationListener,
};
use aptos_logger::{error, info};
use aptos_network::{application::interface::NetworkClient, protocols::network::Event};
use aptos_reliable_broadcast::ReliableBroadcast;
use aptos_safety_rules::{safety_rules_manager::storage, PersistentSafetyStorage};
use aptos_types::{
    account_address::AccountAddress,
    epoch_state::EpochState,
    jwks,
    jwks::{ObservedJWKs, ObservedJWKsUpdated, SupportedOIDCProviders},
    on_chain_config::{
        FeatureFlag, Features, OnChainConfigPayload, OnChainConfigProvider, OnChainConsensusConfig,
        OnChainJWKConsensusConfig, ValidatorSet,
    },
};
use aptos_validator_transaction_pool::VTxnPoolState;
use futures::StreamExt;
use futures_channel::oneshot;
use std::{sync::Arc, time::Duration};
use tokio_retry::strategy::ExponentialBackoff;

pub struct EpochManager<P: OnChainConfigProvider> {
    // 当前 validator 与 epoch 元数据。
    my_addr: AccountAddress,
    epoch_state: Option<Arc<EpochState>>,

    // consensus signing key 的持久化存储入口。
    key_storage: PersistentSafetyStorage,

    // 订阅的 reconfig 与 on-chain JWK updated 事件。
    reconfig_events: ReconfigNotificationListener<P>,
    jwk_updated_events: EventNotificationListener,

    // 发送给当前 JWK manager 的事件/RPC/关闭通道；跨 epoch 会被重建。
    jwk_updated_event_txs: Option<aptos_channel::Sender<(), ObservedJWKsUpdated>>,
    jwk_rpc_msg_tx:
        Option<aptos_channel::Sender<AccountAddress, (AccountAddress, IncomingRpcRequest)>>,
    jwk_manager_close_tx: Option<oneshot::Sender<oneshot::Sender<()>>>,

    // validator network 与 self-RPC 工具。
    self_sender: aptos_channels::Sender<Event<JWKConsensusMsg>>,
    network_sender: JWKConsensusNetworkClient<NetworkClient<JWKConsensusMsg>>,

    // 认证更新写入 validator transaction pool 的句柄。
    vtxn_pool: VTxnPoolState,
}

impl<P: OnChainConfigProvider> EpochManager<P> {
    pub fn new(
        my_addr: AccountAddress,
        safety_rules_config: &SafetyRulesConfig,
        reconfig_events: ReconfigNotificationListener<P>,
        jwk_updated_events: EventNotificationListener,
        self_sender: aptos_channels::Sender<Event<JWKConsensusMsg>>,
        network_sender: JWKConsensusNetworkClient<NetworkClient<JWKConsensusMsg>>,
        vtxn_pool: VTxnPoolState,
    ) -> Self {
        Self {
            my_addr,
            key_storage: storage(safety_rules_config),
            epoch_state: None,
            reconfig_events,
            jwk_updated_events,
            self_sender,
            network_sender,
            vtxn_pool,
            jwk_updated_event_txs: None,
            jwk_rpc_msg_tx: None,
            jwk_manager_close_tx: None,
        }
    }

    /// 收到新的 RPC request 时，如果 epoch 匹配且 manager 存活，就转发给 JWK consensus manager。
    fn process_rpc_request(
        &mut self,
        peer_id: Author,
        rpc_request: IncomingRpcRequest,
    ) -> Result<()> {
        if Some(rpc_request.msg.epoch()) == self.epoch_state.as_ref().map(|s| s.epoch) {
            if let Some(tx) = &self.jwk_rpc_msg_tx {
                let _ = tx.push(peer_id, (peer_id, rpc_request));
            }
        }
        Ok(())
    }

    /// 收到 on-chain JWK updated event 时，如果 manager 存活，就转发给它重置本地状态。
    fn process_onchain_event(&mut self, notification: EventNotification) -> Result<()> {
        let EventNotification {
            subscribed_events, ..
        } = notification;
        for event in subscribed_events {
            if let Ok(jwk_event) = ObservedJWKsUpdated::try_from(&event) {
                if let Some(tx) = self.jwk_updated_event_txs.as_ref() {
                    let _ = tx.push((), jwk_event);
                }
            }
        }
        Ok(())
    }

    pub async fn start(mut self, mut network_receivers: NetworkReceivers) {
        self.await_reconfig_notification().await;
        loop {
            let handle_result = tokio::select! {
                reconfig_notification = self.reconfig_events.select_next_some() => {
                    self.on_new_epoch(reconfig_notification).await
                },
                event = self.jwk_updated_events.select_next_some() => {
                    self.process_onchain_event(event)
                },
                (peer, rpc_request) = network_receivers.rpc_rx.select_next_some() => {
                    self.process_rpc_request(peer, rpc_request)
                }
            };

            if let Err(e) = handle_result {
                error!("{}", e);
            }
        }
    }

    async fn await_reconfig_notification(&mut self) {
        let reconfig_notification = self
            .reconfig_events
            .next()
            .await
            .expect("Reconfig sender dropped, unable to start new epoch");
        self.start_new_epoch(reconfig_notification.on_chain_configs)
            .await
            .unwrap();
    }

    async fn start_new_epoch(&mut self, payload: OnChainConfigPayload<P>) -> Result<()> {
        let validator_set: ValidatorSet = payload
            .get()
            .expect("failed to get ValidatorSet from payload");

        let epoch_state = Arc::new(EpochState::new(payload.epoch(), (&validator_set).into()));
        self.epoch_state = Some(epoch_state.clone());
        let my_index = epoch_state
            .verifier
            .address_to_validator_index()
            .get(&self.my_addr)
            .copied();

        info!(
            epoch = epoch_state.epoch,
            "EpochManager starting new epoch."
        );

        let features = payload.get::<Features>().unwrap_or_default();
        let jwk_consensus_config = payload.get::<OnChainJWKConsensusConfig>();
        let onchain_observed_jwks = payload.get::<ObservedJWKs>().ok();
        let onchain_consensus_config = payload.get::<OnChainConsensusConfig>().unwrap_or_default();

        let (jwk_manager_should_run, oidc_providers) = match jwk_consensus_config {
            Ok(config) => {
                let should_run =
                    config.jwk_consensus_enabled() && onchain_consensus_config.is_vtxn_enabled();
                let providers = config
                    .oidc_providers_cloned()
                    .into_iter()
                    .map(jwks::OIDCProvider::from)
                    .collect();
                (should_run, Some(SupportedOIDCProviders { providers }))
            },
            Err(_) => {
                // TODO: 对应 framework 变更发布后，可移除这个兼容旧 on-chain config 的分支。
                let should_run = features.is_enabled(FeatureFlag::JWK_CONSENSUS)
                    && onchain_consensus_config.is_vtxn_enabled();
                let providers = payload.get::<SupportedOIDCProviders>().ok();
                (should_run, providers)
            },
        };

        if jwk_manager_should_run && my_index.is_some() {
            info!(epoch = epoch_state.epoch, "JWKManager starting.");
            let network_sender = NetworkSender::new(
                self.my_addr,
                self.network_sender.clone(),
                self.self_sender.clone(),
            );
            let rb = ReliableBroadcast::new(
                "jwk_consensus",
                self.my_addr,
                epoch_state.verifier.get_ordered_account_addresses(),
                Arc::new(network_sender),
                ExponentialBackoff::from_millis(5),
                aptos_time_service::TimeService::real(),
                Duration::from_millis(1000),
                BoundedExecutor::new(8, tokio::runtime::Handle::current()),
            );
            let my_pk = epoch_state
                .verifier
                .get_public_key(&self.my_addr)
                .ok_or_else(|| anyhow!("my pk not found in validator set"))?;
            let my_sk = self.key_storage.consensus_sk_by_pk(my_pk).map_err(|e| {
                anyhow!("jwk-consensus new epoch handling failed with consensus sk lookup err: {e}")
            })?;
            let (jwk_event_tx, jwk_event_rx) = aptos_channel::new(QueueStyle::KLAST, 1, None);
            self.jwk_updated_event_txs = Some(jwk_event_tx);
            let (jwk_rpc_msg_tx, jwk_rpc_msg_rx) = aptos_channel::new(QueueStyle::FIFO, 100, None);

            let (jwk_manager_close_tx, jwk_manager_close_rx) = oneshot::channel();
            self.jwk_rpc_msg_tx = Some(jwk_rpc_msg_tx);
            self.jwk_manager_close_tx = Some(jwk_manager_close_tx);
            let jwk_consensus_manager: Box<dyn TConsensusManager> =
                if features.is_enabled(FeatureFlag::JWK_CONSENSUS_PER_KEY_MODE) {
                    Box::new(KeyLevelConsensusManager::new(
                        Arc::new(my_sk),
                        self.my_addr,
                        epoch_state.clone(),
                        rb,
                        self.vtxn_pool.clone(),
                    ))
                } else {
                    // TODO: 可把 update_certifier 构造移动到 IssuerLevelConsensusManager 内部。
                    let update_certifier = UpdateCertifier::new(rb);
                    Box::new(IssuerLevelConsensusManager::new(
                        Arc::new(my_sk),
                        self.my_addr,
                        epoch_state.clone(),
                        Arc::new(update_certifier),
                        self.vtxn_pool.clone(),
                    ))
                };
            tokio::spawn(jwk_consensus_manager.run(
                oidc_providers,
                onchain_observed_jwks,
                jwk_event_rx,
                jwk_rpc_msg_rx,
                jwk_manager_close_rx,
            ));
            info!(epoch = epoch_state.epoch, "JWKManager spawned.",);
        }
        Ok(())
    }

    async fn on_new_epoch(&mut self, reconfig_notification: ReconfigNotification<P>) -> Result<()> {
        self.shutdown_current_processor().await;
        self.start_new_epoch(reconfig_notification.on_chain_configs)
            .await?;
        Ok(())
    }

    async fn shutdown_current_processor(&mut self) {
        if let Some(tx) = self.jwk_manager_close_tx.take() {
            let (ack_tx, ack_rx) = oneshot::channel();
            let _ = tx.send(ack_tx);
            let _ = ack_rx.await;
        }

        self.jwk_updated_event_txs = None;
    }
}
