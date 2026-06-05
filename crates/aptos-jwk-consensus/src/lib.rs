// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
//! JWK consensus 运行时入口。
//!
//! 该 crate 负责在 validator 间聚合并认证对 OIDC provider JWK 集合的观测结果，然后把
//! quorum-certified update 写入 validator transaction pool。它只认证“这些 validator 观测并
//! 签名了同一份更新”，不替代链上或共识外对外部身份、issuer 真实性、HTTP 可信度的判断。

use crate::{
    epoch_manager::EpochManager,
    network::{IncomingRpcRequest, NetworkTask},
    network_interface::JWKConsensusNetworkClient,
    types::JWKConsensusMsg,
};
use aptos_channels::aptos_channel;
use aptos_config::config::SafetyRulesConfig;
use aptos_event_notifications::{
    DbBackedOnChainConfig, EventNotificationListener, ReconfigNotificationListener,
};
use aptos_network::application::interface::{NetworkClient, NetworkServiceEvents};
use aptos_types::{
    account_address::AccountAddress,
    jwks::{ObservedJWKs, ObservedJWKsUpdated, SupportedOIDCProviders},
};
use aptos_validator_transaction_pool::VTxnPoolState;
use futures_channel::oneshot;
use tokio::runtime::Runtime;

#[allow(clippy::let_and_return)]
pub fn start_jwk_consensus_runtime(
    my_addr: AccountAddress,
    safety_rules_config: &SafetyRulesConfig,
    network_client: NetworkClient<JWKConsensusMsg>,
    network_service_events: NetworkServiceEvents<JWKConsensusMsg>,
    reconfig_events: ReconfigNotificationListener<DbBackedOnChainConfig>,
    jwk_updated_events: EventNotificationListener,
    vtxn_pool_writer: VTxnPoolState,
) -> Runtime {
    let runtime = aptos_runtimes::spawn_named_runtime("jwk".into(), Some(4));
    let (self_sender, self_receiver) = aptos_channels::new(1_024, &counters::PENDING_SELF_MESSAGES);
    let jwk_consensus_network_client = JWKConsensusNetworkClient::new(network_client);
    let epoch_manager = EpochManager::new(
        my_addr,
        safety_rules_config,
        reconfig_events,
        jwk_updated_events,
        self_sender,
        jwk_consensus_network_client,
        vtxn_pool_writer,
    );
    let (network_task, network_receiver) = NetworkTask::new(network_service_events, self_receiver);
    runtime.spawn(network_task.start());
    runtime.spawn(epoch_manager.start(network_receiver));
    runtime
}

pub mod counters;
pub mod epoch_manager;
pub mod jwk_manager; // TODO: 后续可重命名为 issuer_level_consensus。
pub mod jwk_manager_per_key; // TODO: 后续可重命名为 key_level_consensus。
pub mod jwk_observer;
pub mod mode;
pub mod network;
pub mod network_interface;
pub mod observation_aggregation;
pub mod types;
pub mod update_certifier;

/// per-issuer 与 per-key manager 的共同运行接口。
///
/// `run` 接收 on-chain JWK 更新、peer RPC、observer 本地观测和 close 信号；具体模式决定
/// consensus session key 是 issuer 还是 `(issuer, kid)`。
#[async_trait::async_trait]
trait TConsensusManager: Send + Sync {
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
    );
}
