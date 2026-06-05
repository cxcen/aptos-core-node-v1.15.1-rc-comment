// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![forbid(unsafe_code)]

pub mod builder;
pub mod config;
pub mod keys;
pub mod mainnet;

#[cfg(any(test, feature = "testing"))]
pub mod test_utils;

use crate::{builder::GenesisConfiguration, config::ValidatorConfiguration};
use aptos_config::config::{
    HotStateConfig, RocksdbConfigs, StorageDirPaths, BUFFERED_STATE_TARGET_ITEMS,
    DEFAULT_MAX_NUM_NODES_PER_LRU_CACHE_SHARD, NO_OP_STORAGE_PRUNER_CONFIG,
};
use aptos_crypto::ed25519::Ed25519PublicKey;
use aptos_db::AptosDB;
use aptos_framework::ReleaseBundle;
use aptos_storage_interface::DbReaderWriter;
use aptos_temppath::TempPath;
use aptos_types::{
    chain_id::ChainId,
    jwks::patch::IssuerJWK,
    keyless::Groth16VerificationKey,
    on_chain_config::{
        Features, GasScheduleV2, OnChainChunkyDKGConfig, OnChainConsensusConfig,
        OnChainExecutionConfig, OnChainJWKConsensusConfig, OnChainRandomnessConfig,
    },
    transaction::Transaction,
    waypoint::Waypoint,
};
use aptos_vm::aptos_vm::AptosVMBlockExecutor;
use aptos_vm_genesis::Validator;
use std::convert::TryInto;

/// 保存生成 genesis transaction 所需全部片段的对象
#[derive(Clone)]
pub struct GenesisInfo {
    /// 用于标识网络的 ChainId
    chain_id: ChainId,
    /// 用于 mint token 的 key
    root_key: Ed25519PublicKey,
    /// 网络中 validator 的配置集合
    validators: Vec<Validator>,
    /// 已发布的 framework package
    framework: ReleaseBundle,
    /// 已生成的 genesis transaction
    genesis: Option<Transaction>,

    /// 是否允许新 validator 在 genesis 后加入集合
    pub allow_new_validators: bool,
    /// 纪元的持续时间
    pub epoch_duration_secs: u64,
    pub is_test: bool,
    /// 进入 validator set 所需的最小质押
    pub min_stake: u64,
    /// 将提案视为有效所需的最小投票数。
    pub min_voting_threshold: u128,
    /// 进入 validator set 允许的最大质押
    pub max_stake: u64,
    /// 质押 coin 的最小锁定秒数
    pub recurring_lockup_duration_secs: u64,
    /// 创建提案所需的质押数量。
    pub required_proposer_stake: u64,
    /// 每年作为奖励发放的质押百分比 (0-100%)。
    pub rewards_apy_percentage: u64,
    /// 提案投票持续时间，单位为秒。
    pub voting_duration_secs: u64,
    /// 当前 epoch 可新增的总 voting power 百分比。
    pub voting_power_increase_limit: u64,

    pub consensus_config: OnChainConsensusConfig,
    pub execution_config: OnChainExecutionConfig,
    pub gas_schedule: GasScheduleV2,
    pub initial_features_override: Option<Features>,
    pub randomness_config_override: Option<OnChainRandomnessConfig>,
    pub chunky_dkg_config_override: Option<OnChainChunkyDKGConfig>,
    pub jwk_consensus_config_override: Option<OnChainJWKConsensusConfig>,
    pub initial_jwks: Vec<IssuerJWK>,
    pub keyless_groth16_vk: Option<Groth16VerificationKey>,
}

impl GenesisInfo {
    pub fn new(
        chain_id: ChainId,
        root_key: Ed25519PublicKey,
        configs: Vec<ValidatorConfiguration>,
        framework: ReleaseBundle,
        genesis_config: &GenesisConfiguration,
    ) -> anyhow::Result<GenesisInfo> {
        let mut validators = Vec::new();

        for config in configs {
            validators.push(config.try_into()?)
        }

        Ok(GenesisInfo {
            chain_id,
            root_key,
            validators,
            framework,
            genesis: None,
            allow_new_validators: genesis_config.allow_new_validators,
            epoch_duration_secs: genesis_config.epoch_duration_secs,
            is_test: genesis_config.is_test,
            min_stake: genesis_config.min_stake,
            min_voting_threshold: genesis_config.min_voting_threshold,
            max_stake: genesis_config.max_stake,
            recurring_lockup_duration_secs: genesis_config.recurring_lockup_duration_secs,
            required_proposer_stake: genesis_config.required_proposer_stake,
            rewards_apy_percentage: genesis_config.rewards_apy_percentage,
            voting_duration_secs: genesis_config.voting_duration_secs,
            voting_power_increase_limit: genesis_config.voting_power_increase_limit,
            consensus_config: genesis_config.consensus_config.clone(),
            execution_config: genesis_config.execution_config.clone(),
            gas_schedule: genesis_config.gas_schedule.clone(),
            initial_features_override: genesis_config.initial_features_override.clone(),
            randomness_config_override: genesis_config.randomness_config_override.clone(),
            chunky_dkg_config_override: genesis_config.chunky_dkg_config_override.clone(),
            jwk_consensus_config_override: genesis_config.jwk_consensus_config_override.clone(),
            initial_jwks: genesis_config.initial_jwks.clone(),
            keyless_groth16_vk: genesis_config.keyless_groth16_vk.clone(),
        })
    }

    pub fn get_genesis(&mut self) -> &Transaction {
        if let Some(ref genesis) = self.genesis {
            genesis
        } else {
            self.genesis = Some(self.generate_genesis_txn());
            self.genesis.as_ref().unwrap()
        }
    }

    fn generate_genesis_txn(&self) -> Transaction {
        aptos_vm_genesis::encode_genesis_transaction(
            self.root_key.clone(),
            &self.validators,
            &self.framework,
            self.chain_id,
            &aptos_vm_genesis::GenesisConfiguration {
                allow_new_validators: self.allow_new_validators,
                epoch_duration_secs: self.epoch_duration_secs,
                is_test: true,
                min_stake: self.min_stake,
                min_voting_threshold: self.min_voting_threshold,
                max_stake: self.max_stake,
                recurring_lockup_duration_secs: self.recurring_lockup_duration_secs,
                required_proposer_stake: self.required_proposer_stake,
                rewards_apy_percentage: self.rewards_apy_percentage,
                voting_duration_secs: self.voting_duration_secs,
                voting_power_increase_limit: self.voting_power_increase_limit,
                employee_vesting_start: 1663456089,
                employee_vesting_period_duration: 5 * 60, // 5 分钟
                initial_features_override: self.initial_features_override.clone(),
                randomness_config_override: self.randomness_config_override.clone(),
                chunky_dkg_config_override: self.chunky_dkg_config_override.clone(),
                jwk_consensus_config_override: self.jwk_consensus_config_override.clone(),
                initial_jwks: self.initial_jwks.clone(),
                keyless_groth16_vk: self.keyless_groth16_vk.clone(),
            },
            &self.consensus_config,
            &self.execution_config,
            &self.gas_schedule,
        )
    }

    pub fn generate_waypoint(&mut self) -> anyhow::Result<Waypoint> {
        let genesis = self.get_genesis();
        let path = TempPath::new();
        let aptosdb = AptosDB::open(
            StorageDirPaths::from_path(path),
            /* readonly = */ false,
            NO_OP_STORAGE_PRUNER_CONFIG,
            RocksdbConfigs::default(),
            BUFFERED_STATE_TARGET_ITEMS,
            DEFAULT_MAX_NUM_NODES_PER_LRU_CACHE_SHARD,
            /* internal_indexer_db = */ None,
            HotStateConfig::default(),
        )?;
        let db_rw = DbReaderWriter::new(aptosdb);
        aptos_executor::db_bootstrapper::generate_waypoint::<AptosVMBlockExecutor>(&db_rw, genesis)
    }
}
