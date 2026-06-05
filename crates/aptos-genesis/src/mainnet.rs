// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{builder::GenesisConfiguration, config::ValidatorConfiguration};
use aptos_config::config::{
    HotStateConfig, RocksdbConfigs, StorageDirPaths, BUFFERED_STATE_TARGET_ITEMS,
    DEFAULT_MAX_NUM_NODES_PER_LRU_CACHE_SHARD, NO_OP_STORAGE_PRUNER_CONFIG,
};
use aptos_db::AptosDB;
use aptos_framework::ReleaseBundle;
use aptos_storage_interface::DbReaderWriter;
use aptos_temppath::TempPath;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{
        Features, OnChainChunkyDKGConfig, OnChainJWKConsensusConfig, OnChainRandomnessConfig,
    },
    transaction::Transaction,
    waypoint::Waypoint,
};
use aptos_vm::aptos_vm::AptosVMBlockExecutor;
use aptos_vm_genesis::{AccountBalance, EmployeePool, ValidatorWithCommissionRate};

/// 保存生成 genesis transaction 所需全部片段的对象
#[derive(Clone)]
pub struct MainnetGenesisInfo {
    /// 用于标识网络的 ChainId
    chain_id: ChainId,
    /// 已发布的 framework package
    framework: ReleaseBundle,
    /// 已生成的 genesis transaction
    genesis: Option<Transaction>,

    /// 纪元的持续时间
    pub epoch_duration_secs: u64,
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

    // 主网专用字段。
    /// 初始账户和余额。
    accounts: Vec<AccountBalance>,
    /// 员工 vesting 配置。
    employee_vesting_accounts: Vec<EmployeePool>,
    /// 将加入 genesis validator set 的 validator 配置集合。
    validators: Vec<ValidatorWithCommissionRate>,
    /// 员工 vesting 开始的时间戳，单位为秒。
    employee_vesting_start: u64,
    /// 每个 vesting 周期的持续时间，单位为秒。
    employee_vesting_period_duration: u64,
    /// 可选的 feature vec，用于替换默认值。
    initial_features_override: Option<Features>,
    /// 可选的 randomness 配置，用于替换 `OnChainRandomnessConfig::default_for_genesis()`。
    randomness_config_override: Option<OnChainRandomnessConfig>,
    /// 可选的 chunky DKG 配置，用于替换 `OnChainChunkyDKGConfig::default_for_genesis()`。
    chunky_dkg_config_override: Option<OnChainChunkyDKGConfig>,
    /// 可选配置，用于替换 `OnChainJWKConsensusConfig::default_for_genesis()`。
    jwk_consensus_config_override: Option<OnChainJWKConsensusConfig>,
}

impl MainnetGenesisInfo {
    pub fn new(
        chain_id: ChainId,
        accounts: Vec<AccountBalance>,
        employee_vesting_accounts: Vec<EmployeePool>,
        validators: Vec<ValidatorConfiguration>,
        framework: ReleaseBundle,
        genesis_config: &GenesisConfiguration,
    ) -> anyhow::Result<MainnetGenesisInfo> {
        let employee_vesting_start = genesis_config
            .employee_vesting_start
            .expect("Employee vesting start time (in secs) needs to be provided");
        let employee_vesting_period_duration = genesis_config
            .employee_vesting_period_duration
            .expect("Employee vesting period duration (in secs) needs to be provided");

        Ok(MainnetGenesisInfo {
            chain_id,
            accounts,
            employee_vesting_accounts,
            validators: validators
                .into_iter()
                .map(|v| ValidatorWithCommissionRate::try_from(v).unwrap())
                .collect(),
            framework,
            genesis: None,
            epoch_duration_secs: genesis_config.epoch_duration_secs,
            min_stake: genesis_config.min_stake,
            min_voting_threshold: genesis_config.min_voting_threshold,
            max_stake: genesis_config.max_stake,
            recurring_lockup_duration_secs: genesis_config.recurring_lockup_duration_secs,
            required_proposer_stake: genesis_config.required_proposer_stake,
            rewards_apy_percentage: genesis_config.rewards_apy_percentage,
            voting_duration_secs: genesis_config.voting_duration_secs,
            voting_power_increase_limit: genesis_config.voting_power_increase_limit,
            employee_vesting_start,
            employee_vesting_period_duration,
            initial_features_override: genesis_config.initial_features_override.clone(),
            randomness_config_override: genesis_config.randomness_config_override.clone(),
            chunky_dkg_config_override: genesis_config.chunky_dkg_config_override.clone(),
            jwk_consensus_config_override: genesis_config.jwk_consensus_config_override.clone(),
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
        aptos_vm_genesis::encode_aptos_mainnet_genesis_transaction(
            &self.accounts,
            &self.employee_vesting_accounts,
            &self.validators,
            &self.framework,
            self.chain_id,
            &aptos_vm_genesis::GenesisConfiguration {
                allow_new_validators: true,
                is_test: false,
                epoch_duration_secs: self.epoch_duration_secs,
                min_stake: self.min_stake,
                min_voting_threshold: self.min_voting_threshold,
                max_stake: self.max_stake,
                recurring_lockup_duration_secs: self.recurring_lockup_duration_secs,
                required_proposer_stake: self.required_proposer_stake,
                rewards_apy_percentage: self.rewards_apy_percentage,
                voting_duration_secs: self.voting_duration_secs,
                voting_power_increase_limit: self.voting_power_increase_limit,
                employee_vesting_start: self.employee_vesting_start,
                employee_vesting_period_duration: self.employee_vesting_period_duration,
                initial_features_override: self.initial_features_override.clone(),
                randomness_config_override: self.randomness_config_override.clone(),
                chunky_dkg_config_override: self.chunky_dkg_config_override.clone(),
                jwk_consensus_config_override: self.jwk_consensus_config_override.clone(),
                initial_jwks: vec![],
                keyless_groth16_vk: None,
            },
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
