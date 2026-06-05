// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 共识链上配置的 Rust 表示。
//!
//! 这些配置决定节点在一个 epoch 内使用 Jolteon、DAG、Quorum Store、
//! validator transaction、随机数检查和 execution pool 的方式。它们由链上治理
//! 写入，并被所有 validator 读取；默认值与缺失配置回退必须保持历史回放语义，
//! 否则可能让不同节点在同一 block/round 上采取不同共识或执行路径。

use crate::{block_info::Round, on_chain_config::OnChainConfig};
use anyhow::{format_err, Result};
use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

/// Execution Pool 的默认窗口大小。
///
/// `None` 表示使用旧路径；`Some(n)` 表示共识可同时管理最近 `n` 个待执行块。
pub const DEFAULT_WINDOW_SIZE: Option<u64> = None;
pub const DEFAULT_ENABLED_WINDOW_SIZE: Option<u64> = Some(1);

/// 当前 epoch 的共识算法及关键子开关。
///
/// `quorum_store_enabled` 和 `order_vote_enabled` 会改变 block payload 传播与投票
/// 结构；`DAG` 变体则进入另一套共识驱动逻辑。调用方必须通过枚举变体判断支持
/// 的方法，不能把 Jolteon-only 字段套用到 DAG 上。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum ConsensusAlgorithmConfig {
    Jolteon {
        main: ConsensusConfigV1,
        quorum_store_enabled: bool,
    },
    DAG(DagConsensusConfigV1),
    JolteonV2 {
        main: ConsensusConfigV1,
        quorum_store_enabled: bool,
        order_vote_enabled: bool,
    },
}

impl ConsensusAlgorithmConfig {
    pub fn default_for_genesis() -> Self {
        Self::JolteonV2 {
            main: ConsensusConfigV1::default(),
            quorum_store_enabled: true,
            order_vote_enabled: true,
        }
    }

    pub fn default_with_quorum_store_disabled() -> Self {
        Self::JolteonV2 {
            main: ConsensusConfigV1::default(),
            quorum_store_enabled: false,
            order_vote_enabled: true,
        }
    }

    pub fn default_if_missing() -> Self {
        Self::JolteonV2 {
            main: ConsensusConfigV1::default(),
            quorum_store_enabled: true,
            order_vote_enabled: false,
        }
    }

    pub fn quorum_store_enabled(&self) -> bool {
        match self {
            Self::Jolteon {
                quorum_store_enabled,
                ..
            }
            | Self::JolteonV2 {
                quorum_store_enabled,
                ..
            } => *quorum_store_enabled,
            Self::DAG(_) => true,
        }
    }

    pub fn order_vote_enabled(&self) -> bool {
        match self {
            Self::JolteonV2 {
                order_vote_enabled, ..
            } => *order_vote_enabled,
            _ => false,
        }
    }

    pub fn is_dag_enabled(&self) -> bool {
        match self {
            Self::Jolteon { .. } | Self::JolteonV2 { .. } => false,
            Self::DAG(_) => true,
        }
    }

    pub fn leader_reputation_exclude_round(&self) -> u64 {
        match self {
            Self::Jolteon { main, .. } | Self::JolteonV2 { main, .. } => main.exclude_round,
            _ => unimplemented!("method not supported"),
        }
    }

    pub fn max_failed_authors_to_store(&self) -> usize {
        match self {
            Self::Jolteon { main, .. } | Self::JolteonV2 { main, .. } => {
                main.max_failed_authors_to_store
            },
            _ => unimplemented!("method not supported"),
        }
    }

    pub fn proposer_election_type(&self) -> &ProposerElectionType {
        match self {
            Self::Jolteon { main, .. } => &main.proposer_election_type,
            Self::JolteonV2 { main, .. } => &main.proposer_election_type,
            _ => unimplemented!("method not supported"),
        }
    }

    pub fn unwrap_dag_config_v1(&self) -> &DagConsensusConfigV1 {
        match self {
            Self::DAG(dag) => dag,
            _ => unreachable!("not a dag config"),
        }
    }

    pub fn unwrap_jolteon_config_v1(&self) -> &ConsensusConfigV1 {
        match self {
            Self::Jolteon { main, .. } => main,
            Self::JolteonV2 { main, .. } => main,
            _ => unreachable!("not a jolteon config"),
        }
    }
}

const VTXN_CONFIG_PER_BLOCK_LIMIT_TXN_COUNT_DEFAULT: u64 = 2;
const VTXN_CONFIG_PER_BLOCK_LIMIT_TOTAL_BYTES_DEFAULT: u64 = 2097152; //2MB

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum ValidatorTxnConfig {
    /// 关闭 validator transaction。在 Jolteon 中也意味着不使用 `BlockType::ProposalExt`。
    V0,
    /// 启用 validator transaction，并对每个 block 的数量与总字节数设上限。
    V1 {
        per_block_limit_txn_count: u64,
        per_block_limit_total_bytes: u64,
    },
}

impl ValidatorTxnConfig {
    pub fn default_for_genesis() -> Self {
        Self::V1 {
            per_block_limit_txn_count: VTXN_CONFIG_PER_BLOCK_LIMIT_TXN_COUNT_DEFAULT,
            per_block_limit_total_bytes: VTXN_CONFIG_PER_BLOCK_LIMIT_TOTAL_BYTES_DEFAULT,
        }
    }

    pub fn default_if_missing() -> Self {
        Self::V0
    }

    pub fn default_disabled() -> Self {
        Self::V0
    }

    pub fn default_enabled() -> Self {
        Self::V1 {
            per_block_limit_txn_count: VTXN_CONFIG_PER_BLOCK_LIMIT_TXN_COUNT_DEFAULT,
            per_block_limit_total_bytes: VTXN_CONFIG_PER_BLOCK_LIMIT_TOTAL_BYTES_DEFAULT,
        }
    }

    pub fn enabled(&self) -> bool {
        match self {
            Self::V0 => false,
            Self::V1 { .. } => true,
        }
    }

    pub fn per_block_limit_txn_count(&self) -> u64 {
        match self {
            Self::V0 => 0,
            Self::V1 {
                per_block_limit_txn_count,
                ..
            } => *per_block_limit_txn_count,
        }
    }

    pub fn per_block_limit_total_bytes(&self) -> u64 {
        match self {
            Self::V0 => 0,
            Self::V1 {
                per_block_limit_total_bytes,
                ..
            } => *per_block_limit_total_bytes,
        }
    }
}

/// 链上共识配置。
///
/// 使用版本化 enum 是为了在不破坏历史 BCS 布局的前提下追加字段。新增版本应保留
/// 旧版本访问器的安全回退语义，特别是 quorum store、validator transaction 和
/// randomness check 这类会改变共识消息内容或执行调度的开关。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub enum OnChainConsensusConfig {
    V1(ConsensusConfigV1),
    V2(ConsensusConfigV1),
    V3 {
        alg: ConsensusAlgorithmConfig,
        vtxn: ValidatorTxnConfig,
    },
    V4 {
        alg: ConsensusAlgorithmConfig,
        vtxn: ValidatorTxnConfig,
        // Execution Pool 管理的 block 窗口。
        window_size: Option<u64>,
    },
    V5 {
        alg: ConsensusAlgorithmConfig,
        vtxn: ValidatorTxnConfig,
        // Execution Pool 管理的 block 窗口。
        window_size: Option<u64>,
        // 是否检查某些 block 可跳过随机数生成。该开关会影响共识随机数路径。
        rand_check_enabled: bool,
    },
}

/// 对外暴露配置值的访问层。
///
/// 这里的方法把旧版本、缺失字段和新版本统一成调用方可消费的语义；回退值必须
/// 体现旧链上行为，而不是当前 genesis 默认行为。
impl OnChainConsensusConfig {
    pub fn default_for_genesis() -> Self {
        Self::V5 {
            alg: ConsensusAlgorithmConfig::default_for_genesis(),
            vtxn: ValidatorTxnConfig::default_for_genesis(),
            window_size: DEFAULT_WINDOW_SIZE,
            rand_check_enabled: true,
        }
    }

    /// 最近多少个 round 不计入 leader reputation 统计。
    pub fn leader_reputation_exclude_round(&self) -> u64 {
        match self {
            Self::V1(config) | Self::V2(config) => config.exclude_round,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.leader_reputation_exclude_round()
            },
        }
    }

    /// 是否把执行从共识主流程中解耦。
    pub fn decoupled_execution(&self) -> bool {
        true
    }

    // 将紧邻前序 round 的失败 author 列表裁剪到这个最大长度。
    pub fn max_failed_authors_to_store(&self) -> usize {
        match self {
            Self::V1(config) | Self::V2(config) => config.max_failed_authors_to_store,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.max_failed_authors_to_store()
            },
        }
    }

    // proposer election 使用的算法与参数。
    pub fn proposer_election_type(&self) -> &ProposerElectionType {
        match self {
            Self::V1(config) | Self::V2(config) => &config.proposer_election_type,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.proposer_election_type()
            },
        }
    }

    pub fn quorum_store_enabled(&self) -> bool {
        match self {
            Self::V1(_config) => false,
            Self::V2(_) => true,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.quorum_store_enabled()
            },
        }
    }

    pub fn order_vote_enabled(&self) -> bool {
        match self {
            Self::V1(_config) => false,
            Self::V2(_) => false,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.order_vote_enabled()
            },
        }
    }

    pub fn is_dag_enabled(&self) -> bool {
        match self {
            Self::V1(_) => false,
            Self::V2(_) => false,
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.is_dag_enabled()
            },
        }
    }

    pub fn unwrap_dag_config_v1(&self) -> &DagConsensusConfigV1 {
        match self {
            Self::V1(_) | Self::V2(_) => {
                unreachable!("not a dag config")
            },
            Self::V3 { alg, .. } | Self::V4 { alg, .. } | Self::V5 { alg, .. } => {
                alg.unwrap_dag_config_v1()
            },
        }
    }

    pub fn effective_validator_txn_config(&self) -> ValidatorTxnConfig {
        match self {
            Self::V1(_) | Self::V2(_) => ValidatorTxnConfig::default_disabled(),
            Self::V3 { vtxn, .. } | Self::V4 { vtxn, .. } | Self::V5 { vtxn, .. } => vtxn.clone(),
        }
    }

    pub fn is_vtxn_enabled(&self) -> bool {
        self.effective_validator_txn_config().enabled()
    }

    pub fn disable_validator_txns(&mut self) {
        match self {
            Self::V1(_) | Self::V2(_) => {
                // 旧版本不支持 vtxn，保持 no-op 以避免改变历史配置语义。
            },
            Self::V3 { vtxn, .. } | Self::V4 { vtxn, .. } | Self::V5 { vtxn, .. } => {
                *vtxn = ValidatorTxnConfig::V0;
            },
        }
    }

    pub fn enable_validator_txns(&mut self) {
        let new_self = match std::mem::take(self) {
            Self::V1(config) => Self::V5 {
                alg: ConsensusAlgorithmConfig::JolteonV2 {
                    main: config,
                    quorum_store_enabled: false,
                    order_vote_enabled: false,
                },
                vtxn: ValidatorTxnConfig::default_enabled(),
                window_size: DEFAULT_WINDOW_SIZE,
                rand_check_enabled: true,
            },
            Self::V2(config) => Self::V5 {
                alg: ConsensusAlgorithmConfig::JolteonV2 {
                    main: config,
                    quorum_store_enabled: true,
                    order_vote_enabled: false,
                },
                vtxn: ValidatorTxnConfig::default_enabled(),
                window_size: DEFAULT_WINDOW_SIZE,
                rand_check_enabled: true,
            },
            Self::V3 {
                vtxn: ValidatorTxnConfig::V0,
                alg,
            } => Self::V5 {
                alg,
                vtxn: ValidatorTxnConfig::default_enabled(),
                window_size: DEFAULT_WINDOW_SIZE,
                rand_check_enabled: true,
            },
            Self::V4 {
                alg,
                vtxn: ValidatorTxnConfig::V0,
                window_size,
            } => Self::V4 {
                alg,
                vtxn: ValidatorTxnConfig::default_enabled(),
                window_size,
            },
            Self::V5 {
                alg,
                vtxn: ValidatorTxnConfig::V0,
                window_size,
                rand_check_enabled: rand_check,
            } => Self::V5 {
                alg,
                vtxn: ValidatorTxnConfig::default_enabled(),
                window_size,
                rand_check_enabled: rand_check,
            },
            item @ Self::V3 {
                vtxn: ValidatorTxnConfig::V1 { .. },
                ..
            } => item,
            item @ Self::V4 {
                vtxn: ValidatorTxnConfig::V1 { .. },
                ..
            } => item,
            item @ Self::V5 {
                vtxn: ValidatorTxnConfig::V1 { .. },
                ..
            } => item,
        };
        *self = new_self;
    }

    pub fn window_size(&self) -> Option<u64> {
        match self {
            Self::V1(_) | Self::V2(_) | Self::V3 { .. } => None,
            Self::V4 { window_size, .. } | Self::V5 { window_size, .. } => *window_size,
        }
    }

    pub fn rand_check_enabled(&self) -> bool {
        match self {
            Self::V1(_) | Self::V2(_) | Self::V3 { .. } | Self::V4 { .. } => false,
            Self::V5 {
                rand_check_enabled: rand_check,
                ..
            } => *rand_check,
        }
    }

    pub fn disable_rand_check(&mut self) {
        match self {
            Self::V5 {
                rand_check_enabled, ..
            } => {
                *rand_check_enabled = false;
            },
            _ => {
                // 旧版本不支持 rand_check，保持 no-op 以避免改变历史配置语义。
            },
        }
    }
}

/// 链上配置尚未初始化时的回退值。
///
/// TODO: 可考虑重命名为 `default_if_missing()` 以和其他配置保持一致。
impl Default for OnChainConsensusConfig {
    fn default() -> Self {
        Self::V4 {
            alg: ConsensusAlgorithmConfig::default_if_missing(),
            vtxn: ValidatorTxnConfig::default_if_missing(),
            window_size: DEFAULT_WINDOW_SIZE,
        }
    }
}

impl OnChainConfig for OnChainConsensusConfig {
    const MODULE_IDENTIFIER: &'static str = "consensus_config";
    const TYPE_IDENTIFIER: &'static str = "ConsensusConfig";

    /// Move 资源形如：
    /// ```ignore
    /// struct AptosConsensusConfig has copy, drop, store {
    ///    config: vector<u8>,
    /// }
    /// ```
    /// 因此需要两轮 BCS 反序列化：先取出 `vector<u8>`，再解出
    /// `OnChainConsensusConfig`。
    fn deserialize_into_config(bytes: &[u8]) -> Result<Self> {
        let raw_bytes: Vec<u8> = bcs::from_bytes(bytes)?;
        bcs::from_bytes(&raw_bytes)
            .map_err(|e| format_err!("[on-chain config] Failed to deserialize into config: {}", e))
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ConsensusConfigV1 {
    pub decoupled_execution: bool,
    // 已废弃且未使用；framework_upgrade 测试依赖 YAML 字段名，不能轻易改名。
    pub back_pressure_limit: u64,
    pub exclude_round: u64,
    pub proposer_election_type: ProposerElectionType,
    pub max_failed_authors_to_store: usize,
}

impl Default for ConsensusConfigV1 {
    fn default() -> Self {
        Self {
            decoupled_execution: true,
            back_pressure_limit: 10,
            exclude_round: 40,
            max_failed_authors_to_store: 10,
            proposer_election_type: ProposerElectionType::LeaderReputation(
                LeaderReputationType::ProposerAndVoterV2(ProposerAndVoterConfig {
                    active_weight: 1000,
                    inactive_weight: 10,
                    failed_weight: 1,
                    failure_threshold_percent: 10, // = 10%
                    // 每个 round 只有一个 proposer，但有大量 validator 投票统计。
                    // proposer 窗口需要显著更大，才能积累足够有用的样本。
                    proposer_window_num_validators_multiplier: 10,
                    voter_window_num_validators_multiplier: 1,
                    weight_by_voting_power: true,
                    use_history_from_previous_epoch_max_count: 5,
                }),
            ),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")] // 嵌套 enum 不能可靠使用 `tag = "type"`，BCS 也不支持。
pub enum ProposerElectionType {
    // 选择最小 PeerId 作为 proposer，并按参数连续出块若干 round。
    FixedProposer(u32),
    // 轮转 proposer，并按参数连续出块若干 round。
    RotatingProposer(u32),
    // 基于已提交历史的 proposer election。
    LeaderReputation(LeaderReputationType),
    // 为指定 round 预设 proposer；未指定时回退到默认 proposer。
    RoundProposer(HashMap<Round, AccountAddress>),
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LeaderReputationType {
    // 根据节点在 proposer round 的成败以及是否投票来选择 proposer。
    // Version 1:
    // * 从较旧端取 reputation window
    // * 使用简单且可预测的 seed
    ProposerAndVoter(ProposerAndVoterConfig),
    // Version 2:
    // * 从较新端取 reputation window
    // * 使用基于 root hash 的不可预测 seed
    ProposerAndVoterV2(ProposerAndVoterConfig),
}

impl LeaderReputationType {
    pub fn use_root_hash_for_seed(&self) -> bool {
        // all versions after V1 should use root hash
        !matches!(self, Self::ProposerAndVoter(_))
    }

    pub fn use_reputation_window_from_stale_end(&self) -> bool {
        // all versions after V1 shouldn't use from stale end
        matches!(self, Self::ProposerAndVoter(_))
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ProposerAndVoterConfig {
    // Selection weight for active validators with proposer failures below threshold
    pub active_weight: u64,
    // Selection weight for inactive validators with proposer failures below threshold
    pub inactive_weight: u64,
    // Selection weight for validators with proposer failures above threshold
    pub failed_weight: u64,
    // Thresholed of failures in the rounds validator was selected to be proposer
    // integer values representing percentages, i.e. 12 is 12%.
    pub failure_threshold_percent: u32,
    // Window into history considered for proposer statistics, multiplier
    // on top of number of validators
    pub proposer_window_num_validators_multiplier: usize,
    // Window into history considered for votre statistics, multiplier
    // on top of number of validators
    pub voter_window_num_validators_multiplier: usize,
    // Flag whether to use voting power as multiplier to the weights
    pub weight_by_voting_power: bool,
    // Flag whether to use history from previous epoch (0 if not),
    // representing a number of historical epochs (beyond the current one)
    // to consider.
    pub use_history_from_previous_epoch_max_count: u32,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AnchorElectionMode {
    RoundRobin,
    LeaderReputation(LeaderReputationType),
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct DagConsensusConfigV1 {
    pub dag_ordering_causal_history_window: usize,
    pub anchor_election_mode: AnchorElectionMode,
}

impl Default for DagConsensusConfigV1 {
    /// It is primarily used as `default_if_missing()`.
    fn default() -> Self {
        Self {
            dag_ordering_causal_history_window: 10,
            anchor_election_mode: AnchorElectionMode::LeaderReputation(
                LeaderReputationType::ProposerAndVoterV2(ProposerAndVoterConfig {
                    active_weight: 1000,
                    inactive_weight: 10,
                    failed_weight: 1,
                    failure_threshold_percent: 10,
                    proposer_window_num_validators_multiplier: 10,
                    voter_window_num_validators_multiplier: 1,
                    weight_by_voting_power: true,
                    use_history_from_previous_epoch_max_count: 5,
                }),
            ),
        }
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::on_chain_config::{InMemoryOnChainConfig, OnChainConfigPayload};

    #[test]
    fn test_config_yaml_serialization() {
        let config = OnChainConsensusConfig::default();
        let s = serde_yaml::to_string(&config).unwrap();

        serde_yaml::from_str::<OnChainConsensusConfig>(&s).unwrap();
    }

    #[test]
    fn test_config_bcs_serialization() {
        let config = OnChainConsensusConfig::default();
        let s = bcs::to_bytes(&config).unwrap();

        bcs::from_bytes::<OnChainConsensusConfig>(&s).unwrap();
    }

    #[test]
    fn test_config_serialization_non_default() {
        let config = OnChainConsensusConfig::V1(ConsensusConfigV1 {
            proposer_election_type: ProposerElectionType::RoundProposer(HashMap::from([(
                1,
                AccountAddress::random(),
            )])),
            ..ConsensusConfigV1::default()
        });

        let s = serde_yaml::to_string(&config).unwrap();
        let result = serde_yaml::from_str::<OnChainConsensusConfig>(&s).unwrap();
        assert!(matches!(
            result.proposer_election_type(),
            ProposerElectionType::RoundProposer(_value)
        ));
    }

    #[test]
    fn test_config_onchain_payload() {
        let consensus_config = OnChainConsensusConfig::V1(ConsensusConfigV1 {
            proposer_election_type: ProposerElectionType::RoundProposer(HashMap::from([(
                1,
                AccountAddress::random(),
            )])),
            ..ConsensusConfigV1::default()
        });

        let mut configs = HashMap::new();
        configs.insert(
            OnChainConsensusConfig::CONFIG_ID,
            // Requires double serialization, check deserialize_into_config for more details
            bcs::to_bytes(&bcs::to_bytes(&consensus_config).unwrap()).unwrap(),
        );

        let payload = OnChainConfigPayload::new(1, InMemoryOnChainConfig::new(configs));

        let result: OnChainConsensusConfig = payload.get().unwrap();
        assert!(matches!(
            result.proposer_election_type(),
            ProposerElectionType::RoundProposer(_value)
        ));
    }
}
