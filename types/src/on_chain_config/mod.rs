// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos 链上配置的 Rust 侧公共入口。
//!
//! 这些类型把 `0x1` 下的 Move 资源反序列化为 Rust 配置，并在 epoch
//! 切换后被 VM、共识、执行器、状态同步和 API 读取。这里的默认值和
//! `deserialize_into_config()` 回放兼容语义是安全边界的一部分：缺失配置不能
//! 随意解释成新行为，否则历史交易重放或新旧节点协同会出现分叉风险。

use crate::{
    access_path::AccessPath,
    account_config::CORE_CODE_ADDRESS,
    event::{EventHandle, EventKey},
    state_store::{state_key::StateKey, StateView},
};
use anyhow::{format_err, Result};
use bytes::Bytes;
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::{IdentStr, Identifier},
    language_storage::{StructTag, TypeTag},
    move_resource::{MoveResource, MoveStructType},
};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{collections::HashMap, fmt, fmt::Debug, str::FromStr, sync::Arc};

mod approved_execution_hashes;
mod aptos_features;
mod aptos_version;
mod chain_id;
pub mod chunky_dkg_config;
mod commit_history;
mod consensus_config;
mod execution_config;
mod gas_schedule;
mod jwk_consensus_config;
pub mod randomness_api_v0_config;
mod randomness_config;
mod timed_features;
mod timestamp;
mod transaction_fee;
mod validator_set;

pub use self::{
    approved_execution_hashes::ApprovedExecutionHashes,
    aptos_features::*,
    aptos_version::{
        AptosVersion, APTOS_MAX_KNOWN_VERSION, APTOS_VERSION_2, APTOS_VERSION_3, APTOS_VERSION_4,
    },
    chunky_dkg_config::{ChunkyDKGConfigMoveStruct, ChunkyDKGConfigSeqNum, OnChainChunkyDKGConfig},
    commit_history::CommitHistoryResource,
    consensus_config::{
        AnchorElectionMode, ConsensusAlgorithmConfig, ConsensusConfigV1, DagConsensusConfigV1,
        LeaderReputationType, OnChainConsensusConfig, ProposerAndVoterConfig, ProposerElectionType,
        ValidatorTxnConfig, DEFAULT_ENABLED_WINDOW_SIZE, DEFAULT_WINDOW_SIZE,
    },
    execution_config::{
        BlockGasLimitType, ExecutionConfigV1, ExecutionConfigV2, ExecutionConfigV4,
        ExecutionConfigV7, OnChainExecutionConfig, TransactionDeduperType, TransactionShufflerType,
    },
    gas_schedule::{DiffItem, GasSchedule, GasScheduleV2, StorageGasSchedule},
    jwk_consensus_config::{
        ConfigV1 as JWKConsensusConfigV1, OIDCProvider, OnChainJWKConsensusConfig,
    },
    randomness_config::{
        OnChainRandomnessConfig, RandomnessConfigMoveStruct, RandomnessConfigSeqNum,
    },
    timed_features::{TimedFeatureFlag, TimedFeatureOverride, TimedFeatures, TimedFeaturesBuilder},
    timestamp::CurrentTimeMicroseconds,
    transaction_fee::TransactionFeeBurnCap,
    validator_set::{ConsensusScheme, ValidatorSet},
};

/// 在 Rust 侧注册链上配置时，需要为配置的 Rust 表示实现 `OnChainConfig`，
/// 并把对应 `ConfigID` 纳入配置注册表。`ConfigID` 由地址、模块名和类型名
/// 共同决定，必须与 Move 资源路径保持一致。

#[derive(Copy, Clone, Debug, Eq, Hash, PartialEq)]
pub struct ConfigID(&'static str, &'static str, &'static str);

impl ConfigID {
    pub fn name(&self) -> String {
        self.2.to_string()
    }
}

impl fmt::Display for ConfigID {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "OnChain config ID [address: {}, identifier: {}]",
            self.0, self.1
        )
    }
}

/// 从某个配置载体读取指定 `OnChainConfig` 的抽象接口。
///
/// 共识和执行路径通常通过 `OnChainConfigPayload` 在同一个 epoch 内共享
/// 配置视图，因此 provider 不应在一次 payload 生命周期内改变底层字节语义。
pub trait OnChainConfigProvider: Debug + Clone + Send + Sync + 'static {
    fn get<T: OnChainConfig>(&self) -> Result<T>;
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InMemoryOnChainConfig {
    configs: HashMap<ConfigID, Vec<u8>>,
}

impl InMemoryOnChainConfig {
    pub fn new(configs: HashMap<ConfigID, Vec<u8>>) -> Self {
        Self { configs }
    }
}

impl OnChainConfigProvider for InMemoryOnChainConfig {
    fn get<T: OnChainConfig>(&self) -> Result<T> {
        let bytes = self
            .configs
            .get(&T::CONFIG_ID)
            .ok_or_else(|| format_err!("[on-chain cfg] config not in payload"))?;
        T::deserialize_into_config(bytes)
    }
}

#[derive(Clone, Debug)]
pub struct OnChainConfigPayload<P: OnChainConfigProvider> {
    /// 这批配置所属的 epoch。调用方用它把配置视图和共识/执行状态绑定。
    epoch: u64,
    provider: Arc<P>,
}

impl<P: OnChainConfigProvider> OnChainConfigPayload<P> {
    pub fn new(epoch: u64, provider: P) -> Self {
        Self {
            epoch,
            provider: Arc::new(provider),
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn get<T: OnChainConfig>(&self) -> Result<T> {
        self.provider.get()
    }
}

/// 能按 `StateKey` 读取链上配置原始字节的存储抽象。
pub trait ConfigStorage {
    fn fetch_config_bytes(&self, state_key: &StateKey) -> Option<Bytes>;
}

/// 链上配置 Rust 表示需要实现的 trait。
///
/// 默认假设 Move 资源直接以 BCS 编码为 `Self`。部分配置在 Move 侧以
/// `vector<u8>` 包装真实配置，这类类型必须覆盖 `deserialize_into_config()`，
/// 否则节点会把同一链上字节解释成错误配置。
pub trait OnChainConfig: Send + Sync + DeserializeOwned {
    const ADDRESS: &'static str = "0x1";
    const MODULE_IDENTIFIER: &'static str;
    const TYPE_IDENTIFIER: &'static str;
    const CONFIG_ID: ConfigID = ConfigID(
        Self::ADDRESS,
        Self::MODULE_IDENTIFIER,
        Self::TYPE_IDENTIFIER,
    );

    // 单轮 BCS 反序列化：当 Move 资源布局和 Rust 结构一一对应时使用。
    // 若 Move 侧存的是不透明 `vector<u8>`，具体类型需要额外解包；覆盖实现中
    // 可以调用该函数复用默认逻辑。不能在覆盖实现中直接调用默认
    // `deserialize_into_config()`，那只会递归回覆盖实现本身。
    fn deserialize_default_impl(bytes: &[u8]) -> Result<Self> {
        bcs::from_bytes::<Self>(bytes)
            .map_err(|e| format_err!("[on-chain config] Failed to deserialize into config: {}", e))
    }

    // 将链上字节反序列化为 `Self`。默认走单轮 BCS；包装型配置必须覆盖。
    fn deserialize_into_config(bytes: &[u8]) -> Result<Self> {
        Self::deserialize_default_impl(bytes)
    }

    /// TODO: 如果 `T` 在 Move 侧位于 resource group 中，这个读取路径目前不可用。
    fn fetch_config<T>(storage: &T) -> Option<Self>
    where
        T: ConfigStorage + ?Sized,
    {
        Some(Self::fetch_config_and_bytes(storage)?.0)
    }

    /// 与 [Self::fetch_config] 相同，但同时返回实际参与反序列化的链上字节。
    fn fetch_config_and_bytes<T>(storage: &T) -> Option<(Self, Bytes)>
    where
        T: ConfigStorage + ?Sized,
    {
        let state_key = StateKey::on_chain_config::<Self>().ok()?;
        let bytes = storage.fetch_config_bytes(&state_key)?;
        let config = Self::deserialize_into_config(&bytes).ok()?;
        Some((config, bytes))
    }

    fn address() -> &'static AccountAddress {
        &CORE_CODE_ADDRESS
    }

    fn struct_tag() -> StructTag {
        struct_tag_for_config(Self::CONFIG_ID)
    }
}

impl<S: StateView> ConfigStorage for S {
    fn fetch_config_bytes(&self, state_key: &StateKey) -> Option<Bytes> {
        self.get_state_value(state_key)
            .ok()?
            .map(|s| s.bytes().clone())
    }
}

pub fn new_epoch_event_key() -> EventKey {
    EventKey::new(2, CORE_CODE_ADDRESS)
}

pub fn new_epoch_event_type_tag() -> TypeTag {
    TypeTag::from_str("0x1::reconfiguration::NewEpoch").expect("cannot fail")
}

pub fn access_path_for_config(config_id: ConfigID) -> anyhow::Result<AccessPath> {
    let struct_tag = struct_tag_for_config(config_id);
    Ok(AccessPath::new(
        CORE_CODE_ADDRESS,
        AccessPath::resource_path_vec(struct_tag)?,
    ))
}

pub fn struct_tag_for_config(config_id: ConfigID) -> StructTag {
    StructTag {
        address: CORE_CODE_ADDRESS,
        module: Identifier::new(config_id.1).expect("fail to make identifier"),
        name: Identifier::new(config_id.2).expect("fail to make identifier"),
        type_args: vec![],
    }
}

#[derive(Debug, Deserialize, Serialize)]
pub struct ConfigurationResource {
    epoch: u64,
    /// 最近一次 reconfiguration 的 Unix epoch 时间戳，单位为微秒。
    last_reconfiguration_time: u64,
    events: EventHandle,
}

impl ConfigurationResource {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// 返回最近一次 reconfiguration 的 Unix epoch 时间戳，单位为微秒。
    pub fn last_reconfiguration_time_micros(&self) -> u64 {
        self.last_reconfiguration_time
    }

    pub fn events(&self) -> &EventHandle {
        &self.events
    }

    #[cfg(feature = "fuzzing")]
    pub fn bump_epoch_for_test(&self) -> Self {
        let epoch = self.epoch + 1;
        let last_reconfiguration_time = self.last_reconfiguration_time + 1;
        let mut events = self.events.clone();
        *events.count_mut() += 1;

        Self {
            epoch,
            last_reconfiguration_time,
            events,
        }
    }

    #[cfg(feature = "fuzzing")]
    pub fn set_last_reconfiguration_time_for_test(&mut self, last_reconfiguration_time: u64) {
        self.last_reconfiguration_time = last_reconfiguration_time;
    }
}

#[cfg(feature = "fuzzing")]
impl Default for ConfigurationResource {
    fn default() -> Self {
        Self {
            epoch: 0,
            last_reconfiguration_time: 0,
            events: EventHandle::new(EventKey::new(16, CORE_CODE_ADDRESS), 0),
        }
    }
}

impl MoveStructType for ConfigurationResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("reconfiguration");
    const STRUCT_NAME: &'static IdentStr = ident_str!("Configuration");
}

impl MoveResource for ConfigurationResource {}

impl OnChainConfig for ConfigurationResource {
    const MODULE_IDENTIFIER: &'static str = "reconfiguration";
    const TYPE_IDENTIFIER: &'static str = "Configuration";
}
