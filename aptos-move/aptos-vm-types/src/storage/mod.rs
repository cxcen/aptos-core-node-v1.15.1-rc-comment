// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! VM 输出进入 storage 前使用的 gas 与限制配置。
//!
//! `StorageGasParameters` 把 IO pricing、disk space pricing 和 change set 限制组合在一起。
//! 执行阶段先生成 `VMOutput`/`VMChangeSet`，再用这里的配置校验 write set、events 和物化大小，
//! 并填充 state value metadata 中的 storage deposit。这里不提交数据，只为 executor/storage
//! 边界提供一致的计费和上限口径。

use crate::storage::{
    change_set_configs::ChangeSetConfigs, io_pricing::IoPricing, space_pricing::DiskSpacePricing,
};
use aptos_gas_schedule::{AptosGasParameters, InitialGasSchedule, LATEST_GAS_FEATURE_VERSION};
use aptos_types::{
    on_chain_config::{ConfigStorage, Features},
    state_store::state_key::StateKey,
};
use bytes::Bytes;
use std::fmt::Debug;

pub mod change_set_configs;
pub mod io_pricing;
pub mod space_pricing;

#[derive(Clone, Debug)]
pub struct StorageGasParameters {
    pub io_pricing: IoPricing,
    pub space_pricing: DiskSpacePricing,
    pub change_set_configs: ChangeSetConfigs,
}

impl StorageGasParameters {
    pub fn new(
        gas_feature_version: u64,
        features: &Features,
        gas_params: &AptosGasParameters,
        config_storage: &impl ConfigStorage,
    ) -> Self {
        Self::new_impl(
            gas_feature_version,
            features,
            gas_params,
            config_storage,
            ChangeSetConfigs::new(gas_feature_version, gas_params),
        )
    }

    pub fn unlimited() -> Self {
        Self::new_impl(
            LATEST_GAS_FEATURE_VERSION,
            &Features::default(),
            &AptosGasParameters::zeros(), // 不收费。
            &DummyConfigStorage,
            ChangeSetConfigs::unlimited_at_gas_feature_version(LATEST_GAS_FEATURE_VERSION), // 不限制。
        )
    }

    pub fn latest() -> Self {
        Self::new(
            LATEST_GAS_FEATURE_VERSION,
            &Features::default(),
            &AptosGasParameters::initial(),
            &DummyConfigStorage,
        )
    }

    fn new_impl(
        gas_feature_version: u64,
        features: &Features,
        gas_params: &AptosGasParameters,
        config_storage: &impl ConfigStorage,
        change_set_configs: ChangeSetConfigs,
    ) -> Self {
        let io_pricing = IoPricing::new(gas_feature_version, gas_params, config_storage);
        let space_pricing = DiskSpacePricing::new(gas_feature_version, features);

        Self {
            io_pricing,
            space_pricing,
            change_set_configs,
        }
    }
}

struct DummyConfigStorage;

impl ConfigStorage for DummyConfigStorage {
    fn fetch_config_bytes(&self, _state_key: &StateKey) -> Option<Bytes> {
        unreachable!("Not supposed to be called from latest() / tests.")
    }
}
