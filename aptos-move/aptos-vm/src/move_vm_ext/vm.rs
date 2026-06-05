// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::move_vm_ext::{AptosMoveResolver, SessionExt, SessionId};
use aptos_crypto::HashValue;
use aptos_gas_schedule::{MiscGasParameters, NativeGasParameters, LATEST_GAS_FEATURE_VERSION};
use aptos_native_interface::SafeNativeBuilder;
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{Features, TimedFeaturesBuilder},
};
use aptos_vm_environment::{
    natives::aptos_natives_with_builder,
    prod_configs::{aptos_default_ty_builder, aptos_prod_vm_config},
};
use aptos_vm_types::storage::change_set_configs::ChangeSetConfigs;
use move_vm_runtime::{config::VMConfig, RuntimeEnvironment};

/// genesis 使用的 runtime environment 和 `GenesisMoveVm` 构造器。
///
/// 它把 genesis 所需的 feature、timed feature、native 表和 VM config 固定在同一处，避免
/// genesis session 与生产交易 session 混用配置。
pub struct GenesisRuntimeBuilder {
    chain_id: ChainId,
    features: Features,
    runtime_environment: RuntimeEnvironment,
}

impl GenesisRuntimeBuilder {
    /// 返回可运行 genesis 的 builder。
    pub fn new(chain_id: ChainId) -> Self {
        let features = Features::default();
        let timed_features = TimedFeaturesBuilder::enable_all().build();

        let vm_config = aptos_prod_vm_config(
            chain_id,
            LATEST_GAS_FEATURE_VERSION,
            &features,
            &timed_features,
            aptos_default_ty_builder(true),
        );

        // genesis session 使用 unmetered gas meter，因此 native gas 参数设为 0 即可。
        let mut native_builder = SafeNativeBuilder::new(
            LATEST_GAS_FEATURE_VERSION,
            NativeGasParameters::zeros(),
            MiscGasParameters::zeros(),
            timed_features.clone(),
            features.clone(),
            None,
        );
        let natives = aptos_natives_with_builder(&mut native_builder, false);
        let runtime_environment = RuntimeEnvironment::new_with_config(natives, vm_config);
        Self {
            chain_id,
            features,
            runtime_environment,
        }
    }

    /// 返回所有 genesis session 使用的 runtime environment。
    pub fn build_genesis_runtime_environment(&self) -> RuntimeEnvironment {
        self.runtime_environment.clone()
    }

    /// 返回 genesis 专用 MoveVM 包装。
    pub fn build_genesis_vm(&self) -> GenesisMoveVm {
        GenesisMoveVm {
            chain_id: self.chain_id,
            features: self.features.clone(),
            vm_config: self.runtime_environment.vm_config().clone(),
        }
    }
}

/// 用于运行 genesis 初始化的 MoveVM 包装。
///
/// 该结构只应由 `GenesisRuntimeBuilder` 创建，并只用于 genesis session。genesis 执行仍然产出
/// change set，由调用方决定如何写入初始状态。
pub struct GenesisMoveVm {
    chain_id: ChainId,
    features: Features,
    vm_config: VMConfig,
}

impl GenesisMoveVm {
    /// 返回新的 genesis session。
    pub fn new_genesis_session<'r, R: AptosMoveResolver>(
        &self,
        resolver: &'r R,
        genesis_id: HashValue,
    ) -> SessionExt<'r, R> {
        let session_id = SessionId::genesis(genesis_id);
        SessionExt::new(
            session_id,
            self.chain_id,
            &self.features,
            &self.vm_config,
            None,
            resolver,
        )
    }

    /// 返回 genesis VM 使用的 feature 集合。
    pub fn genesis_features(&self) -> &Features {
        &self.features
    }

    /// 返回 genesis VM session 使用的 change set 配置。
    ///
    /// genesis session 不计 gas，因此这里使用无限制配置，不收取 change set/storage 成本。
    pub fn genesis_change_set_configs(&self) -> ChangeSetConfigs {
        ChangeSetConfigs::unlimited_at_gas_feature_version(LATEST_GAS_FEATURE_VERSION)
    }
}
