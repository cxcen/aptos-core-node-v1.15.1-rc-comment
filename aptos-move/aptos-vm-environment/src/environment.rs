// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    gas::get_gas_parameters,
    natives::aptos_natives_with_builder,
    prod_configs::{
        aptos_default_ty_builder, aptos_prod_ty_builder, aptos_prod_vm_config,
        get_async_runtime_checks, get_timed_feature_override,
    },
};
use aptos_gas_algebra::DynamicExpression;
use aptos_gas_schedule::{AptosGasParameters, MiscGasParameters, NativeGasParameters};
use aptos_native_interface::SafeNativeBuilder;
use aptos_types::{
    chain_id::ChainId,
    keyless::{Configuration, Groth16VerificationKey, KeylessOnchainConfig},
    on_chain_config::{
        ConfigurationResource, Features, OnChainConfig, TimedFeatures, TimedFeaturesBuilder,
    },
    state_store::StateView,
};
use aptos_vm_types::storage::StorageGasParameters;
use ark_bn254::Bn254;
use ark_groth16::PreparedVerifyingKey;
use move_vm_runtime::{config::VMConfig, RuntimeEnvironment, WithRuntimeEnvironment};
use sha3::{Digest, Sha3_256};
use std::sync::Arc;
use triomphe::Arc as TriompheArc;

/// Aptos VM 初始化和执行复用的 runtime environment。
///
/// environment 包含 execution 使用的 feature flags、timed features、gas parameters、VMConfig、
/// native table 和全局 cache。调用方需要保证它与执行视图一致；当前应按 block 维度使用，因为链上
/// feature/config 更新也是按 block 生效。
pub struct AptosEnvironment(TriompheArc<Environment>);

impl AptosEnvironment {
    /// 基于当前 state 构造新的执行环境。
    pub fn new(state_view: &impl StateView) -> Self {
        Self(TriompheArc::new(Environment::new(state_view, false, None)))
    }

    /// 基于当前 state 构造新的执行环境，并为 native gas calibration 注入 gas hook。
    ///
    /// hook 接收 native gas expression 的动态 AST，只用于观测/校准，不改变实际扣费。
    pub fn new_with_gas_hook(
        state_view: &impl StateView,
        gas_hook: Arc<dyn Fn(DynamicExpression) + Send + Sync>,
    ) -> Self {
        Self(TriompheArc::new(Environment::new(
            state_view,
            false,
            Some(gas_hook),
        )))
    }

    /// 基于当前 state 构造新的执行环境，并为 governance proposal simulation 注入 create signer native。
    ///
    /// 该路径只服务治理模拟，不应在普通 transaction 执行中使用。
    pub fn new_with_injected_create_signer_for_gov_sim(state_view: &impl StateView) -> Self {
        Self(TriompheArc::new(Environment::new(state_view, true, None)))
    }

    /// 构造启用 delayed field optimization 的环境。
    ///
    /// 该优化只应由需要它的 block executor 使用；是否真正启用仍取决于链上 feature flag。
    pub fn new_with_delayed_field_optimization_enabled(state_view: &impl StateView) -> Self {
        let env = Environment::new(state_view, false, None).try_enable_delayed_field_optimization();
        Self(TriompheArc::new(env))
    }

    /// 返回该环境使用的 [ChainId]。
    #[inline]
    pub fn chain_id(&self) -> ChainId {
        self.0.chain_id
    }

    /// 返回该环境使用的链上 [Features]。
    #[inline]
    pub fn features(&self) -> &Features {
        &self.0.features
    }

    /// 返回该环境根据 chain id、reconfiguration time 和 override 计算出的 [TimedFeatures]。
    #[inline]
    pub fn timed_features(&self) -> &TimedFeatures {
        &self.0.timed_features
    }

    /// 返回 keyless validation 使用的 prepared verifying key。
    #[inline]
    pub fn keyless_pvk(&self) -> Option<&PreparedVerifyingKey<Bn254>> {
        self.0.keyless_pvk.as_ref()
    }

    /// 返回 keyless 配置。
    #[inline]
    pub fn keyless_configuration(&self) -> Option<&Configuration> {
        self.0.keyless_configuration.as_ref()
    }

    /// 返回该环境使用的 [VMConfig]。
    #[inline]
    pub fn vm_config(&self) -> &VMConfig {
        self.0.runtime_environment.vm_config()
    }

    /// 返回该环境使用的 gas feature version。
    #[inline]
    pub fn gas_feature_version(&self) -> u64 {
        self.0.gas_feature_version
    }

    /// 返回该环境使用的 VM/native gas 参数；若链上未找到则保留初始化错误。
    #[inline]
    pub fn gas_params(&self) -> &Result<AptosGasParameters, String> {
        &self.0.gas_params
    }

    /// 返回该环境使用的 storage gas 参数；若链上未找到则保留初始化错误。
    #[inline]
    pub fn storage_gas_params(&self) -> &Result<StorageGasParameters, String> {
        &self.0.storage_gas_params
    }

    /// 返回是否为 governance proposal simulation 注入了 create signer native。
    ///
    /// 该入口已废弃，不应在新代码中使用。
    #[inline]
    #[deprecated]
    pub fn inject_create_signer_for_gov_sim(&self) -> bool {
        #[allow(deprecated)]
        self.0.inject_create_signer_for_gov_sim
    }

    /// 返回该环境中 serialized verifier config 的 hash。
    pub fn verifier_config_hash(&self) -> &[u8; 32] {
        self.0.runtime_environment.verifier_config_hash()
    }

    /// 返回 runtime checks 是否可以延后到执行后统一执行。
    pub fn async_runtime_checks_enabled(&self) -> bool {
        self.0.async_runtime_checks_enabled
    }
}

impl Clone for AptosEnvironment {
    fn clone(&self) -> Self {
        Self(self.0.clone())
    }
}

impl PartialEq for AptosEnvironment {
    fn eq(&self, other: &Self) -> bool {
        self.0.hash == other.0.hash
    }
}

impl Eq for AptosEnvironment {}

impl WithRuntimeEnvironment for AptosEnvironment {
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        &self.0.runtime_environment
    }
}

struct Environment {
    /// chain 标识，例如 testnet 或 mainnet。
    chain_id: ChainId,

    /// 当前环境启用的链上 feature flag 集合。
    features: Features,
    /// 当前环境启用的 timed feature 集合。
    timed_features: TimedFeatures,

    /// keyless account 的 prepared verification key。链上可能未设置，或治理写入的内容解析失败。
    keyless_pvk: Option<PreparedVerifyingKey<Bn254>>,
    /// 更新频率较低的 keyless 配置。
    keyless_configuration: Option<Configuration>,

    /// 当前环境使用的 gas feature version。
    gas_feature_version: u64,
    /// 当前环境使用的 VM/native gas 参数；读取失败时保留错误供调用方处理。
    gas_params: Result<AptosGasParameters, String>,
    /// 当前环境使用的 storage gas 参数；读取失败时保留错误供调用方处理。
    storage_gas_params: Result<StorageGasParameters, String>,

    /// MoveVM runtime environment，包含全局 struct type/name cache 和 VMConfig。
    runtime_environment: RuntimeEnvironment,

    /// 是否需要为 governance proposal simulation 注入 create signer native。该字段已废弃。
    #[deprecated]
    inject_create_signer_for_gov_sim: bool,

    /// 当前 environment 使用的 config hash，用于快速比较两个 environment 是否等价。
    hash: [u8; 32],

    /// 为 true 时，paranoid 等 runtime checks 可以在 speculative execution 中只收集 trace，
    /// 再基于 trace 在 post-commit 阶段统一执行一次。这是 node config，在 environment 生命周期内不变。
    async_runtime_checks_enabled: bool,
}

impl Environment {
    fn new(
        state_view: &impl StateView,
        inject_create_signer_for_gov_sim: bool,
        gas_hook: Option<Arc<dyn Fn(DynamicExpression) + Send + Sync>>,
    ) -> Self {
        // 计算并保存 config hash，用于区分不同 environment。所有会影响执行语义的链上配置都应写入 hash。
        let mut sha3_256 = Sha3_256::new();
        let features =
            fetch_config_and_update_hash::<Features>(&mut sha3_256, state_view).unwrap_or_default();

        // 如果 storage 中没有 chain ID，则认为处于测试环境。
        let chain_id = fetch_config_and_update_hash::<ChainId>(&mut sha3_256, state_view)
            .unwrap_or_else(ChainId::test);
        let timestamp_micros =
            fetch_config_and_update_hash::<ConfigurationResource>(&mut sha3_256, state_view)
                .map(|config| config.last_reconfiguration_time_micros())
                .unwrap_or(0);

        let mut timed_features_builder = TimedFeaturesBuilder::new(chain_id, timestamp_micros);
        if let Some(profile) = get_timed_feature_override() {
            // timed feature override 会改变执行语义，因此也必须纳入 environment hash。
            let profile_bytes = bcs::to_bytes(&profile)
                .expect("Timed features override should always be serializable");
            sha3_256.update(&profile_bytes);

            timed_features_builder = timed_features_builder.with_override_profile(profile)
        }
        let timed_features = timed_features_builder.build();

        // TODO(Gas):
        //   当前如果链上找不到 gas parameters，需要使用 dummy 值继续构造 environment。这通常只出现在
        //   write set transaction 或 genesis 等边界路径；从逻辑上看这些路径不应由普通 VM 执行处理。
        //   后续重构后应清理这段兜底逻辑。
        let (gas_params, storage_gas_params, gas_feature_version) =
            get_gas_parameters(&mut sha3_256, &features, state_view);
        let (native_gas_params, misc_gas_params, ty_builder) = match &gas_params {
            Ok(gas_params) => {
                let ty_builder = aptos_prod_ty_builder(gas_feature_version, gas_params);
                (
                    gas_params.natives.clone(),
                    gas_params.vm.misc.clone(),
                    ty_builder,
                )
            },
            Err(_) => {
                let ty_builder = aptos_default_ty_builder(true);
                (
                    NativeGasParameters::zeros(),
                    MiscGasParameters::zeros(),
                    ty_builder,
                )
            },
        };

        let mut builder = SafeNativeBuilder::new(
            gas_feature_version,
            native_gas_params,
            misc_gas_params,
            timed_features.clone(),
            features.clone(),
            gas_hook,
        );
        let natives = aptos_natives_with_builder(&mut builder, inject_create_signer_for_gov_sim);
        let vm_config = aptos_prod_vm_config(
            chain_id,
            gas_feature_version,
            &features,
            &timed_features,
            ty_builder,
        );
        let runtime_environment = RuntimeEnvironment::new_with_config(natives, vm_config);

        // 使用 `Option` 是为了处理链上未设置 VK，或治理写入了无法解析 VK 的情况；目前
        // `keyless_account.move` 也会做相关检查。
        let keyless_pvk =
            Groth16VerificationKey::fetch_keyless_config(state_view).and_then(|(vk, vk_bytes)| {
                sha3_256.update(&vk_bytes);
                vk.try_into().ok()
            });
        let keyless_configuration =
            Configuration::fetch_keyless_config(state_view).map(|(config, config_bytes)| {
                sha3_256.update(&config_bytes);
                config
            });

        let hash = sha3_256.finalize().into();

        #[allow(deprecated)]
        Self {
            chain_id,
            features,
            timed_features,
            keyless_pvk,
            keyless_configuration,
            gas_feature_version,
            gas_params,
            storage_gas_params,
            runtime_environment,
            inject_create_signer_for_gov_sim,
            hash,
            async_runtime_checks_enabled: get_async_runtime_checks(),
        }
    }

    fn try_enable_delayed_field_optimization(mut self) -> Self {
        if self.features.is_aggregator_v2_delayed_fields_enabled() {
            self.runtime_environment.enable_delayed_field_optimization();
        }
        self
    }
}

/// 从 storage 读取 config；若存在，则把原始 bytes 写入 hash 并返回解析后的 config。
fn fetch_config_and_update_hash<T: OnChainConfig>(
    sha3_256: &mut Sha3_256,
    state_view: &impl StateView,
) -> Option<T> {
    let (config, bytes) = T::fetch_config_and_bytes(state_view)?;
    sha3_256.update(&bytes);
    Some(config)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use aptos_types::{
        on_chain_config::{FeatureFlag, GasScheduleV2},
        state_store::{state_key::StateKey, state_value::StateValue, MockStateView},
    };
    use serde::Serialize;
    use std::collections::HashMap;

    #[test]
    fn test_new_environment() {
        // 构造空 state。
        let state_view = MockStateView::empty();
        let env = Environment::new(&state_view, false, None);

        // 检查默认值。
        assert_eq!(&env.features, &Features::default());
        assert_eq!(env.chain_id.id(), ChainId::test().id());
        assert!(
            !env.runtime_environment
                .vm_config()
                .delayed_field_optimization_enabled
        );

        let env = env.try_enable_delayed_field_optimization();
        assert!(
            env.runtime_environment
                .vm_config()
                .delayed_field_optimization_enabled
        );
    }

    fn state_view_with_non_default_config<T: OnChainConfig + Serialize>(
        config: T,
    ) -> MockStateView<StateKey> {
        MockStateView::new(HashMap::from([(
            StateKey::resource(T::address(), &T::struct_tag()).unwrap(),
            StateValue::new_legacy(bcs::to_bytes(&config).unwrap().into()),
        )]))
    }

    #[test]
    fn test_environment_eq() {
        let state_view = MockStateView::empty();
        let environment_1 = AptosEnvironment::new(&state_view);
        let environment_2 = AptosEnvironment::new(&state_view);
        assert!(environment_1 == environment_2);
    }

    #[test]
    fn test_environment_ne() {
        let mut non_default_configuration = ConfigurationResource::default();
        assert_eq!(
            non_default_configuration.last_reconfiguration_time_micros(),
            0
        );
        non_default_configuration.set_last_reconfiguration_time_for_test(1);

        let mut non_default_features = Features::default();
        assert!(non_default_features.is_enabled(FeatureFlag::EMIT_FEE_STATEMENT));
        non_default_features.disable(FeatureFlag::EMIT_FEE_STATEMENT);

        let state_views = [
            MockStateView::empty(),
            // 改变 configuration resource（epoch change）。
            state_view_with_non_default_config(non_default_configuration),
            // 改变 feature set。
            state_view_with_non_default_config(non_default_features),
            // 不同 chain ID。
            state_view_with_non_default_config(ChainId::mainnet()),
            // 不同 gas schedule：
            //  - feature version 不同；
            //  - feature version 相同但多一个参数；
            //  - gas schedule 完全不同。
            state_view_with_non_default_config(GasScheduleV2 {
                feature_version: 12,
                entries: vec![],
            }),
            state_view_with_non_default_config(GasScheduleV2 {
                feature_version: 13,
                entries: vec![],
            }),
            state_view_with_non_default_config(GasScheduleV2 {
                feature_version: 12,
                entries: vec![(String::from("gas.param.base"), 12)],
            }),
            state_view_with_non_default_config(GasScheduleV2 {
                feature_version: 0,
                entries: vec![],
            }),
        ];
        for i in 0..state_views.len() {
            for j in 0..state_views.len() {
                if i != j {
                    let environment_1 = AptosEnvironment::new(&state_views[i]);
                    let environment_2 = AptosEnvironment::new(&state_views[j]);
                    assert!(environment_1 != environment_2);
                }
            }
        }
    }

    #[test]
    fn test_environment_with_injected_create_signer_for_gov_sim() {
        let state_view = MockStateView::empty();

        let not_injected_envs = [
            AptosEnvironment::new(&state_view),
            AptosEnvironment::new_with_gas_hook(&state_view, Arc::new(|_| {})),
            AptosEnvironment::new_with_delayed_field_optimization_enabled(&state_view),
        ];
        for env in not_injected_envs {
            #[allow(deprecated)]
            let not_enabled = !env.inject_create_signer_for_gov_sim();
            assert!(not_enabled);
        }

        // 注入 create signer native 的治理模拟环境。
        let env = AptosEnvironment::new_with_injected_create_signer_for_gov_sim(&state_view);
        #[allow(deprecated)]
        let enabled = env.inject_create_signer_for_gov_sim();
        assert!(enabled);
    }
}
