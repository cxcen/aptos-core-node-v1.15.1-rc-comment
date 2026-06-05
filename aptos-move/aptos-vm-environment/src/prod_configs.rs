// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub use aptos_gas_schedule::LATEST_GAS_FEATURE_VERSION;
use aptos_gas_schedule::{
    gas_feature_versions::{
        RELEASE_V1_15, RELEASE_V1_30, RELEASE_V1_34, RELEASE_V1_38, RELEASE_V1_41, RELEASE_V1_42,
        RELEASE_V1_45,
    },
    AptosGasParameters,
};
use aptos_types::{
    chain_id::ChainId,
    on_chain_config::{
        randomness_api_v0_config::{AllowCustomMaxGasFlag, RequiredGasDeposit},
        FeatureFlag, Features, OnChainConfig, TimedFeatureFlag, TimedFeatureOverride,
        TimedFeatures,
    },
    state_store::StateView,
};
use move_binary_format::deserializer::DeserializerConfig;
use move_bytecode_verifier::{verifier::VerificationScope, VerifierConfig};
use move_vm_runtime::config::VMConfig;
use move_vm_types::{
    loaded_data::runtime_types::TypeBuilder, values::DEFAULT_MAX_VM_VALUE_NESTED_DEPTH,
};
use once_cell::sync::OnceCell;
use std::sync::OnceLock;

static PARANOID_TYPE_CHECKS: OnceCell<bool> = OnceCell::new();
static PARANOID_REF_CHECKS: OnceCell<bool> = OnceCell::new();

/// 控制 paranoid type checks 等额外 runtime checks 的执行时机。
///
/// 若为 true，执行阶段可只收集 trace，Block-STM 在 post-commit 阶段统一检查一次，避免每次
/// speculative execution 都重复做重检查。是否真的异步检查还会受 block size、worker 数等因素影响；
/// 未设置时总是在运行时原地检查。
static ASYNC_RUNTIME_CHECKS: OnceCell<bool> = OnceCell::new();
static TIMED_FEATURE_OVERRIDE: OnceCell<TimedFeatureOverride> = OnceCell::new();

/// 控制 VM debugging 是否启用；通过 `OnceLock` 保证多线程初始化安全。
static DEBUGGING_ENABLED: OnceLock<bool> = OnceLock::new();

/// 控制是否把 type layout 放入长生命周期全局 cache。
///
/// cache 只改变性能，不改变语义，因此使用 node config 控制即可，不需要链上 feature gate。
static LAYOUT_CACHES: OnceCell<bool> = OnceCell::new();

/// 设置 paranoid type check flag。
pub fn set_paranoid_type_checks(enable: bool) {
    PARANOID_TYPE_CHECKS.set(enable).ok();
}

/// 返回 paranoid type check flag；未设置时默认为 true。
pub fn get_paranoid_type_checks() -> bool {
    PARANOID_TYPE_CHECKS.get().cloned().unwrap_or(true)
}

/// 设置 async runtime check flag。
pub fn set_async_runtime_checks(enable: bool) {
    ASYNC_RUNTIME_CHECKS.set(enable).ok();
}

/// 返回 async runtime check flag；未设置时默认为 false。
pub fn get_async_runtime_checks() -> bool {
    ASYNC_RUNTIME_CHECKS.get().cloned().unwrap_or(false)
}

/// 设置 paranoid reference check flag。
pub fn set_paranoid_ref_checks(enable: bool) {
    PARANOID_REF_CHECKS.set(enable).ok();
}

/// 返回 paranoid reference check flag；未设置时默认为 false。
pub fn get_paranoid_ref_checks() -> bool {
    PARANOID_REF_CHECKS.get().cloned().unwrap_or(false)
}

/// 设置是否启用 VM debugging。
///
/// 该函数可从多个线程调用；如果多次设置，所有值必须一致。启用 debugging 可能降低执行性能。
pub fn set_debugging_enabled(enable: bool) {
    match DEBUGGING_ENABLED.set(enable) {
        Err(old) if old != enable => panic!(
            "tried to set \
        enable_debugging to {}, but was already set to {}",
            enable, old
        ),
        _ => {},
    }
}

/// 返回 debugging 是否启用；仅用于构造 `VMConfig`。
fn get_debugging_enabled() -> bool {
    DEBUGGING_ENABLED.get().cloned().unwrap_or(false)
}

/// 设置 timed feature override profile。
pub fn set_timed_feature_override(profile: TimedFeatureOverride) {
    TIMED_FEATURE_OVERRIDE.set(profile).ok();
}

/// 返回 timed feature override；未设置时返回 [None]。
pub fn get_timed_feature_override() -> Option<TimedFeatureOverride> {
    TIMED_FEATURE_OVERRIDE.get().cloned()
}

/// 设置 layout cache flag。
pub fn set_layout_caches(enable: bool) {
    LAYOUT_CACHES.set(enable).ok();
}

/// 返回 layout cache flag；未设置时默认为 false。
pub fn get_layout_caches() -> bool {
    LAYOUT_CACHES.get().cloned().unwrap_or(false)
}

/// 返回 Aptos 生产执行使用的 [TypeBuilder]。
///
/// gas feature version 决定是否从链上 gas 参数读取 type size/depth limit；较老版本使用默认 limit。
pub fn aptos_prod_ty_builder(
    gas_feature_version: u64,
    gas_params: &AptosGasParameters,
) -> TypeBuilder {
    let check_depth_on_type_counts_v2 = gas_feature_version >= RELEASE_V1_42;
    if gas_feature_version >= RELEASE_V1_15 {
        let max_ty_size = gas_params.vm.txn.max_ty_size;
        let max_ty_depth = gas_params.vm.txn.max_ty_depth;

        TypeBuilder::with_limits(
            max_ty_size.into(),
            max_ty_depth.into(),
            check_depth_on_type_counts_v2,
        )
    } else {
        aptos_default_ty_builder(false)
    }
}

/// 返回默认 [TypeBuilder]，仅用于：
///  1. gas schedule 还没有 type size gas parameter 的版本（1.15 之前）；
///  2. 链上找不到 gas parameters 的兜底路径。
pub fn aptos_default_ty_builder(check_depth_on_type_counts_v2: bool) -> TypeBuilder {
    TypeBuilder::with_limits(128, 20, check_depth_on_type_counts_v2)
}

/// 返回 Aptos 生产执行使用的 [DeserializerConfig]。
pub fn aptos_prod_deserializer_config(features: &Features) -> DeserializerConfig {
    DeserializerConfig::new(
        features.get_max_binary_format_version(),
        features.get_max_identifier_size(),
    )
}

/// 返回 Aptos 生产执行使用的 [VerifierConfig]。
///
/// verifier limit 同时受普通 feature flag、timed feature 和 gas feature version 影响：feature flag
/// 表示链上显式开启的语义，timed feature 表示按时间/override 生效的语义，gas feature version
/// 用于保持 gas schedule 与 VM 计费逻辑兼容。
pub fn aptos_prod_verifier_config(
    gas_feature_version: u64,
    features: &Features,
    timed_features: &TimedFeatures,
) -> VerifierConfig {
    let sig_checker_v2_fix_script_ty_param_count =
        features.is_enabled(FeatureFlag::SIGNATURE_CHECKER_V2_SCRIPT_FIX);
    let sig_checker_v2_fix_function_signatures = gas_feature_version >= RELEASE_V1_34;
    let enable_enum_types = features.is_enabled(FeatureFlag::ENABLE_ENUM_TYPES);
    let enable_resource_access_control =
        features.is_enabled(FeatureFlag::ENABLE_RESOURCE_ACCESS_CONTROL);
    let enable_function_values = features.is_enabled(FeatureFlag::ENABLE_FUNCTION_VALUES);
    // 注意：这里复用 `enable_function_values` flag 来启用多项更严格的 type limit。

    let strict_bounds = timed_features.is_enabled(TimedFeatureFlag::EnableStrictBoundsInProdConfig);
    let revised_bounds = timed_features.is_enabled(TimedFeatureFlag::RevisedBoundsInProdConfig);

    VerifierConfig {
        scope: VerificationScope::Everything,
        max_loop_depth: Some(5),
        max_generic_instantiation_length: Some(32),
        max_function_parameters: Some(128),
        max_basic_blocks: Some(1024),
        max_value_stack_size: 1024,
        max_type_nodes: if enable_function_values {
            Some(128)
        } else {
            Some(256)
        },
        max_push_size: Some(10000),
        max_struct_definitions: if strict_bounds {
            if revised_bounds {
                Some(1100)
            } else {
                Some(200)
            }
        } else {
            None
        },
        max_struct_variants: if strict_bounds {
            if revised_bounds {
                Some(127)
            } else {
                Some(64)
            }
        } else {
            None
        },
        max_fields_in_struct: if strict_bounds { Some(64) } else { None },
        max_function_definitions: if strict_bounds { Some(1000) } else { None },
        max_back_edges_per_function: None,
        max_back_edges_per_module: None,
        max_basic_blocks_in_script: if strict_bounds { Some(1024) } else { None },
        max_per_fun_meter_units: Some(1000 * 80000),
        max_per_mod_meter_units: Some(1000 * 80000),
        _use_signature_checker_v2: true,
        sig_checker_v2_fix_script_ty_param_count,
        sig_checker_v2_fix_function_signatures,
        enable_enum_types,
        enable_resource_access_control,
        enable_function_values,
        max_function_return_values: if enable_function_values {
            Some(128)
        } else {
            None
        },
        max_type_depth: if enable_function_values {
            Some(20)
        } else {
            None
        },
    }
}

/// 基于 feature flags、timed features 和 gas feature version 返回生产执行使用的 [VMConfig]。
pub fn aptos_prod_vm_config(
    chain_id: ChainId,
    gas_feature_version: u64,
    features: &Features,
    timed_features: &TimedFeatures,
    ty_builder: TypeBuilder,
) -> VMConfig {
    let paranoid_type_checks = get_paranoid_type_checks();
    let paranoid_ref_checks = get_paranoid_ref_checks();
    let enable_layout_caches = get_layout_caches();
    let enable_debugging = get_debugging_enabled();

    let deserializer_config = aptos_prod_deserializer_config(features);
    let verifier_config = aptos_prod_verifier_config(gas_feature_version, features, timed_features);
    let enable_enum_option = features.is_enabled(FeatureFlag::ENABLE_ENUM_OPTION);
    let enable_framework_for_option = features.is_enabled(FeatureFlag::ENABLE_FRAMEWORK_FOR_OPTION);

    let layout_max_size = if gas_feature_version >= RELEASE_V1_30 {
        512
    } else {
        256
    };

    // value runtime depth checks 与 function values 一起引入，且只在 function values 启用时启用。
    // 旧路径通过检查 type 来间接限制 value depth（packed struct type 的大小约束 value），但
    // function values 启用后不再成立：captured arguments 不体现在 type 中，type 可以很浅而 value
    // 嵌套很深。因此 depth check 改为直接作用在 value 上。
    let enable_depth_checks = features.is_enabled(FeatureFlag::ENABLE_FUNCTION_VALUES);
    let enable_closure_depth_check = timed_features.is_enabled(TimedFeatureFlag::ClosureDepthCheck);

    // native dynamic dispatch 曾遗漏部分 feature gating，因此 testnet 在 1.38 release 后总是启用
    // function cache。
    let enable_function_caches = features.is_call_tree_and_instruction_vm_cache_enabled();
    let enable_function_caches_for_native_dynamic_dispatch =
        enable_function_caches || (chain_id.is_testnet() && gas_feature_version >= RELEASE_V1_38);

    let config = VMConfig {
        verifier_config,
        deserializer_config,
        paranoid_type_checks,
        legacy_check_invariant_in_swap_loc: false,
        // 注意：如果更新这里，必须同步默认常量。
        max_value_nest_depth: Some(DEFAULT_MAX_VM_VALUE_NESTED_DEPTH),
        layout_max_size,
        layout_max_depth: 128,
        // 5000 将 type tag 总大小限制在小于 5000 bytes 且小于 50 nodes。
        type_max_cost: 5000,
        type_base_cost: 100,
        type_byte_cost: 1,
        // 默认不启用 delayed field optimization；需要该优化的客户端应在合适路径手动启用。
        delayed_field_optimization_enabled: false,
        ty_builder,
        enable_function_caches,
        enable_lazy_loading: features.is_lazy_loading_enabled(),
        enable_depth_checks,
        optimize_trusted_code: features.is_trusted_code_enabled(),
        paranoid_ref_checks,
        enable_enum_option,
        enable_layout_caches,
        propagate_dependency_limit_error: gas_feature_version >= RELEASE_V1_38,
        enable_framework_for_option,
        enable_function_caches_for_native_dynamic_dispatch,
        enable_debugging,
        enable_closure_depth_check,
        enable_struct_layout_local_cache: gas_feature_version >= RELEASE_V1_41,
        check_depth_on_type_counts: gas_feature_version >= RELEASE_V1_41,
        enable_public_struct_args: features.is_enabled(FeatureFlag::PUBLIC_STRUCT_ENUM_ARGS),
        include_closure_mask_in_cmp: gas_feature_version >= RELEASE_V1_45,
    };

    // 注意：如果修改 `max_value_nest_depth`，必须同步常量。不要删除该断言，它保证常量值保持正确。
    assert_eq!(
        config.max_value_nest_depth,
        Some(DEFAULT_MAX_VM_VALUE_NESTED_DEPTH)
    );

    config
}

/// VM 需要感知的链上 randomness API 配置集合。
pub struct RandomnessConfig {
    pub randomness_api_v0_required_deposit: Option<u64>,
    pub allow_rand_contract_custom_max_gas: bool,
}

impl RandomnessConfig {
    /// 基于当前 state 返回 randomness config。
    pub fn fetch(state_view: &impl StateView) -> Self {
        let randomness_api_v0_required_deposit = RequiredGasDeposit::fetch_config(state_view)
            .unwrap_or_else(RequiredGasDeposit::default_if_missing)
            .gas_amount;
        let allow_rand_contract_custom_max_gas = AllowCustomMaxGasFlag::fetch_config(state_view)
            .unwrap_or_else(AllowCustomMaxGasFlag::default_if_missing)
            .value;
        Self {
            randomness_api_v0_required_deposit,
            allow_rand_contract_custom_max_gas,
        }
    }
}
