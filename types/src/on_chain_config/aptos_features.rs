// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos framework 中 `features` Move 资源的 Rust 表示。
//!
//! `FeatureFlag` 会被 VM 校验、交易认证、native function、gas 计费和框架
//! 兼容性检查读取。枚举 discriminant 必须和 Move 常量保持一致；治理启用后
//! 已在主网生效且被标记为不可关闭的 flag 不能被当成普通实验开关处理。

use crate::on_chain_config::OnChainConfig;
use move_binary_format::{
    file_format_common,
    file_format_common::{IDENTIFIER_SIZE_MAX, LEGACY_IDENTIFIER_SIZE_MAX},
};
use move_core_types::{
    effects::{ChangeSet, Op},
    language_storage::CORE_CODE_ADDRESS,
};
use serde::{Deserialize, Serialize};
use strum_macros::{EnumString, FromRepr};

/// Move 源码中定义的 feature flag。
///
/// 每个枚举值的整数编号都是链上序列化契约，必须与 Move 常量保持同步。
/// VM 和共识会基于这些开关选择验证规则、交易格式、native 能力和执行输出
/// 语义，因此改动编号或默认启用集都需要兼顾历史回放与新旧节点兼容。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, FromRepr, EnumString)]
#[allow(non_camel_case_types)]
pub enum FeatureFlag {
    CODE_DEPENDENCY_CHECK = 1,
    TREAT_FRIEND_AS_PRIVATE = 2,
    SHA_512_AND_RIPEMD_160_NATIVES = 3,
    APTOS_STD_CHAIN_ID_NATIVES = 4,
    VM_BINARY_FORMAT_V6 = 5,
    _DEPRECATED_COLLECT_AND_DISTRIBUTE_GAS_FEES = 6,
    MULTI_ED25519_PK_VALIDATE_V2_NATIVES = 7,
    BLAKE2B_256_NATIVE = 8,
    RESOURCE_GROUPS = 9,
    MULTISIG_ACCOUNTS = 10,
    DELEGATION_POOLS = 11,
    CRYPTOGRAPHY_ALGEBRA_NATIVES = 12,
    BLS12_381_STRUCTURES = 13,
    ED25519_PUBKEY_VALIDATE_RETURN_FALSE_WRONG_LENGTH = 14,
    STRUCT_CONSTRUCTORS = 15,
    PERIODICAL_REWARD_RATE_DECREASE = 16,
    PARTIAL_GOVERNANCE_VOTING = 17,
    /// 已在 mainnet 启用且不能关闭。
    _SIGNATURE_CHECKER_V2 = 18,
    STORAGE_SLOT_METADATA = 19,
    CHARGE_INVARIANT_VIOLATION = 20,
    DELEGATION_POOL_PARTIAL_GOVERNANCE_VOTING = 21,
    GAS_PAYER_ENABLED = 22,
    APTOS_UNIQUE_IDENTIFIERS = 23,
    BULLETPROOFS_NATIVES = 24,
    SIGNER_NATIVE_FORMAT_FIX = 25,
    MODULE_EVENT = 26,
    EMIT_FEE_STATEMENT = 27,
    STORAGE_DELETION_REFUND = 28,
    SIGNATURE_CHECKER_V2_SCRIPT_FIX = 29,
    AGGREGATOR_V2_API = 30,
    SAFER_RESOURCE_GROUPS = 31,
    SAFER_METADATA = 32,
    SINGLE_SENDER_AUTHENTICATOR = 33,
    SPONSORED_AUTOMATIC_ACCOUNT_V1_CREATION = 34,
    FEE_PAYER_ACCOUNT_OPTIONAL = 35,
    AGGREGATOR_V2_DELAYED_FIELDS = 36,
    CONCURRENT_TOKEN_V2 = 37,
    LIMIT_MAX_IDENTIFIER_LENGTH = 38,
    OPERATOR_BENEFICIARY_CHANGE = 39,
    VM_BINARY_FORMAT_V7 = 40,
    RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET = 41,
    COMMISSION_CHANGE_DELEGATION_POOL = 42,
    BN254_STRUCTURES = 43,
    WEBAUTHN_SIGNATURE = 44,
    _DEPRECATED_RECONFIGURE_WITH_DKG = 45,
    KEYLESS_ACCOUNTS = 46,
    KEYLESS_BUT_ZKLESS_ACCOUNTS = 47,
    /// 该 feature 从未实际启用过，保留编号仅为兼容历史枚举布局。
    _DEPRECATED_REMOVE_DETAILED_ERROR_FROM_HASH = 48,
    JWK_CONSENSUS = 49,
    CONCURRENT_FUNGIBLE_ASSETS = 50,
    REFUNDABLE_BYTES = 51,
    OBJECT_CODE_DEPLOYMENT = 52,
    MAX_OBJECT_NESTING_CHECK = 53,
    KEYLESS_ACCOUNTS_WITH_PASSKEYS = 54,
    MULTISIG_V2_ENHANCEMENT = 55,
    DELEGATION_POOL_ALLOWLISTING = 56,
    MODULE_EVENT_MIGRATION = 57,
    /// 已在 mainnet 启用且不能回滚。
    _REJECT_UNSTABLE_BYTECODE = 58,
    TRANSACTION_CONTEXT_EXTENSION = 59,
    COIN_TO_FUNGIBLE_ASSET_MIGRATION = 60,
    PRIMARY_APT_FUNGIBLE_STORE_AT_USER_ADDRESS = 61,
    // 已完成 rollout，不能再关闭。
    _OBJECT_NATIVE_DERIVED_ADDRESS = 62,
    DISPATCHABLE_FUNGIBLE_ASSET = 63,
    NEW_ACCOUNTS_DEFAULT_TO_FA_APT_STORE = 64,
    OPERATIONS_DEFAULT_TO_FA_APT_STORE = 65,
    // 已完成 rollout，不能再关闭。
    _AGGREGATOR_V2_IS_AT_LEAST_API = 66,
    CONCURRENT_FUNGIBLE_BALANCE = 67,
    DEFAULT_TO_CONCURRENT_FUNGIBLE_BALANCE = 68,
    /// 已在 mainnet 启用且不能关闭。
    _LIMIT_VM_TYPE_SIZE = 69,
    ABORT_IF_MULTISIG_PAYLOAD_MISMATCH = 70,
    /// 已在 mainnet 启用且不能关闭。
    _DISALLOW_USER_NATIVES = 71,
    ALLOW_SERIALIZED_SCRIPT_ARGS = 72,
    /// 已在 mainnet 启用且不能关闭。
    _USE_COMPATIBILITY_CHECKER_V2 = 73,
    ENABLE_ENUM_TYPES = 74,
    ENABLE_RESOURCE_ACCESS_CONTROL = 75,
    /// 已在 mainnet 启用且不能回滚。
    _REJECT_UNSTABLE_BYTECODE_FOR_SCRIPT = 76,
    FEDERATED_KEYLESS = 77,
    TRANSACTION_SIMULATION_ENHANCEMENT = 78,
    COLLECTION_OWNER = 79,
    /// 已在 mainnet 启用且不能回滚。该 flag 曾用于门控 `mem::swap` 和
    /// `vector::move_range` native，详见 AIP-105。
    _NATIVE_MEMORY_OPERATIONS = 80,
    /// 曾用于门控 Move VM 新 loader 的 rollout；已在 mainnet 启用，不能再关闭。
    _ENABLE_LOADER_V2 = 81,
    /// 启用前，尝试通过 `init_module` 发布模块可能创建没有代码的新 package。
    /// 启用后这类发布会显式报错。该 feature 已在 mainnet 启用，不能关闭。
    _DISALLOW_INIT_MODULE_TO_PUBLISH_MODULES = 82,
    /// 同时开启 Call Tree cache 与逐指令 cache。逐指令 cache 依赖 Call Tree
    /// cache，额外内存开销较小；拆成两个动态开关会让 VM 生成更多实现分支。
    /// 若未来确需单独关闭逐指令 cache，再新增独立 flag。
    ENABLE_CALL_TREE_AND_INSTRUCTION_VM_CACHE = 83,
    /// AIP-103 (https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-103.md)
    PERMISSIONED_SIGNER = 84,
    ACCOUNT_ABSTRACTION = 85,
    /// 允许 VM 接受 bytecode version v8。
    VM_BINARY_FORMAT_V8 = 86,
    BULLETPROOFS_BATCH_NATIVES = 87,
    DERIVABLE_ACCOUNT_ABSTRACTION = 88,
    /// 是否启用 function value。
    ENABLE_FUNCTION_VALUES = 89,
    NEW_ACCOUNTS_DEFAULT_TO_FA_STORE = 90,
    DEFAULT_ACCOUNT_RESOURCE = 91,
    JWK_CONSENSUS_PER_KEY_MODE = 92,
    TRANSACTION_PAYLOAD_V2 = 93,
    ORDERLESS_TRANSACTIONS = 94,
    /// 启用 lazy loading 后，模块按需加载，而不是预先加载依赖传递闭包。
    /// 该行为会影响 VM 代码缓存和依赖读取边界，详见 AIP-127。
    ENABLE_LAZY_LOADING = 95,
    CALCULATE_TRANSACTION_FEE_FOR_DISTRIBUTION = 96,
    DISTRIBUTE_TRANSACTION_FEE = 97,
    MONOTONICALLY_INCREASING_COUNTER = 98,
    _ENABLE_CAPTURE_OPTION = 99,
    /// 是否允许 trusted code optimization。
    ENABLE_TRUSTED_CODE = 100,
    ENABLE_ENUM_OPTION = 101,
    /// 允许 VM 接受 bytecode version v9。
    VM_BINARY_FORMAT_V9 = 102,
    ENABLE_FRAMEWORK_FOR_OPTION = 103,
    /// 启用后 VM 使用新的单 session 流程，避免在 prologue、用户 session 和
    /// epilogue 之间反复合并 write set 与 cache read。
    SESSION_CONTINUATION = 104,
    /// 在 stdlib 中启用 function value reflection。
    ENABLE_FUNCTION_REFLECTION = 105,
    /// 允许 VM 接受 bytecode version v10。
    VM_BINARY_FORMAT_V10 = 106,
    /// 是否允许交易认证使用 `SLH-DSA-SHA2-128s` 签名方案。
    SLH_DSA_SHA2_128S_SIGNATURE = 107,
    /// 是否启用 `EncryptedTransactions`。
    ENCRYPTED_TRANSACTIONS = 108,
    /// 允许 public struct 和 enum 类型作为交易参数。
    PUBLIC_STRUCT_ENUM_ARGS = 109,
    /// 是否允许 multisig script payload。
    MULTISIG_SCRIPT = 110,
    /// 允许由 staking voting power 支持的更高交易执行/IO 限制。
    TRANSACTION_LIMITS = 111,
    /// 是否启用基于版本化 enum 的交易校验流程。
    VERSIONED_TRANSACTION_VALIDATION = 112,
}

impl FeatureFlag {
    pub fn default_features() -> Vec<Self> {
        vec![
            Self::CODE_DEPENDENCY_CHECK,
            Self::TREAT_FRIEND_AS_PRIVATE,
            Self::SHA_512_AND_RIPEMD_160_NATIVES,
            Self::APTOS_STD_CHAIN_ID_NATIVES,
            // V6 用于启用 metadata v1 格式；即使启用更高 bytecode version，
            // 也必须保持打开以兼容既有模块元数据。
            Self::VM_BINARY_FORMAT_V6,
            Self::VM_BINARY_FORMAT_V7,
            Self::MULTI_ED25519_PK_VALIDATE_V2_NATIVES,
            Self::BLAKE2B_256_NATIVE,
            Self::RESOURCE_GROUPS,
            Self::MULTISIG_ACCOUNTS,
            Self::DELEGATION_POOLS,
            Self::CRYPTOGRAPHY_ALGEBRA_NATIVES,
            Self::BLS12_381_STRUCTURES,
            Self::ED25519_PUBKEY_VALIDATE_RETURN_FALSE_WRONG_LENGTH,
            Self::STRUCT_CONSTRUCTORS,
            Self::PERIODICAL_REWARD_RATE_DECREASE,
            Self::PARTIAL_GOVERNANCE_VOTING,
            Self::_SIGNATURE_CHECKER_V2,
            Self::STORAGE_SLOT_METADATA,
            Self::CHARGE_INVARIANT_VIOLATION,
            Self::DELEGATION_POOL_PARTIAL_GOVERNANCE_VOTING,
            Self::APTOS_UNIQUE_IDENTIFIERS,
            Self::GAS_PAYER_ENABLED,
            Self::BULLETPROOFS_NATIVES,
            Self::SIGNER_NATIVE_FORMAT_FIX,
            Self::MODULE_EVENT,
            Self::EMIT_FEE_STATEMENT,
            Self::STORAGE_DELETION_REFUND,
            Self::SIGNATURE_CHECKER_V2_SCRIPT_FIX,
            Self::AGGREGATOR_V2_API,
            Self::SAFER_RESOURCE_GROUPS,
            Self::SAFER_METADATA,
            Self::SINGLE_SENDER_AUTHENTICATOR,
            Self::SPONSORED_AUTOMATIC_ACCOUNT_V1_CREATION,
            Self::FEE_PAYER_ACCOUNT_OPTIONAL,
            Self::AGGREGATOR_V2_DELAYED_FIELDS,
            Self::CONCURRENT_TOKEN_V2,
            Self::LIMIT_MAX_IDENTIFIER_LENGTH,
            Self::OPERATOR_BENEFICIARY_CHANGE,
            Self::BN254_STRUCTURES,
            Self::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET,
            Self::COMMISSION_CHANGE_DELEGATION_POOL,
            Self::WEBAUTHN_SIGNATURE,
            Self::KEYLESS_ACCOUNTS,
            Self::FEDERATED_KEYLESS,
            Self::KEYLESS_BUT_ZKLESS_ACCOUNTS,
            Self::JWK_CONSENSUS,
            Self::REFUNDABLE_BYTES,
            Self::OBJECT_CODE_DEPLOYMENT,
            Self::MAX_OBJECT_NESTING_CHECK,
            Self::KEYLESS_ACCOUNTS_WITH_PASSKEYS,
            Self::MULTISIG_V2_ENHANCEMENT,
            Self::DELEGATION_POOL_ALLOWLISTING,
            Self::MODULE_EVENT_MIGRATION,
            Self::_REJECT_UNSTABLE_BYTECODE,
            Self::TRANSACTION_CONTEXT_EXTENSION,
            Self::COIN_TO_FUNGIBLE_ASSET_MIGRATION,
            Self::_OBJECT_NATIVE_DERIVED_ADDRESS,
            Self::DISPATCHABLE_FUNGIBLE_ASSET,
            Self::NEW_ACCOUNTS_DEFAULT_TO_FA_APT_STORE,
            Self::OPERATIONS_DEFAULT_TO_FA_APT_STORE,
            Self::CONCURRENT_FUNGIBLE_ASSETS,
            Self::_AGGREGATOR_V2_IS_AT_LEAST_API,
            Self::CONCURRENT_FUNGIBLE_BALANCE,
            Self::_LIMIT_VM_TYPE_SIZE,
            Self::ABORT_IF_MULTISIG_PAYLOAD_MISMATCH,
            Self::_DISALLOW_USER_NATIVES,
            Self::ALLOW_SERIALIZED_SCRIPT_ARGS,
            Self::_USE_COMPATIBILITY_CHECKER_V2,
            Self::ENABLE_ENUM_TYPES,
            Self::ENABLE_RESOURCE_ACCESS_CONTROL,
            Self::_REJECT_UNSTABLE_BYTECODE_FOR_SCRIPT,
            Self::TRANSACTION_SIMULATION_ENHANCEMENT,
            Self::_NATIVE_MEMORY_OPERATIONS,
            Self::_ENABLE_LOADER_V2,
            Self::_DISALLOW_INIT_MODULE_TO_PUBLISH_MODULES,
            Self::COLLECTION_OWNER,
            Self::PERMISSIONED_SIGNER,
            Self::ENABLE_CALL_TREE_AND_INSTRUCTION_VM_CACHE,
            Self::ACCOUNT_ABSTRACTION,
            Self::BULLETPROOFS_BATCH_NATIVES,
            Self::DERIVABLE_ACCOUNT_ABSTRACTION,
            Self::VM_BINARY_FORMAT_V8,
            Self::ENABLE_FUNCTION_VALUES,
            Self::NEW_ACCOUNTS_DEFAULT_TO_FA_STORE,
            Self::DEFAULT_ACCOUNT_RESOURCE,
            Self::JWK_CONSENSUS_PER_KEY_MODE,
            Self::TRANSACTION_PAYLOAD_V2,
            Self::ORDERLESS_TRANSACTIONS,
            Self::CALCULATE_TRANSACTION_FEE_FOR_DISTRIBUTION,
            Self::DISTRIBUTE_TRANSACTION_FEE,
            Self::ENABLE_LAZY_LOADING,
            Self::MONOTONICALLY_INCREASING_COUNTER,
            Self::_ENABLE_CAPTURE_OPTION,
            Self::ENABLE_TRUSTED_CODE,
            Self::ENABLE_ENUM_OPTION,
            Self::VM_BINARY_FORMAT_V9,
            Self::ENABLE_FRAMEWORK_FOR_OPTION,
            Self::ENABLE_FUNCTION_REFLECTION,
            Self::VM_BINARY_FORMAT_V10,
            Self::SLH_DSA_SHA2_128S_SIGNATURE,
            Self::PUBLIC_STRUCT_ENUM_ARGS,
            Self::MULTISIG_SCRIPT,
            Self::TRANSACTION_LIMITS,
            Self::VERSIONED_TRANSACTION_VALIDATION,
        ]
    }
}

/// Representation of features on chain as a bitset.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Features {
    #[serde(with = "serde_bytes")]
    pub features: Vec<u8>,
}

impl Default for Features {
    fn default() -> Self {
        let mut features = Features {
            features: vec![0; 5],
        };

        for feature in FeatureFlag::default_features() {
            features.enable(feature);
        }
        features
    }
}

impl OnChainConfig for Features {
    const MODULE_IDENTIFIER: &'static str = "features";
    const TYPE_IDENTIFIER: &'static str = "Features";
}

impl Features {
    /// 返回测试使用的默认 feature 集。
    ///
    /// 它基本等同于 `default()`，但会额外增删部分 feature，确保测试期间可用的运行时检查处于启用状态。
    pub fn default_for_tests() -> Self {
        let mut features = Self::default();
        // 测试中不信任任何 code，统一在运行时验证。
        features.disable(FeatureFlag::ENABLE_TRUSTED_CODE);
        features
    }

    fn resize_for_flag(&mut self, flag: FeatureFlag) -> (usize, u8) {
        let byte_index = (flag as u64 / 8) as usize;
        let bit_mask = 1 << (flag as u64 % 8);
        while self.features.len() <= byte_index {
            self.features.push(0);
        }
        (byte_index, bit_mask)
    }

    pub fn enable(&mut self, flag: FeatureFlag) {
        let (byte_index, bit_mask) = self.resize_for_flag(flag);
        self.features[byte_index] |= bit_mask;
    }

    pub fn disable(&mut self, flag: FeatureFlag) {
        let (byte_index, bit_mask) = self.resize_for_flag(flag);
        self.features[byte_index] &= !bit_mask;
    }

    pub fn into_flag_vec(self) -> Vec<FeatureFlag> {
        let Self { features } = self;
        features
            .into_iter()
            .flat_map(|byte| (0..8).map(move |bit_idx| byte & (1 << bit_idx) != 0))
            .enumerate()
            .filter(|(_feature_idx, enabled)| *enabled)
            .map(|(feature_idx, _)| {
                FeatureFlag::from_repr(feature_idx).unwrap_or_else(|| {
                    panic!(
                        "unknown FeatureFlag index {feature_idx} in features bitmap; \
                         a newer-binary override likely set a flag this binary does not know"
                    )
                })
            })
            .collect()
    }

    pub fn is_enabled(&self, flag: FeatureFlag) -> bool {
        let val = flag as u64;
        let byte_index = (val / 8) as usize;
        let bit_mask = 1 << (val % 8);
        byte_index < self.features.len() && (self.features[byte_index] & bit_mask != 0)
    }

    pub fn are_resource_groups_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::RESOURCE_GROUPS)
    }

    pub fn is_storage_slot_metadata_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::STORAGE_SLOT_METADATA)
    }

    pub fn is_account_abstraction_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ACCOUNT_ABSTRACTION)
    }

    pub fn is_derivable_account_abstraction_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::DERIVABLE_ACCOUNT_ABSTRACTION)
    }

    pub fn is_module_event_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::MODULE_EVENT)
    }

    pub fn is_emit_fee_statement_enabled(&self) -> bool {
        // 依赖 module events。
        self.is_module_event_enabled() && self.is_enabled(FeatureFlag::EMIT_FEE_STATEMENT)
    }

    pub fn is_storage_deletion_refund_enabled(&self) -> bool {
        // 依赖 emit fee statement。
        self.is_emit_fee_statement_enabled()
            && self.is_enabled(FeatureFlag::STORAGE_DELETION_REFUND)
    }

    /// Aggregator V2 delayed fields feature 是否启用。
    ///
    /// 启用后，Aggregator V2 function 可以并行执行。
    pub fn is_aggregator_v2_delayed_fields_enabled(&self) -> bool {
        // 该 feature 依赖 VMChangeSet 内拆分 resource group；该能力由
        // RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET feature gate 控制，因此也要求它开启。
        self.is_enabled(FeatureFlag::AGGREGATOR_V2_DELAYED_FIELDS)
            && self.is_resource_groups_split_in_vm_change_set_enabled()
    }

    pub fn is_resource_groups_split_in_vm_change_set_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::RESOURCE_GROUPS_SPLIT_IN_VM_CHANGE_SET)
    }

    /// keyless accounts feature 是否启用，特指使用 ZKP-based signature 的 ZK 路径。
    ///
    /// ZK-less 路径由另一个 `FeatureFlag::KEYLESS_BUT_ZKLESS_ACCOUNTS` 控制。
    pub fn is_zk_keyless_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::KEYLESS_ACCOUNTS)
    }

    /// 在 `FeatureFlag::KEYLESS_ACCOUNTS` 启用时，额外允许 ZK-less 路径。
    ///
    /// ZK-less 模式允许链上直接验证 OpenID signature：一方面便于测试 keyless 功能，另一方面作为
    /// 紧急安全兜底，例如 ZK-based signature 因 zero-day 风险需要临时关闭时，用户仍可交易，
    /// 但不再获得 ZK 路径提供的隐私属性。
    pub fn is_zkless_keyless_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::KEYLESS_BUT_ZKLESS_ACCOUNTS)
    }

    pub fn is_keyless_with_passkeys_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::KEYLESS_ACCOUNTS_WITH_PASSKEYS)
    }

    pub fn is_federated_keyless_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::FEDERATED_KEYLESS)
    }

    pub fn is_refundable_bytes_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::REFUNDABLE_BYTES)
    }

    pub fn is_abort_if_multisig_payload_mismatch_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ABORT_IF_MULTISIG_PAYLOAD_MISMATCH)
    }

    pub fn is_transaction_simulation_enhancement_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::TRANSACTION_SIMULATION_ENHANCEMENT)
    }

    pub fn is_call_tree_and_instruction_vm_cache_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ENABLE_CALL_TREE_AND_INSTRUCTION_VM_CACHE)
    }

    pub fn is_lazy_loading_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ENABLE_LAZY_LOADING)
    }

    pub fn is_trusted_code_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ENABLE_TRUSTED_CODE)
    }

    pub fn is_default_account_resource_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
    }

    pub fn is_new_account_default_to_fa_store(&self) -> bool {
        self.is_enabled(FeatureFlag::NEW_ACCOUNTS_DEFAULT_TO_FA_STORE)
    }

    pub fn is_transaction_payload_v2_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::TRANSACTION_PAYLOAD_V2)
    }

    pub fn is_orderless_txns_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ORDERLESS_TRANSACTIONS)
    }

    pub fn is_calculate_transaction_fee_for_distribution_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::CALCULATE_TRANSACTION_FEE_FOR_DISTRIBUTION)
    }

    pub fn is_distribute_transaction_fee_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::DISTRIBUTE_TRANSACTION_FEE)
    }

    pub fn is_enum_option_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ENABLE_ENUM_OPTION)
    }

    pub fn is_session_continuation_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::SESSION_CONTINUATION)
    }

    pub fn is_encrypted_transactions_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::ENCRYPTED_TRANSACTIONS)
    }

    pub fn is_multisig_script_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::MULTISIG_SCRIPT)
    }

    pub fn is_transaction_limits_enabled(&self) -> bool {
        // Transaction limits are enforced only through the versioned prologue path
        // (via PrologueArgs::V1.txn_limits_request), so both flags must be on.
        self.is_enabled(FeatureFlag::TRANSACTION_LIMITS)
            && self.is_enabled(FeatureFlag::VERSIONED_TRANSACTION_VALIDATION)
    }

    pub fn is_versioned_transaction_validation_enabled(&self) -> bool {
        self.is_enabled(FeatureFlag::VERSIONED_TRANSACTION_VALIDATION)
    }

    pub fn get_max_identifier_size(&self) -> u64 {
        if self.is_enabled(FeatureFlag::LIMIT_MAX_IDENTIFIER_LENGTH) {
            IDENTIFIER_SIZE_MAX
        } else {
            LEGACY_IDENTIFIER_SIZE_MAX
        }
    }

    pub fn get_max_binary_format_version(&self) -> u32 {
        if self.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V10) {
            file_format_common::VERSION_10
        } else if self.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V9) {
            file_format_common::VERSION_9
        } else if self.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V8) {
            file_format_common::VERSION_8
        } else if self.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V7) {
            file_format_common::VERSION_7
        } else if self.is_enabled(FeatureFlag::VM_BINARY_FORMAT_V6) {
            file_format_common::VERSION_6
        } else {
            file_format_common::VERSION_5
        }
    }
}

pub fn aptos_test_feature_flags_genesis() -> ChangeSet {
    let features_value = bcs::to_bytes(&Features::default_for_tests()).unwrap();

    let mut change_set = ChangeSet::new();
    // we need to initialize features to their defaults.
    change_set
        .add_resource_op(
            CORE_CODE_ADDRESS,
            Features::struct_tag(),
            Op::New(features_value.into()),
        )
        .expect("adding genesis Feature resource must succeed");

    change_set
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_features_into_flag_vec() {
        let mut features = Features { features: vec![] };
        features.enable(FeatureFlag::BLS12_381_STRUCTURES);
        features.enable(FeatureFlag::BN254_STRUCTURES);

        assert_eq!(
            vec![
                FeatureFlag::BLS12_381_STRUCTURES,
                FeatureFlag::BN254_STRUCTURES
            ],
            features.into_flag_vec()
        );
    }

    #[test]
    fn test_min_max_binary_format() {
        // Ensure querying max binary format implementation is correct and checks
        // versions 5 to 8.
        assert_eq!(
            file_format_common::VERSION_5,
            file_format_common::VERSION_MIN
        );
        assert_eq!(
            file_format_common::VERSION_10,
            file_format_common::VERSION_MAX
        );
    }
}
