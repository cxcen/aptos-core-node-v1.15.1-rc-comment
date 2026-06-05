// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    block_executor::AptosVMBlockExecutorWrapper,
    counters::*,
    data_cache::{AsMoveResolver, StorageAdapter},
    errors::{discarded_output, expect_only_successful_execution},
    gas::{check_gas, make_prod_gas_meter, make_prod_gas_meter_impl},
    keyless_validation,
    move_vm_ext::{
        session::{
            user_transaction_sessions::{
                abort_hook::AbortHookSession,
                epilogue::EpilogueSession,
                prologue::PrologueSession,
                session_change_sets::{SystemSessionChangeSet, UserSessionChangeSet},
                user::UserSession,
            },
            view_with_change_set::ExecutorViewWithChangeSet,
        },
        AptosMoveResolver, AsExecutorView, AsResourceGroupView, SessionExt, SessionId,
        UserTransactionContext,
    },
    sharded_block_executor::{executor_client::ExecutorClient, ShardedBlockExecutor},
    system_module_names::*,
    transaction_metadata::TransactionMetadata,
    transaction_validation,
    verifier::{
        event_validation, native_validation, resource_groups, transaction_arg_validation,
        view_function,
    },
    VMBlockExecutor, VMValidator,
};
use aptos_block_executor::{
    code_cache_global_manager::AptosModuleCacheManager,
    txn_commit_hook::NoOpTransactionCommitHook,
    txn_provider::{default::DefaultTxnProvider, TxnProvider},
};
use aptos_crypto::HashValue;
use aptos_framework_natives::code::PublishRequest;
use aptos_gas_algebra::{Gas, GasQuantity, NumBytes, Octa};
use aptos_gas_meter::{AptosGasMeter, GasAlgebra, StandardGasAlgebra, StandardGasMeter};
use aptos_gas_schedule::{
    gas_feature_versions::{self, RELEASE_V1_10, RELEASE_V1_27, RELEASE_V1_38},
    AptosGasParameters, VMGasParameters,
};
use aptos_logger::{enabled, prelude::*, Level};
use aptos_memory_usage_tracker::{MemoryAlgebra, MemoryTrackedGasMeterImpl};
use aptos_metrics_core::IntCounterVecHelper;
#[cfg(any(test, feature = "testing"))]
use aptos_types::state_store::StateViewId;
use aptos_types::{
    account_config::{self, new_block_event_key, AccountResource},
    block_executor::{
        config::{
            BlockExecutorConfig, BlockExecutorConfigFromOnchain, BlockExecutorLocalConfig,
            BlockExecutorModuleCacheLocalConfig,
        },
        partitioner::PartitionedTransactions,
        transaction_slice_metadata::TransactionSliceMetadata,
    },
    block_metadata::BlockMetadata,
    block_metadata_ext::BlockMetadataExt,
    chain_id::ChainId,
    contract_event::ContractEvent,
    decryption::BlockTxnDecryptionKey,
    fee_statement::FeeStatement,
    function_info::FunctionInfo,
    move_utils::as_move_value::AsMoveValue,
    on_chain_config::{FeatureFlag, Features, TimedFeatureFlag, TimedFeatures},
    randomness::{PerBlockRandomness, Randomness},
    state_store::{state_key::StateKey, StateView, TStateView},
    transaction::{
        authenticator::{
            AbstractAuthenticationData, AnySignature, AuthenticationProof, TransactionAuthenticator,
        },
        block_epilogue::{BlockEpiloguePayload, FeeDistribution},
        encrypted_payload::DecryptionFailureReason,
        signature_verified_transaction::SignatureVerifiedTransaction,
        AuxiliaryInfo, BlockOutput, EntryFunction, ExecutionError, ExecutionStatus, ModuleBundle,
        MultisigTransactionPayload, ReplayProtector, Script, SignedTransaction, Transaction,
        TransactionArgument, TransactionExecutableRef, TransactionExtraConfig, TransactionOutput,
        TransactionPayload, TransactionStatus, TxnLimitsRequest, VMValidatorResult,
        ViewFunctionOutput, WriteSetPayload,
    },
    vm::module_metadata::{
        get_compilation_metadata, get_metadata, get_randomness_annotation_for_entry_function,
        verify_module_metadata_for_module_publishing,
    },
    vm_status::{AbortLocation, StatusCode, VMStatus},
    write_set::WriteOp,
};
use aptos_vm_environment::environment::AptosEnvironment;
use aptos_vm_logging::{
    alert, log_schema::AdapterLogSchema, prelude::CRITICAL_ERRORS, speculative_error,
    speculative_log,
};
use aptos_vm_types::{
    abstract_write_op::AbstractResourceWriteOp,
    change_set::{
        create_vm_change_set_with_module_write_set_when_delayed_field_optimization_disabled,
        ChangeSetInterface, VMChangeSet,
    },
    module_and_script_storage::{
        code_storage::AptosCodeStorage, module_storage::AptosModuleStorage, AsAptosCodeStorage,
    },
    module_write_set::ModuleWriteSet,
    output::VMOutput,
    resolver::{
        BlockSynchronizationKillSwitch, ExecutorView, NoopBlockSynchronizationKillSwitch,
        ResourceGroupView,
    },
    storage::{change_set_configs::ChangeSetConfigs, StorageGasParameters},
};
use claims::assert_err;
use fail::fail_point;
use move_binary_format::{
    access::ModuleAccess,
    compatibility::Compatibility,
    deserializer::DeserializerConfig,
    errors::{Location, PartialVMError, PartialVMResult, VMError, VMResult},
    file_format::CompiledScript,
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress,
    identifier::Identifier,
    language_storage::{ModuleId, StructTag, TypeTag},
    move_resource::MoveStructType,
    transaction_argument::convert_txn_args,
    value::{serialize_values, MoveTypeLayout, MoveValue},
    vm_status::{
        sub_status::unknown_invariant_violation,
        StatusCode::{ACCOUNT_AUTHENTICATION_GAS_LIMIT_EXCEEDED, OUT_OF_GAS},
        StatusType,
    },
};
use move_vm_metrics::{Timer, VM_TIMER};
use move_vm_runtime::{
    check_dependencies_and_charge_gas, dispatch_loader,
    execution_tracing::{FullTraceRecorder, NoOpTraceRecorder, TraceRecorder},
    logging::expect_no_verification_errors,
    module_traversal::{TraversalContext, TraversalStorage},
    InstantiatedFunctionLoader, LegacyLoaderConfig, ModuleStorage, RuntimeEnvironment,
    ScriptLoader, WithRuntimeEnvironment,
};
use move_vm_types::gas::{DependencyKind, GasMeter, UnmeteredGasMeter};
use num_cpus;
use once_cell::sync::OnceCell;
use rand::RngCore;
use std::{
    cmp::{max, min},
    collections::{BTreeMap, BTreeSet},
    marker::Sync,
    str::FromStr,
    sync::Arc,
};

static EXECUTION_CONCURRENCY_LEVEL: OnceCell<usize> = OnceCell::new();
static BLOCKSTM_V2_ENABLED: OnceCell<bool> = OnceCell::new();
static NUM_EXECUTION_SHARD: OnceCell<usize> = OnceCell::new();
static NUM_PROOF_READING_THREADS: OnceCell<usize> = OnceCell::new();
static DISCARD_FAILED_BLOCKS: OnceCell<bool> = OnceCell::new();
static PROCESSED_TRANSACTIONS_DETAILED_COUNTERS: OnceCell<bool> = OnceCell::new();
static ENABLE_PRE_WRITE: OnceCell<bool> = OnceCell::new();

macro_rules! deprecated_module_bundle {
    () => {
        VMStatus::error(
            StatusCode::FEATURE_UNDER_GATING,
            Some("Module bundle payload has been removed".to_string()),
        )
    };
}

macro_rules! unwrap_or_discard {
    ($res:expr) => {
        match $res {
            Ok(s) => s,
            Err(e) => {
                // 同时覆盖 `VMStatus` 本身以及可转换成 `VMStatus` 的 `VMError`。
                let s: VMStatus = e.into();

                let o = discarded_output(s.status_code());
                return (s, o);
            },
        }
    };
}

macro_rules! dispatch_transaction_arg_validation {
    (
        $session:ident,
        $loader:expr,
        $gas_meter:expr,
        $traversal_context:expr,
        $serialized_signers:ident,
        $args:expr,
        $function:expr,
        $struct_constructors_enabled:expr,
    ) => {
        if move_vm_runtime::StructDefinitionLoader::is_lazy_loading_enabled($loader) {
            transaction_arg_validation::validate_combine_signer_and_txn_args(
                $session,
                $loader,
                $gas_meter,
                $traversal_context,
                $serialized_signers,
                $args,
                $function,
                $struct_constructors_enabled,
            )
        } else {
            let traversal_storage = TraversalStorage::new();
            transaction_arg_validation::validate_combine_signer_and_txn_args(
                $session,
                $loader,
                &mut UnmeteredGasMeter,
                &mut TraversalContext::new(&traversal_storage),
                $serialized_signers,
                $args,
                $function,
                $struct_constructors_enabled,
            )
        }
    };
}

pub(crate) struct SerializedSigners {
    senders: Vec<Vec<u8>>,
    fee_payer: Option<Vec<u8>>,
}

impl SerializedSigners {
    pub fn new(senders: Vec<Vec<u8>>, fee_payer: Option<Vec<u8>>) -> Self {
        Self { senders, fee_payer }
    }

    pub fn sender(&self) -> Vec<u8> {
        self.senders[0].clone()
    }

    pub fn senders(&self) -> Vec<Vec<u8>> {
        self.senders.clone()
    }

    pub fn fee_payer(&self) -> Option<Vec<u8>> {
        self.fee_payer.clone()
    }
}

pub(crate) fn serialized_signer(account_address: &AccountAddress) -> Vec<u8> {
    MoveValue::Signer(*account_address)
        .simple_serialize()
        .unwrap()
}

pub(crate) fn get_system_transaction_output(
    session: SessionExt<impl AptosMoveResolver>,
    module_storage: &impl AptosModuleStorage,
    change_set_configs: &ChangeSetConfigs,
) -> Result<VMOutput, VMStatus> {
    let change_set = session.finish(change_set_configs, module_storage)?;

    Ok(VMOutput::new(
        change_set,
        ModuleWriteSet::empty(),
        FeeStatement::zero(),
        TransactionStatus::Keep(ExecutionStatus::Success),
    ))
}

pub(crate) fn get_or_vm_startup_failure<'a, T>(
    gas_params: &'a Result<T, String>,
    log_context: &AdapterLogSchema,
) -> Result<&'a T, VMStatus> {
    gas_params.as_ref().map_err(|err| {
        let msg = format!("VM Startup Failed. {}", err);
        speculative_error!(log_context, msg.clone());
        VMStatus::error(StatusCode::VM_STARTUP_FAILURE, Some(msg))
    })
}

/// Aptos VM 的执行入口与链上配置快照。
///
/// `AptosVM` 持有 `AptosEnvironment`，其中包含 feature、gas schedule、timed feature 和 Move
/// runtime environment。单个实例不会直接拥有数据库状态；每次执行都通过调用方传入的 resolver
/// 或 executor view 读取状态。Block-STM worker 可以共享同一环境配置，但各自创建独立 VM 实例
/// 来避免 session 状态跨交易泄漏。
pub struct AptosVM {
    is_simulation: bool,
    env: AptosEnvironment,
    /// 是否允许用户 payload 把部分运行时检查延迟到 Block-STM post-commit 阶段。
    ///
    /// 为 true 时，执行阶段会记录 trace；Block-STM 在交易确定提交后只回放一次 trace 并执行额外
    /// 检查。具体交易是否延迟仍由 payload 类型和地址启发式决定，避免可信 framework 调用为
    /// 了 trace/replay 支付额外开销。
    async_runtime_checks_enabled: bool,
}

impl AptosVM {
    /// 基于运行时环境创建新的 VM 实例。
    ///
    /// 新实例复制 `AptosEnvironment`，之后可由 block executor 为多个任务提供一致的 feature、
    /// gas 和 VM config。实例本身不携带 session，因此创建后仍需要为每笔交易构造独立 session。
    pub fn new(env: &AptosEnvironment) -> Self {
        Self {
            is_simulation: false,
            env: env.clone(),
            // 默认不启用 trace；只有 Block-STM 能在 post-commit 阶段回放并完成延迟检查。
            async_runtime_checks_enabled: false,
        }
    }

    /// 为 Block-STM worker 创建 VM。
    ///
    /// worker VM 允许按配置启用异步运行时检查。该标志只影响用户 payload 的检查调度，不改变
    /// prologue/epilogue、系统交易或存储提交语义。
    pub fn new_for_block_executor(
        env: &AptosEnvironment,
        async_runtime_checks_enabled: bool,
    ) -> Self {
        let mut vm = Self::new(env);
        vm.async_runtime_checks_enabled = async_runtime_checks_enabled;
        vm
    }

    pub fn new_session<'r, R: AptosMoveResolver>(
        &self,
        resolver: &'r R,
        session_id: SessionId,
        user_transaction_context_opt: Option<UserTransactionContext>,
    ) -> SessionExt<'r, R> {
        SessionExt::new(
            session_id,
            self.env.chain_id(),
            self.env.features(),
            self.env.vm_config(),
            user_transaction_context_opt,
            resolver,
        )
    }

    #[inline(always)]
    pub(crate) fn features(&self) -> &Features {
        self.env.features()
    }

    #[inline(always)]
    pub(crate) fn timed_features(&self) -> &TimedFeatures {
        self.env.timed_features()
    }

    #[inline(always)]
    fn deserializer_config(&self) -> &DeserializerConfig {
        &self.env.vm_config().deserializer_config
    }

    #[inline(always)]
    fn chain_id(&self) -> ChainId {
        self.env.chain_id()
    }

    #[inline(always)]
    pub(crate) fn gas_feature_version(&self) -> u64 {
        self.env.gas_feature_version()
    }

    #[inline(always)]
    pub(crate) fn gas_params(
        &self,
        log_context: &AdapterLogSchema,
    ) -> Result<&AptosGasParameters, VMStatus> {
        get_or_vm_startup_failure(self.env.gas_params(), log_context)
    }

    #[inline(always)]
    pub(crate) fn storage_gas_params(
        &self,
        log_context: &AdapterLogSchema,
    ) -> Result<&StorageGasParameters, VMStatus> {
        get_or_vm_startup_failure(self.env.storage_gas_params(), log_context)
    }

    #[inline(always)]
    pub fn runtime_environment(&self) -> &RuntimeEnvironment {
        self.env.runtime_environment()
    }

    #[inline(always)]
    pub fn environment(&self) -> AptosEnvironment {
        self.env.clone()
    }

    /// 判断该交易的额外运行时检查是否适合延迟到 Block-STM post-commit hook。
    ///
    /// 延迟路径包含两个阶段：
    /// 1. 执行时只记录 trace。
    /// 2. 交易确定提交后，Block-STM 在 post-commit hook 中回放 trace 并执行检查。
    ///
    /// 这是性能启发式：只有全局允许异步检查，且 payload 是脚本或非 special 地址上的 entry
    /// function 时才延迟。special 地址通常是可信 framework；在 trusted code 优化下类型检查可能
    /// 已被关闭，异步回放只会增加记录和回放开销。
    fn should_perform_async_runtime_checks_for_txn(&self, txn: &SignedTransaction) -> bool {
        self.async_runtime_checks_enabled
            && match txn.payload().executable_ref() {
                Ok(TransactionExecutableRef::Script(_)) => {
                    // 脚本 payload 默认延迟检查，因为脚本通常来自不可信用户输入。
                    true
                },
                Ok(TransactionExecutableRef::EntryFunction(f)) => {
                    // special 地址上的 entry function（例如 0x1 framework）就地检查，不走异步。
                    // 启发式理由：可信入口大概率调用可信代码；即使 closure 可能转入不可信代码，
                    // 对常见 framework 交易保守地避免 trace/replay 更划算。
                    !f.module().address().is_special()
                },
                Ok(TransactionExecutableRef::Empty)
                | Ok(TransactionExecutableRef::Encrypted)
                | Err(_) => false,
            }
    }

    /// 拒绝尚未由 feature gate 开启的 authenticator/signature 变体。
    ///
    /// 该检查同时用于 mempool validation 和执行路径，保证交易不会绕过 admission 控制后在 VM
    /// 执行阶段才使用未启用的认证格式。
    fn check_authenticator_features(
        &self,
        authenticator: &TransactionAuthenticator,
    ) -> Result<(), VMStatus> {
        if !self
            .features()
            .is_enabled(FeatureFlag::SINGLE_SENDER_AUTHENTICATOR)
        {
            if let TransactionAuthenticator::SingleSender { .. } = authenticator {
                return Err(VMStatus::error(StatusCode::FEATURE_UNDER_GATING, None));
            }
        }

        let webauthn_enabled = self.features().is_enabled(FeatureFlag::WEBAUTHN_SIGNATURE);
        let slh_dsa_enabled = self
            .features()
            .is_enabled(FeatureFlag::SLH_DSA_SHA2_128S_SIGNATURE);
        if !webauthn_enabled || !slh_dsa_enabled {
            let sk_authenticators = authenticator
                .to_single_key_authenticators()
                .map_err(|_| VMStatus::error(StatusCode::INVALID_SIGNATURE, None))?;
            for auth in &sk_authenticators {
                if !webauthn_enabled && matches!(auth.signature(), AnySignature::WebAuthn { .. }) {
                    return Err(VMStatus::error(StatusCode::FEATURE_UNDER_GATING, None));
                }
                if !slh_dsa_enabled
                    && matches!(auth.signature(), AnySignature::SlhDsa_Sha2_128s { .. })
                {
                    return Err(VMStatus::error(StatusCode::FEATURE_UNDER_GATING, None));
                }
            }
        }

        Ok(())
    }

    /// 首次调用时设置执行并发度。
    ///
    /// 值会被限制到本机 CPU 数量；后续调用被 `OnceCell` 忽略，避免运行中组件看到不同并发配置。
    pub fn set_concurrency_level_once(mut concurrency_level: usize) {
        concurrency_level = min(concurrency_level, num_cpus::get());
        // `OnceCell` 只接受第一次设置，后续调用不会改变全局执行并发度。
        EXECUTION_CONCURRENCY_LEVEL.set(concurrency_level).ok();
    }

    /// 初始化 Move native 内部 rayon 工作使用的专用线程池。
    ///
    /// 例如 multi-scalar-mul 和 pairings native 会派生 rayon work。底层初始化只成功一次，后续
    /// 调用被忽略，保证全局线程池配置不会在执行中途改变。
    pub fn init_native_rayon_pool_once(num_threads: usize) {
        aptos_native_interface::init_native_rayon_pool(num_threads).ok();
    }

    /// 读取执行并发度；未设置时返回 1，即顺序执行。
    ///
    /// gas profiling 场景会把并发固定为 1，避免并行调度影响 profile 可重复性。
    pub fn get_concurrency_level() -> usize {
        match EXECUTION_CONCURRENCY_LEVEL.get() {
            Some(concurrency_level) => *concurrency_level,
            None => 1,
        }
    }

    /// 首次调用时设置是否启用 BlockSTMv2。
    pub fn set_blockstm_v2_enabled_once(blockstm_v2_enabled: bool) {
        // `OnceCell` 只接受第一次设置，保证整个进程使用一致的调度器版本。
        BLOCKSTM_V2_ENABLED.set(blockstm_v2_enabled).ok();
    }

    /// 读取 BlockSTMv2 开关；未设置时默认为 false。
    pub fn get_blockstm_v2_enabled() -> bool {
        match BLOCKSTM_V2_ENABLED.get() {
            Some(blockstm_v2_enabled) => *blockstm_v2_enabled,
            None => false,
        }
    }

    /// 首次调用时设置是否启用 pre-write 优化。
    pub fn set_enable_pre_write_once(enable_pre_write: bool) {
        // `OnceCell` 只接受第一次设置，避免不同 executor task 看到不同 pre-write 行为。
        ENABLE_PRE_WRITE.set(enable_pre_write).ok();
    }

    /// 读取 pre-write 开关；未设置时默认为 true。
    pub fn get_enable_pre_write() -> bool {
        match ENABLE_PRE_WRITE.get() {
            Some(enable_pre_write) => *enable_pre_write,
            None => true,
        }
    }

    pub fn set_num_shards_once(mut num_shards: usize) {
        num_shards = max(num_shards, 1);
        // `OnceCell` 只接受第一次设置，保证 sharded executor 的分片数量在进程内稳定。
        NUM_EXECUTION_SHARD.set(num_shards).ok();
    }

    pub fn get_num_shards() -> usize {
        match NUM_EXECUTION_SHARD.get() {
            Some(num_shards) => *num_shards,
            None => 1,
        }
    }

    /// 首次调用时设置是否丢弃执行失败的 block。
    pub fn set_discard_failed_blocks(enable: bool) {
        // `OnceCell` 只接受第一次设置，避免运行时策略切换导致同一 epoch 内行为不一致。
        DISCARD_FAILED_BLOCKS.set(enable).ok();
    }

    /// 读取失败 block 丢弃策略；未设置时默认为 false。
    pub fn get_discard_failed_blocks() -> bool {
        match DISCARD_FAILED_BLOCKS.get() {
            Some(enable) => *enable,
            None => false,
        }
    }

    /// 设置异步 proof 读取线程数。
    pub fn set_num_proof_reading_threads_once(mut num_threads: usize) {
        // TODO：需要基于实际 proof 读取负载继续调参；当前上限避免配置失误创建过多线程。
        num_threads = min(num_threads, 256);
        // `OnceCell` 只接受第一次设置，保证 proof 读取线程池大小稳定。
        NUM_PROOF_READING_THREADS.set(num_threads).ok();
    }

    /// 读取异步 proof 读取线程数；未设置时默认 32。
    pub fn get_num_proof_reading_threads() -> usize {
        match NUM_PROOF_READING_THREADS.get() {
            Some(num_threads) => *num_threads,
            None => 32,
        }
    }

    /// 首次调用时启用更细粒度的交易处理指标。
    pub fn set_processed_transactions_detailed_counters() {
        // `OnceCell` 只接受第一次设置，避免指标维度在进程运行中改变。
        PROCESSED_TRANSACTIONS_DETAILED_COUNTERS.set(true).ok();
    }

    /// 返回是否采集更细粒度的交易处理指标。
    pub fn get_processed_transactions_detailed_counters() -> bool {
        match PROCESSED_TRANSACTIONS_DETAILED_COUNTERS.get() {
            Some(value) => *value,
            None => false,
        }
    }

    /// 返回测试环境中的内部 gas schedule；若 VM 环境尚未加载则返回错误。
    #[cfg(any(test, feature = "testing"))]
    pub fn gas_params_for_test(&self) -> Result<&AptosGasParameters, VMStatus> {
        let log_context = AdapterLogSchema::new(StateViewId::Miscellaneous, 0);
        self.gas_params(&log_context)
    }

    pub fn as_move_resolver<'r, R: ExecutorView>(
        &self,
        executor_view: &'r R,
    ) -> StorageAdapter<'r, R> {
        StorageAdapter::new_with_config(
            executor_view,
            self.gas_feature_version(),
            self.features(),
            None,
        )
    }

    pub fn as_move_resolver_with_group_view<'r, R: ExecutorView + ResourceGroupView>(
        &self,
        executor_view: &'r R,
    ) -> StorageAdapter<'r, R> {
        StorageAdapter::new_with_config(
            executor_view,
            self.gas_feature_version(),
            self.features(),
            Some(executor_view),
        )
    }

    fn fee_statement_from_gas_meter(
        txn_data: &TransactionMetadata,
        gas_meter: &impl AptosGasMeter,
        storage_fee_refund: u64,
    ) -> FeeStatement {
        let gas_used = Self::gas_used(txn_data.max_gas_amount(), gas_meter);
        FeeStatement::new(
            gas_used,
            u64::from(gas_meter.execution_gas_used()),
            u64::from(gas_meter.io_gas_used()),
            u64::from(gas_meter.storage_fee_used()),
            storage_fee_refund,
        )
    }

    pub(crate) fn failed_transaction_cleanup(
        &self,
        prologue_session_change_set: SystemSessionChangeSet,
        error_vm_status: VMStatus,
        gas_meter: &mut impl AptosGasMeter,
        txn_data: &TransactionMetadata,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        serialized_signers: &SerializedSigners,
        log_context: &AdapterLogSchema,
        change_set_configs: &ChangeSetConfigs,
        traversal_context: &mut TraversalContext,
    ) -> (VMStatus, VMOutput) {
        if self.gas_feature_version() >= 12 {
            // 检查 gas meter 内部计数是否一致。
            //
            // 这里已经位于 failure epilogue，除了记录不一致外没有更好的局部修复方式。直接丢弃
            // 交易会让攻击者通过触发计费异常制造 DoS；继续按已有计数结算并记录错误虽然不理想，
            // 但能让网络继续处理其它交易。
            if let Err(err) = gas_meter.algebra().check_consistency() {
                println!(
                    "[aptos-vm][gas-meter][failure-epilogue] {}",
                    err.message()
                        .unwrap_or("No message found -- this should not happen.")
                );
            }
        }

        let txn_status = TransactionStatus::from_vm_status(
            error_vm_status.clone(),
            self.features(),
            self.gas_feature_version() >= RELEASE_V1_38,
        );

        match txn_status {
            TransactionStatus::Keep(status) => {
                // 该失败仍应以 keep 形式提交，因此需要运行包含 epilogue 在内的收尾流程。这里会
                // 创建新 session，并丢弃导致执行 abort 的用户副作用，例如额外花费 gas 所需的
                // 状态改动。即使先前失败发生在 epilogue 中，这次 failure epilogue 也应成功；
                // 若仍失败，只能退化为 discard 输出。
                let output = self
                    .finish_aborted_transaction(
                        prologue_session_change_set,
                        gas_meter,
                        txn_data,
                        resolver,
                        module_storage,
                        serialized_signers,
                        status,
                        log_context,
                        change_set_configs,
                        traversal_context,
                    )
                    .unwrap_or_else(|status| discarded_output(status.status_code()));
                (error_vm_status, output)
            },
            TransactionStatus::Discard(status_code) => {
                let discarded_output = discarded_output(status_code);
                (error_vm_status, discarded_output)
            },
            TransactionStatus::Retry => unreachable!(),
        }
    }

    fn inject_abort_info_if_available(
        &self,
        module_storage: &impl AptosModuleStorage,
        traversal_context: &TraversalContext,
        log_context: &AdapterLogSchema,
        status: ExecutionStatus,
    ) -> ExecutionStatus {
        if let ExecutionStatus::MoveAbort {
            location: AbortLocation::Module(module_id),
            code,
            info: current_info,
        } = status
        {
            // 理论上 abort location 指向的模块应当已经被计费加载；但这里无法强制证明这一点。
            // 为了给用户返回稳定错误信息，只能执行 unmetered metadata 读取；若 lazy loading 发现
            // 模块未被访问过，则记录告警。
            if self.features().is_lazy_loading_enabled()
                && traversal_context
                    .check_is_special_or_visited(module_id.address(), module_id.name())
                    .is_err()
            {
                alert!(
                    *log_context,
                    "Unmetered metadata access for {}::{} when injecting abort info",
                    module_id.address(),
                    module_id.name()
                );
            }

            let mut info = module_storage
                .unmetered_get_deserialized_module(module_id.address(), module_id.name())
                .ok()
                .flatten()
                .and_then(|module| get_metadata(&module.metadata))
                .and_then(|m| {
                    if self
                        .features()
                        .is_enabled(FeatureFlag::VM_BINARY_FORMAT_V10)
                    {
                        m.extract_abort_info(code)
                    } else {
                        m.extract_abort_info_legacy(code)
                    }
                });

            // 如果 abort 已经携带用户定义消息，则保留该消息并只用 metadata 补充 reason name。
            if let Some(mut current_info) = current_info {
                if let Some(info) = info {
                    current_info.reason_name = info.reason_name;
                }
                info = Some(current_info);
            }

            ExecutionStatus::MoveAbort {
                location: AbortLocation::Module(module_id),
                code,
                info,
            }
        } else {
            status
        }
    }

    fn finish_aborted_transaction(
        &self,
        prologue_session_change_set: SystemSessionChangeSet,
        gas_meter: &mut impl AptosGasMeter,
        txn_data: &TransactionMetadata,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        serialized_signers: &SerializedSigners,
        status: ExecutionStatus,
        log_context: &AdapterLogSchema,
        change_set_configs: &ChangeSetConfigs,
        traversal_context: &mut TraversalContext,
    ) -> Result<VMOutput, VMStatus> {
        // abort 交易不会提交用户主体删除的 slot，因此 storage refund 固定为 0。
        const ZERO_STORAGE_REFUND: u64 = 0;

        let should_create_account_resource =
            should_create_account_resource(txn_data, self.features(), resolver, module_storage)?;

        let (previous_session_change_set, fee_statement) = if should_create_account_resource {
            let mut abort_hook_session =
                AbortHookSession::new(self, txn_data, resolver, prologue_session_change_set);

            abort_hook_session.execute(|session| {
                create_account_if_does_not_exist(
                    session,
                    module_storage,
                    gas_meter,
                    txn_data.sender(),
                    traversal_context,
                )
                // 如果带计费创建失败，通常是 gas 不足。这里用 unmetered 方式重试创建账户，然后在
                // 下方验证实际收取费用是否覆盖账户创建最低成本。
                .or_else(|_err| {
                    create_account_if_does_not_exist(
                        session,
                        module_storage,
                        &mut UnmeteredGasMeter,
                        txn_data.sender(),
                        traversal_context,
                    )
                })
                .map_err(expect_no_verification_errors)
                .or_else(|err| {
                    expect_only_successful_execution(
                        err,
                        &format!("{:?}::{}", ACCOUNT_MODULE, CREATE_ACCOUNT_IF_DOES_NOT_EXIST),
                        log_context,
                    )
                })
            })?;

            let mut abort_hook_session_change_set =
                abort_hook_session.finish(change_set_configs, module_storage)?;
            if let Err(err) = self.charge_change_set(
                &mut abort_hook_session_change_set,
                gas_meter,
                txn_data,
                resolver,
                module_storage,
            ) {
                info!(
                    *log_context,
                    "Failed during charge_change_set: {:?}. Most likely exceeded gas limited.", err,
                );
            };

            let fee_statement =
                AptosVM::fee_statement_from_gas_meter(txn_data, gas_meter, ZERO_STORAGE_REFUND);

            // 验证自动创建账户 slot 时收取的费用不少于存储成本下界。
            let gas_params = self.gas_params(log_context)?;
            let gas_unit_price = u64::from(txn_data.gas_unit_price());
            if gas_unit_price != 0 || !self.features().is_default_account_resource_enabled() {
                let gas_used = fee_statement.gas_used();
                let storage_fee = fee_statement.storage_fee_used();
                let storage_refund = fee_statement.storage_fee_refund();

                let actual = gas_used * gas_unit_price + storage_fee - storage_refund;
                let expected = u64::from(
                    gas_meter
                        .disk_space_pricing()
                        .hack_account_creation_fee_lower_bound(&gas_params.vm.txn),
                );
                if actual < expected {
                    expect_only_successful_execution(
                        PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                            .with_message(
                                "Insufficient fee for storing account for lazy account creation"
                                    .to_string(),
                            )
                            .finish(Location::Undefined),
                        &format!("{:?}::{}", ACCOUNT_MODULE, CREATE_ACCOUNT_IF_DOES_NOT_EXIST),
                        log_context,
                    )?;
                }
            }
            (abort_hook_session_change_set, fee_statement)
        } else {
            let fee_statement =
                AptosVM::fee_statement_from_gas_meter(txn_data, gas_meter, ZERO_STORAGE_REFUND);
            (prologue_session_change_set, fee_statement)
        };

        let mut epilogue_session = EpilogueSession::on_user_session_failure(
            self,
            txn_data,
            resolver,
            previous_session_change_set,
        );

        // 用 Move 合约中的用户定义错误信息补充 abort status，便于 REST/API 返回更可读的原因。
        let status = self.inject_abort_info_if_available(
            module_storage,
            traversal_context,
            log_context,
            status,
        );
        epilogue_session.execute(|session| {
            transaction_validation::run_failure_epilogue(
                session,
                module_storage,
                serialized_signers,
                gas_meter.balance(),
                fee_statement,
                self.features(),
                txn_data,
                log_context,
                traversal_context,
                self.is_simulation,
            )
        })?;
        epilogue_session.finish(fee_statement, status, change_set_configs, module_storage)
    }

    fn success_transaction_cleanup(
        &self,
        mut epilogue_session: EpilogueSession,
        module_storage: &impl AptosModuleStorage,
        serialized_signers: &SerializedSigners,
        gas_meter: &impl AptosGasMeter,
        txn_data: &TransactionMetadata,
        log_context: &AdapterLogSchema,
        change_set_configs: &ChangeSetConfigs,
        traversal_context: &mut TraversalContext,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        if self.gas_feature_version() >= 12 {
            // 成功路径提交前必须检查 gas meter 计数一致性。若计数损坏，宁可让交易以不变量违例
            // 失败，也不能提交可能基于错误费用计算的状态。
            if let Err(err) = gas_meter.algebra().check_consistency() {
                println!(
                    "[aptos-vm][gas-meter][success-epilogue] {}",
                    err.message()
                        .unwrap_or("No message found -- this should not happen.")
                );
                return Err(err.finish(Location::Undefined).into());
            }
        }

        let fee_statement = AptosVM::fee_statement_from_gas_meter(
            txn_data,
            gas_meter,
            u64::from(epilogue_session.get_storage_fee_refund()),
        );
        epilogue_session.execute(|session| {
            transaction_validation::run_success_epilogue(
                session,
                module_storage,
                serialized_signers,
                gas_meter.balance(),
                fee_statement,
                self.features(),
                txn_data,
                log_context,
                traversal_context,
                self.is_simulation,
            )
        })?;
        let output = epilogue_session.finish(
            fee_statement,
            ExecutionStatus::Success,
            change_set_configs,
            module_storage,
        )?;

        Ok((VMStatus::Executed, output))
    }

    fn validate_and_execute_script(
        &self,
        session: &mut SessionExt<impl AptosMoveResolver>,
        serialized_signers: &SerializedSigners,
        code_storage: &impl AptosCodeStorage,
        // 这里不能使用 `AptosGasMeter` trait，因为 `UnmeteredGasMeter` 未实现该 trait。
        gas_meter: &mut impl GasMeter,
        traversal_context: &mut TraversalContext,
        serialized_script: &Script,
        trace_recorder: &mut impl TraceRecorder,
    ) -> Result<(), VMStatus> {
        if !self
            .features()
            .is_enabled(FeatureFlag::ALLOW_SERIALIZED_SCRIPT_ARGS)
        {
            for arg in serialized_script.args() {
                if let TransactionArgument::Serialized(_) = arg {
                    return Err(PartialVMError::new(StatusCode::FEATURE_UNDER_GATING)
                        .finish(Location::Script)
                        .into_vm_status());
                }
            }
        }

        dispatch_loader!(code_storage, loader, {
            let legacy_loader_config = LegacyLoaderConfig {
                charge_for_dependencies: self.gas_feature_version() >= RELEASE_V1_10,
                charge_for_ty_tag_dependencies: self.gas_feature_version() >= RELEASE_V1_27,
            };
            let func = loader.load_script(
                &legacy_loader_config,
                gas_meter,
                traversal_context,
                serialized_script.code(),
                serialized_script.ty_args(),
            )?;

            // 禁止 mainnet 执行带 unstable metadata 的脚本，并验证 compiled script 不直接发事件。
            let script = func.owner_as_script()?;
            self.reject_unstable_bytecode_for_script(script)?;
            event_validation::verify_no_event_emission_in_compiled_script(script)?;

            let args = dispatch_transaction_arg_validation!(
                session,
                &loader,
                gas_meter,
                traversal_context,
                serialized_signers,
                convert_txn_args(serialized_script.args()),
                &func,
                self.features().is_enabled(FeatureFlag::STRUCT_CONSTRUCTORS),
            )?;

            session.execute_loaded_function(
                func,
                args,
                gas_meter,
                traversal_context,
                &loader,
                trace_recorder,
            )?;
            Ok(())
        })
    }

    fn validate_and_execute_entry_function(
        &self,
        module_storage: &impl AptosModuleStorage,
        session: &mut SessionExt<impl AptosMoveResolver>,
        serialized_signers: &SerializedSigners,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        entry_fn: &EntryFunction,
        trace_recorder: &mut impl TraceRecorder,
    ) -> Result<(), VMStatus> {
        dispatch_loader!(module_storage, loader, {
            let legacy_loader_config = LegacyLoaderConfig {
                charge_for_dependencies: self.gas_feature_version() >= RELEASE_V1_10,
                charge_for_ty_tag_dependencies: self.gas_feature_version() >= RELEASE_V1_27,
            };
            let function = loader.load_instantiated_function(
                &legacy_loader_config,
                gas_meter,
                traversal_context,
                entry_fn.module(),
                entry_fn.function(),
                entry_fn.ty_args(),
            )?;

            // 用户定义 native entry function 不允许执行；native 入口只能由 framework 控制。
            if function.is_native() {
                return Err(
                    PartialVMError::new(StatusCode::USER_DEFINED_NATIVE_NOT_ALLOWED)
                        .with_message(
                            "Executing user defined native entry function is not allowed"
                                .to_string(),
                        )
                        .finish(Location::Module(entry_fn.module().clone()))
                        .into_vm_status(),
                );
            }

            // 该检查原本应在 1.11 feature gate 中引入；保留在这里以兼容历史行为。
            if function.is_friend_or_private() {
                let maybe_randomness_annotation = get_randomness_annotation_for_entry_function(
                    entry_fn,
                    &function.owner_as_module()?.metadata,
                );
                if maybe_randomness_annotation.is_some() {
                    session.mark_unbiasable();
                }
            }

            let args = dispatch_transaction_arg_validation!(
                session,
                &loader,
                gas_meter,
                traversal_context,
                serialized_signers,
                entry_fn.args().to_vec(),
                &function,
                self.features().is_enabled(FeatureFlag::STRUCT_CONSTRUCTORS),
            )?;

            // 执行前再次确认目标确实是 entry function，避免私有/普通函数被交易入口直接调用。
            function.is_entry_or_err()?;
            session.execute_loaded_function(
                function,
                args,
                gas_meter,
                traversal_context,
                &loader,
                trace_recorder,
            )?;
            Ok(())
        })
    }

    /// 收取交易 intrinsic gas 以及认证/加密相关附加费用。
    ///
    /// regular 和 multisig 执行路径都会在开始时调用它，确保即使后续 payload 解析或解密失败，
    /// 也已经为交易大小和认证方案消耗计费。
    fn charge_intrinsic_and_surcharges(
        gas_meter: &mut impl AptosGasMeter,
        txn_data: &TransactionMetadata,
    ) -> Result<(), VMStatus> {
        gas_meter.charge_intrinsic_gas_for_transaction(txn_data.transaction_size())?;
        if txn_data.is_keyless() {
            gas_meter.charge_keyless()?;
        }
        if txn_data.is_slh_dsa_sha2_128s() {
            gas_meter.charge_slh_dsa_sha2_128s()?;
        }
        if txn_data.is_encrypted_txn() {
            gas_meter.charge_encrypted_txn_decryption()?;
        }
        Ok(())
    }

    fn execute_script_or_entry_function<'a, 'r>(
        &self,
        resolver: &'r impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        mut session: UserSession<'r>,
        serialized_signers: &SerializedSigners,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext<'a>,
        txn_data: &TransactionMetadata,
        executable: TransactionExecutableRef<'a>, // TODO[Orderless]: Check what's the right lifetime to use here.
        log_context: &AdapterLogSchema,
        change_set_configs: &ChangeSetConfigs,
        trace_recorder: &mut impl TraceRecorder,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        fail_point!("aptos_vm::execute_script_or_entry_function", |_| {
            Err(VMStatus::Error {
                status_code: StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                sub_status: Some(unknown_invariant_violation::EPARANOID_FAILURE),
                message: None,
            })
        });

        Self::charge_intrinsic_and_surcharges(gas_meter, txn_data)?;

        match executable {
            TransactionExecutableRef::Script(script) => {
                session.execute(|session| {
                    self.validate_and_execute_script(
                        session,
                        serialized_signers,
                        code_storage,
                        gas_meter,
                        traversal_context,
                        script,
                        trace_recorder,
                    )
                })?;
            },
            TransactionExecutableRef::EntryFunction(entry_fn) => {
                session.execute(|session| {
                    self.validate_and_execute_entry_function(
                        code_storage,
                        session,
                        serialized_signers,
                        gas_meter,
                        traversal_context,
                        entry_fn,
                        trace_recorder,
                    )
                })?;
            },
            TransactionExecutableRef::Encrypted => {
                // 如果执行到这里 payload 仍是 `Encrypted`，说明解密阶段未能提供明文 payload。
                // 返回错误让调用方进入 failure epilogue，从而递增 sequence number 并收取 gas。
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some(
                        "Encrypted transaction decryption failed; payload not available"
                            .to_string(),
                    ),
                ));
            },
            // 本函数只应接收 script 或 entry function payload；其它类型由上层分支处理。
            _ => unreachable!("Only scripts or entry functions are executed"),
        };

        let user_session_change_set = self.resolve_pending_code_publish_and_finish_user_session(
            session,
            resolver,
            code_storage,
            gas_meter,
            traversal_context,
            change_set_configs,
        )?;

        let epilogue_session = self.charge_change_set_and_respawn_session(
            user_session_change_set,
            resolver,
            code_storage,
            gas_meter,
            txn_data,
        )?;

        // ============= 从这里开始 gas fee 不允许再改变 =============

        self.success_transaction_cleanup(
            epilogue_session,
            code_storage,
            serialized_signers,
            gas_meter,
            txn_data,
            log_context,
            change_set_configs,
            traversal_context,
        )
    }

    fn charge_change_set(
        &self,
        change_set: &mut impl ChangeSetInterface,
        gas_meter: &mut impl AptosGasMeter,
        txn_data: &TransactionMetadata,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
    ) -> Result<GasQuantity<Octa>, VMStatus> {
        gas_meter.charge_io_gas_for_transaction(txn_data.transaction_size())?;
        for event in change_set.events_iter() {
            gas_meter.charge_io_gas_for_event(event)?;
        }
        for (key, op_size) in change_set.write_set_size_iter() {
            gas_meter.charge_io_gas_for_write(key, &op_size)?;
        }

        let mut storage_refund = gas_meter.process_storage_fee_for_all(
            change_set,
            txn_data.transaction_size,
            txn_data.gas_unit_price,
            resolver.as_executor_view(),
            module_storage,
        )?;
        if !self.features().is_storage_deletion_refund_enabled() {
            storage_refund = 0.into();
        }

        Ok(storage_refund)
    }

    fn charge_change_set_and_respawn_session<'r>(
        &self,
        mut user_session_change_set: UserSessionChangeSet,
        resolver: &'r impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        gas_meter: &mut impl AptosGasMeter,
        txn_data: &TransactionMetadata,
    ) -> Result<EpilogueSession<'r>, VMStatus> {
        let storage_refund = self.charge_change_set(
            &mut user_session_change_set,
            gas_meter,
            txn_data,
            resolver,
            module_storage,
        )?;

        // TODO[agg_v1]：为 aggregator 写入补充费用计算。
        Ok(EpilogueSession::on_user_session_success(
            self,
            txn_data,
            resolver,
            user_session_change_set,
            storage_refund,
        ))
    }

    // multisig 交易执行分三步：
    // 1. 取出待执行 payload；payload 可能在创建 multisig 交易时已存到链上。
    // 2. 执行目标 payload。失败时丢弃用户 session，但保留 gas meter 和失败对象；成功时保留
    //    session，并处理必要的模块发布收尾。
    // 3. 调用 multisig account 模块中的 post transaction cleanup，把第 2 步结果写回。
    fn execute_multisig_transaction<'r>(
        &self,
        resolver: &'r impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        mut session: UserSession<'r>,
        serialized_signers: &SerializedSigners,
        prologue_session_change_set: &SystemSessionChangeSet,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        txn_data: &TransactionMetadata,
        executable: TransactionExecutableRef,
        multisig_address: AccountAddress,
        log_context: &AdapterLogSchema,
        change_set_configs: &ChangeSetConfigs,
        trace_recorder: &mut impl TraceRecorder,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        fail_point!("move_adapter::execute_multisig_transaction", |_| {
            Err(VMStatus::error(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                None,
            ))
        });

        Self::charge_intrinsic_and_surcharges(gas_meter, txn_data)?;

        // 第 1 步：获取 payload。这里任何错误都会导致整笔 multisig 交易失败。
        let invariant_violation_error = || {
            PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                .with_message("MultiSig transaction error".to_string())
                .finish(Location::Undefined)
        };
        let provided_payload = match executable {
            TransactionExecutableRef::EntryFunction(entry_func) => {
                // TODO[Orderless]：为了向后兼容仍使用 `MultisigTransactionPayload` 编码；后续需要
                // 设计迁移路径并废弃旧格式。
                bcs::to_bytes(&MultisigTransactionPayload::EntryFunction(
                    entry_func.clone(),
                ))
                .map_err(|_| invariant_violation_error())?
            },
            TransactionExecutableRef::Empty => {
                // 未随交易提供 payload 时默认传空字节；feature 开启后由链上逻辑显式判断是否
                // abort payload 不匹配。
                if self
                    .features()
                    .is_abort_if_multisig_payload_mismatch_enabled()
                {
                    vec![]
                } else {
                    bcs::to_bytes::<Vec<u8>>(&vec![]).map_err(|_| invariant_violation_error())?
                }
            },
            TransactionExecutableRef::Script(script) => {
                if !self.features().is_multisig_script_enabled() {
                    let s = VMStatus::error(
                        StatusCode::FEATURE_UNDER_GATING,
                        Some("Multisig script payload is not enabled".to_string()),
                    );
                    return Ok((s, discarded_output(StatusCode::FEATURE_UNDER_GATING)));
                }
                bcs::to_bytes(&MultisigTransactionPayload::Script(script.clone()))
                    .map_err(|_| invariant_violation_error())?
            },
            TransactionExecutableRef::Encrypted => {
                // 解密失败时返回错误，让调用方运行 failure epilogue，递增 sequence number 并收取
                // gas。
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some(
                        "Encrypted multisig transaction decryption failed; payload not available"
                            .to_string(),
                    ),
                ));
            },
        };
        // 这里失败会直接向上传播；payload 获取失败意味着 multisig 账户模块无法给出可执行目标。
        let payload_bytes: Vec<Vec<u8>> = session
            .execute(|session| {
                session.execute_function_bypass_visibility(
                    &MULTISIG_ACCOUNT_MODULE,
                    GET_NEXT_TRANSACTION_PAYLOAD,
                    vec![],
                    serialize_values(&vec![
                        MoveValue::Address(multisig_address),
                        MoveValue::vector_u8(provided_payload),
                    ]),
                    gas_meter,
                    traversal_context,
                    code_storage,
                )
            })?
            .return_values
            .into_iter()
            .map(|(bytes, _ty)| bytes)
            .collect::<Vec<_>>();
        let payload_bytes = payload_bytes
            .first()
            // payload 要么已经存链上，要么随交易一并传入；两者都没有时属于不变量错误。
            .ok_or_else(|| {
                PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                    .with_message("Multisig payload bytes return error".to_string())
                    .finish(Location::Undefined)
            })?;
        // 需要反序列化两次：第一次把 Move 返回值解析成 `vec<u8>`，第二次把内部字节解析成
        // `MultisigTransactionPayload`。任一阶段失败都表示用户在创建或执行 multisig 交易时提供
        // 了错误 payload 数据。
        let deserialization_error = || {
            PartialVMError::new(StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT)
                .finish(Location::Undefined)
        };
        let payload_bytes =
            bcs::from_bytes::<Vec<u8>>(payload_bytes).map_err(|_| deserialization_error())?;
        let payload = bcs::from_bytes::<MultisigTransactionPayload>(&payload_bytes)
            .map_err(|_| deserialization_error())?;

        // 第 2 步：执行目标 payload。这里允许目标 payload 执行失败；失败时丢弃当前 session 并
        // 新建 cleanup session，确保内部调用产生的数据改动不会持久化。即使目标 payload 失败，
        // multisig 交易本身仍会被视为已经执行。
        let execution_result = self.execute_multisig_payload(
            resolver,
            code_storage,
            session,
            gas_meter,
            traversal_context,
            multisig_address,
            &payload,
            change_set_configs,
            trace_recorder,
        );

        // 第 3 步：把第 2 步结果传给 multisig account 模块的 cleanup 函数。cleanup 与普通用户
        // 交易的 success/failure 收尾一致，不额外收取执行 gas 或写集 gas。
        let cleanup_args = serialize_values(&vec![
            MoveValue::Address(txn_data.sender),
            MoveValue::Address(multisig_address),
            MoveValue::vector_u8(payload_bytes),
        ]);

        let epilogue_session = match execution_result {
            Err(execution_error) => self.failure_multisig_payload_cleanup(
                resolver,
                code_storage,
                prologue_session_change_set,
                execution_error,
                txn_data,
                cleanup_args,
                traversal_context,
            )?,
            Ok(user_session_change_set) => {
                // 在 cleanup 前先为目标 payload 的写集计费。这样 cleanup 自身写入不再收费，和外层
                // success cleanup 规则一致，也避免 cleanup 阶段因 gas 用尽而无法记录执行结果。
                let mut epilogue_session = self.charge_change_set_and_respawn_session(
                    user_session_change_set,
                    resolver,
                    code_storage,
                    gas_meter,
                    txn_data,
                )?;
                epilogue_session.execute(|session| {
                    session
                        .execute_function_bypass_visibility(
                            &MULTISIG_ACCOUNT_MODULE,
                            SUCCESSFUL_TRANSACTION_EXECUTION_CLEANUP,
                            vec![],
                            cleanup_args,
                            &mut UnmeteredGasMeter,
                            traversal_context,
                            code_storage,
                        )
                        .map_err(|e| e.into_vm_status())
                })?;
                epilogue_session
            },
        };

        // TODO(Gas)：为 aggregator 写入补充费用计算。
        self.success_transaction_cleanup(
            epilogue_session,
            code_storage,
            serialized_signers,
            gas_meter,
            txn_data,
            log_context,
            change_set_configs,
            traversal_context,
        )
    }

    fn execute_multisig_payload(
        &self,
        resolver: &impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        mut session: UserSession,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        multisig_address: AccountAddress,
        payload: &MultisigTransactionPayload,
        change_set_configs: &ChangeSetConfigs,
        trace_recorder: &mut impl TraceRecorder,
    ) -> Result<UserSessionChangeSet, VMStatus> {
        let serialized_signers =
            SerializedSigners::new(vec![serialized_signer(&multisig_address)], None);

        // 如果目标 payload 参数无效，multisig 交易仍被视为“已执行但失败”。走到这里时 payload
        // 已经被 multisig 账户消费，不能安全回到未执行状态。
        session.execute(|session| match payload {
            MultisigTransactionPayload::EntryFunction(entry_function) => self
                .validate_and_execute_entry_function(
                    code_storage,
                    session,
                    &serialized_signers,
                    gas_meter,
                    traversal_context,
                    entry_function,
                    trace_recorder,
                ),
            MultisigTransactionPayload::Script(script) => self.validate_and_execute_script(
                session,
                &serialized_signers,
                code_storage,
                gas_meter,
                traversal_context,
                script,
                trace_recorder,
            ),
        })?;

        // 如果 multisig payload 发布模块，需要解析 pending publish request 并完成用户 session。
        self.resolve_pending_code_publish_and_finish_user_session(
            session,
            resolver,
            code_storage,
            gas_meter,
            traversal_context,
            change_set_configs,
        )
    }

    fn failure_multisig_payload_cleanup<'r>(
        &self,
        resolver: &'r impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        prologue_session_change_set: &SystemSessionChangeSet,
        execution_error: VMStatus,
        txn_data: &TransactionMetadata,
        mut cleanup_args: Vec<Vec<u8>>,
        traversal_context: &mut TraversalContext,
    ) -> Result<EpilogueSession<'r>, VMStatus> {
        // 为 cleanup 创建干净 session，不包含前面失败的内部函数调用产生的任何 change set。
        let mut epilogue_session = EpilogueSession::on_user_session_failure(
            self,
            txn_data,
            resolver,
            prologue_session_change_set.clone(),
        );
        let execution_error = ExecutionError::try_from(execution_error)
            .map_err(|_| VMStatus::error(StatusCode::UNREACHABLE, None))?;
        // `ExecutionError` 序列化理论上不会失败；若失败则表示内部不变量被破坏。
        cleanup_args.push(bcs::to_bytes(&execution_error).map_err(|_| {
            PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                .with_message("MultiSig payload cleanup error.".to_string())
                .finish(Location::Undefined)
        })?);
        epilogue_session.execute(|session| {
            session
                .execute_function_bypass_visibility(
                    &MULTISIG_ACCOUNT_MODULE,
                    FAILED_TRANSACTION_EXECUTION_CLEANUP,
                    vec![],
                    cleanup_args,
                    &mut UnmeteredGasMeter,
                    traversal_context,
                    module_storage,
                )
                .map_err(|e| e.into_vm_status())
        })?;
        Ok(epilogue_session)
    }

    /// 反序列化 module bundle。
    ///
    /// 该函数只把字节解析成 `CompiledModule`，不执行兼容性、依赖、metadata 或 gas 检查；这些
    /// 约束由 publish request 后续阶段处理。
    fn deserialize_module_bundle(&self, modules: &ModuleBundle) -> VMResult<Vec<CompiledModule>> {
        let mut result = vec![];
        for module_blob in modules.iter() {
            match CompiledModule::deserialize_with_config(
                module_blob.code(),
                self.deserializer_config(),
            ) {
                Ok(module) => {
                    result.push(module);
                },
                Err(_err) => {
                    return Err(PartialVMError::new(StatusCode::CODE_DESERIALIZATION_ERROR)
                        .finish(Location::Undefined))
                },
            }
        }
        Ok(result)
    }

    /// 解析通过 `NativeCodeContext` 注册的 pending code publish request，并结束用户 session。
    ///
    /// 没有发布请求时直接 finish 用户 session 并返回空 module write set；有发布请求时需要先
    /// 反序列化模块、计费旧版本/新模块/依赖、验证 metadata 与资源组，再运行模块初始化。
    fn resolve_pending_code_publish_and_finish_user_session(
        &self,
        mut session: UserSession,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        change_set_configs: &ChangeSetConfigs,
    ) -> Result<UserSessionChangeSet, VMStatus> {
        let maybe_publish_request = session.execute(|session| session.extract_publish_request());
        if maybe_publish_request.is_none() {
            let change_set = session.finish(change_set_configs, module_storage)?;
            return UserSessionChangeSet::new(
                change_set,
                ModuleWriteSet::empty(),
                change_set_configs,
            );
        }

        let PublishRequest {
            destination,
            bundle,
            expected_modules,
            allowed_deps,
            check_compat: _,
        } = maybe_publish_request.expect("Publish request exists");

        let modules = self.deserialize_module_bundle(&bundle)?;
        let modules: &Vec<CompiledModule> =
            traversal_context.referenced_module_bundles.alloc(modules);

        // 无论 lazy loading 是否启用，都必须计费两类模块：
        // 1. 旧版本模块，因为兼容性检查会读取它们。
        // 2. 将要发布的新模块。
        if self.gas_feature_version() >= RELEASE_V1_10 {
            // 对已存在模块的旧版本计费，覆盖升级场景的兼容性读取。
            for module in modules.iter() {
                let addr = module.self_addr();
                let name = module.self_name();

                if !traversal_context.visit_if_not_special_address(addr, name) {
                    continue;
                }

                let size_if_old_module_exists = module_storage
                    .unmetered_get_module_size(addr, name)?
                    .map(|v| v as u64);
                if let Some(old_size) = size_if_old_module_exists {
                    gas_meter
                        .charge_dependency(
                            DependencyKind::Existing,
                            addr,
                            name,
                            NumBytes::new(old_size),
                        )
                        .map_err(|err| {
                            err.finish(Location::Module(ModuleId::new(*addr, name.to_owned())))
                        })?;
                }
            }

            // 对即将发布的 bundle 中所有模块计费。
            for (module, blob) in modules.iter().zip(bundle.iter()) {
                let addr = module.self_addr();
                let name = module.self_name();
                gas_meter
                    .charge_dependency(
                        DependencyKind::New,
                        addr,
                        name,
                        NumBytes::new(blob.code().len() as u64),
                    )
                    .map_err(|err| err.finish(Location::Undefined))?;

                // lazy loading 下，把 bundle 内模块标为已访问，避免模块初始化时重复计费。
                if self.features().is_lazy_loading_enabled() {
                    traversal_context.visit_if_not_special_address(addr, name);
                }
            }

            // 对发布包的直接依赖计费。
            self.charge_package_dependencies(
                module_storage,
                gas_meter,
                traversal_context,
                modules,
            )?;
        }

        for (module, blob) in modules.iter().zip(bundle.iter()) {
            // TODO(Gas)：复杂度预算应改为可配置参数。
            let budget = 2048 + blob.code().len() as u64 * 20;
            move_binary_format::check_complexity::check_module_complexity(module, budget)
                .map_err(|err| err.finish(Location::Undefined))?;
        }

        self.validate_publish_request(
            module_storage,
            traversal_context,
            gas_meter,
            modules,
            expected_modules,
            allowed_deps,
        )?;

        let check_struct_layout = true;
        let check_friend_linking = !self
            .features()
            .is_enabled(FeatureFlag::TREAT_FRIEND_AS_PRIVATE);
        // TODO(#17171)：1.34 全量上线后移除该兼容性 bug 开关。
        let function_compat_bug = self.gas_feature_version() < gas_feature_versions::RELEASE_V1_34;
        let compatibility_checks = Compatibility::new(
            check_struct_layout,
            check_friend_linking,
            self.timed_features()
                .is_enabled(TimedFeatureFlag::EntryCompatibility),
            function_compat_bug,
        );

        session.finish_with_module_publishing_and_initialization(
            resolver,
            module_storage,
            gas_meter,
            traversal_context,
            self.features(),
            self.gas_feature_version(),
            change_set_configs,
            destination,
            bundle,
            modules,
            compatibility_checks,
        )
    }

    fn charge_package_dependencies<'a>(
        &self,
        module_storage: &impl AptosModuleStorage,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext<'a>,
        modules: &'a [CompiledModule],
    ) -> Result<(), VMStatus> {
        // 先计算 bundle 内所有 module id。后续依赖和 friend 计费/检查要排除这些模块，避免把同一
        // bundle 内部引用当作外部依赖。
        let module_ids_in_bundle = modules
            .iter()
            .map(|module| (module.self_addr(), module.self_name()))
            .collect::<BTreeSet<_>>();

        // 非 lazy loading 路径会遍历完整传递依赖并计费，包括直接依赖和 friend 的递归依赖。
        if !self.features().is_lazy_loading_enabled() {
            check_dependencies_and_charge_gas(
                module_storage,
                gas_meter,
                traversal_context,
                modules
                    .iter()
                    .flat_map(|module| {
                        module
                            .immediate_dependencies_iter()
                            .chain(module.immediate_friends_iter())
                    })
                    .filter(|addr_and_name| !module_ids_in_bundle.contains(addr_and_name)),
            )?;
            return Ok(());
        }

        // 以下是 lazy loading 路径。

        // lazy loading 下链接检查只访问直接依赖，不遍历完整闭包，因此这里显式为直接依赖计费。
        for (dep_addr, dep_name) in modules
            .iter()
            .flat_map(|module| module.immediate_dependencies_iter())
            .filter(|addr_and_name| !module_ids_in_bundle.contains(addr_and_name))
        {
            if traversal_context.visit_if_not_special_address(dep_addr, dep_name) {
                let size = module_storage
                    .unmetered_get_existing_module_size(dep_addr, dep_name)
                    .map(|v| v as u64)?;
                gas_meter
                    .charge_dependency(
                        DependencyKind::Existing,
                        dep_addr,
                        dep_name,
                        NumBytes::new(size),
                    )
                    .map_err(|err| err.finish(Location::Undefined))?;
            }
        }

        // 发布时 friend 必须限制在同一个 package/bundle 内，避免新模块声明外部 friend 破坏封装。
        for (friend_addr, friend_name) in modules
            .iter()
            .flat_map(|module| module.immediate_friends_iter())
        {
            if !module_ids_in_bundle.contains(&(friend_addr, friend_name)) {
                let msg = format!(
                    "Module {}::{} is declared as a friend and should be part of the \
                             module bundle, but it is not",
                    friend_addr, friend_name
                );
                let err = PartialVMError::new(StatusCode::FRIEND_NOT_FOUND_IN_MODULE_BUNDLE)
                    .with_message(msg)
                    .finish(Location::Undefined)
                    .into_vm_status();
                return Err(err);
            }
        }
        Ok(())
    }

    /// 验证模块发布请求。
    ///
    /// 验证内容包括 unstable bytecode、native 声明、注册模块集合、允许依赖、metadata、资源组
    /// 和事件定义。该函数只做校验和必要计费，不把模块写入最终 change set。
    fn validate_publish_request(
        &self,
        module_storage: &impl AptosModuleStorage,
        traversal_context: &mut TraversalContext,
        gas_meter: &mut impl GasMeter,
        modules: &[CompiledModule],
        mut expected_modules: BTreeSet<String>,
        allowed_deps: Option<BTreeMap<AccountAddress, BTreeSet<String>>>,
    ) -> VMResult<()> {
        self.reject_unstable_bytecode(modules)?;
        native_validation::validate_module_natives(modules)?;

        for m in modules {
            if !expected_modules.remove(m.self_id().name().as_str()) {
                return Err(Self::metadata_validation_error(&format!(
                    "unregistered module: '{}'",
                    m.self_id().name()
                )));
            }
            if let Some(allowed) = &allowed_deps {
                for dep in m.immediate_dependencies() {
                    if !allowed
                        .get(dep.address())
                        .map(|modules| {
                            modules.contains("") || modules.contains(dep.name().as_str())
                        })
                        .unwrap_or(false)
                    {
                        return Err(Self::metadata_validation_error(&format!(
                            "unregistered dependency: '{}'",
                            dep
                        )));
                    }
                }
            }
            verify_module_metadata_for_module_publishing(m, self.features())
                .map_err(|err| Self::metadata_validation_error(&err.to_string()))?;
        }

        resource_groups::validate_resource_groups(
            self.features(),
            module_storage,
            traversal_context,
            gas_meter,
            modules,
        )?;
        event_validation::validate_module_events(
            self.features(),
            module_storage,
            traversal_context,
            modules,
        )?;

        if !expected_modules.is_empty() {
            return Err(Self::metadata_validation_error(
                "not all registered modules published",
            ));
        }
        Ok(())
    }

    /// 根据 metadata 中的 unstable 标记判断 bytecode 是否可发布到 mainnet。
    ///
    /// 非 mainnet 不拒绝 unstable 标记；mainnet 上任何模块带 unstable metadata 都会被拒绝，避免
    /// 实验字节码进入生产链。
    fn reject_unstable_bytecode(&self, modules: &[CompiledModule]) -> VMResult<()> {
        if self.chain_id().is_mainnet() {
            for module in modules {
                if let Some(metadata) = get_compilation_metadata(module) {
                    if metadata.unstable {
                        return Err(PartialVMError::new(StatusCode::UNSTABLE_BYTECODE_REJECTED)
                            .with_message(
                                "code marked unstable is not published on mainnet".to_string(),
                            )
                            .finish(Location::Undefined));
                    }
                }
            }
        }
        Ok(())
    }

    /// 根据 metadata 中的 unstable 标记判断脚本是否可在 mainnet 运行。
    pub fn reject_unstable_bytecode_for_script(&self, script: &CompiledScript) -> VMResult<()> {
        if self.chain_id().is_mainnet() {
            if let Some(metadata) = get_compilation_metadata(script) {
                if metadata.unstable {
                    return Err(PartialVMError::new(StatusCode::UNSTABLE_BYTECODE_REJECTED)
                        .with_message("script marked unstable cannot be run on mainnet".to_string())
                        .finish(Location::Script));
                }
            }
        }
        Ok(())
    }

    fn metadata_validation_error(msg: &str) -> VMError {
        PartialVMError::new(StatusCode::CONSTRAINT_NOT_SATISFIED)
            .with_message(format!("metadata and code bundle mismatch: {}", msg))
            .finish(Location::Undefined)
    }

    fn validate_signed_transaction(
        &self,
        session: &mut SessionExt<impl AptosMoveResolver>,
        module_storage: &impl ModuleStorage,
        transaction: &SignedTransaction,
        transaction_data: &TransactionMetadata,
        log_context: &AdapterLogSchema,
        traversal_context: &mut TraversalContext,
        gas_meter: &mut impl AptosGasMeter,
    ) -> Result<SerializedSigners, VMStatus> {
        // 先检查交易格式，避免后续 prologue 在无效 signer 集合上读取链上状态。
        if transaction.contains_duplicate_signers() {
            return Err(VMStatus::error(
                StatusCode::SIGNERS_CONTAIN_DUPLICATES,
                None,
            ));
        }

        let keyless_authenticators = aptos_types::keyless::get_authenticators(transaction)
            .map_err(|_| VMStatus::error(StatusCode::INVALID_SIGNATURE, None))?;

        // 存在 keyless 交易 authenticator 时逐一验证；simulation 路径跳过外部证明校验。
        if !keyless_authenticators.is_empty() && !self.is_simulation {
            keyless_validation::validate_authenticators(
                self.environment().keyless_pvk(),
                self.environment().keyless_configuration(),
                &keyless_authenticators,
                self.features(),
                session.resolver,
                module_storage,
            )?;
        }

        // Account Abstraction 的 dispatchable authentication 会在 Move 中执行认证函数。
        let senders = transaction_data.senders();
        let proofs = transaction_data.authentication_proofs();

        // sender 数量必须与 authentication proof 数量一致，否则无法为每个 signer 建立认证上下文。
        if senders.len() != proofs.len() {
            return Err(VMStatus::error(
                StatusCode::INVALID_NUMBER_OF_AUTHENTICATION_PROOFS,
                Some(format!(
                    "Mismatch between senders count ({}) and authentication proofs count ({})",
                    senders.len(),
                    proofs.len()
                )),
            ));
        }

        // 处理 fee payer signer。抽象认证会执行对应函数，普通认证直接序列化 signer。
        let fee_payer_signer = if let Some(fee_payer) = transaction_data.fee_payer {
            Some(match &transaction_data.fee_payer_authentication_proof {
                Some(AuthenticationProof::Abstract {
                    function_info,
                    auth_data,
                }) => {
                    let enabled = match auth_data {
                        AbstractAuthenticationData::V1 { .. } => {
                            self.features().is_account_abstraction_enabled()
                        },
                        AbstractAuthenticationData::DerivableV1 { .. } => {
                            self.features().is_derivable_account_abstraction_enabled()
                        },
                    };
                    if enabled {
                        dispatchable_authenticate(
                            session,
                            gas_meter,
                            fee_payer,
                            function_info.clone(),
                            auth_data,
                            traversal_context,
                            module_storage,
                        )
                        .map_err(|mut vm_error| {
                            if vm_error.major_status() == OUT_OF_GAS {
                                vm_error
                                    .set_major_status(ACCOUNT_AUTHENTICATION_GAS_LIMIT_EXCEEDED);
                            }
                            vm_error.into_vm_status()
                        })
                    } else {
                        return Err(VMStatus::error(StatusCode::FEATURE_UNDER_GATING, None));
                    }
                },
                _ => Ok(serialized_signer(&fee_payer)),
            }?)
        } else {
            None
        };
        let sender_signers = itertools::zip_eq(senders, proofs)
            .map(|(sender, proof)| match proof {
                AuthenticationProof::Abstract {
                    function_info,
                    auth_data,
                } => {
                    let enabled = match auth_data {
                        AbstractAuthenticationData::V1 { .. } => {
                            self.features().is_account_abstraction_enabled()
                        },
                        AbstractAuthenticationData::DerivableV1 { .. } => {
                            self.features().is_derivable_account_abstraction_enabled()
                        },
                    };
                    if enabled {
                        dispatchable_authenticate(
                            session,
                            gas_meter,
                            sender,
                            function_info.clone(),
                            auth_data,
                            traversal_context,
                            module_storage,
                        )
                        .map_err(|mut vm_error| {
                            if vm_error.major_status() == OUT_OF_GAS {
                                vm_error
                                    .set_major_status(ACCOUNT_AUTHENTICATION_GAS_LIMIT_EXCEEDED);
                            }
                            vm_error.into_vm_status()
                        })
                    } else {
                        Err(VMStatus::error(StatusCode::FEATURE_UNDER_GATING, None))
                    }
                },
                _ => Ok(serialized_signer(&sender)),
            })
            .collect::<Result<_, _>>()?;

        let serialized_signers = SerializedSigners::new(sender_signers, fee_payer_signer);

        if matches!(transaction.payload(), TransactionPayload::Payload(_))
            && !self.features().is_transaction_payload_v2_enabled()
        {
            return Err(VMStatus::error(
                StatusCode::FEATURE_UNDER_GATING,
                Some(
                    "User transactions with TransactionPayloadInner variant are not yet supported"
                        .to_string(),
                ),
            ));
        }

        if !self.features().is_orderless_txns_enabled() {
            if let ReplayProtector::Nonce(_) = transaction.replay_protector() {
                return Err(VMStatus::error(
                    StatusCode::FEATURE_UNDER_GATING,
                    Some("Orderless transactions are not yet supported".to_string()),
                ));
            }
        }

        if transaction.payload().is_encrypted_variant()
            && !self.features().is_encrypted_transactions_enabled()
        {
            return Err(VMStatus::error(
                StatusCode::FEATURE_UNDER_GATING,
                Some("Encrypted transactions are not yet supported".to_string()),
            ));
        }

        // prologue 必须在所有格式和认证 feature 检查之后运行。若提前运行，同一 sender 多笔交易
        // 可能先撞到 `SEQUENCE_NUMBER_TOO_NEW`，从而跳过本应执行的 payload/认证格式校验。
        let executable = transaction
            .executable_ref()
            .map_err(|_| deprecated_module_bundle!())?;
        let extra_config = transaction.extra_config();
        self.run_prologue_with_payload(
            session,
            module_storage,
            &serialized_signers,
            executable,
            extra_config,
            transaction_data,
            log_context,
            traversal_context,
        )?;
        Ok(serialized_signers)
    }

    // 用户交易执行失败时调用，用于决定 discard 交易还是运行 failure cleanup 并保留收费结果。
    fn on_user_transaction_execution_failure(
        &self,
        prologue_session_change_set: SystemSessionChangeSet,
        err: VMStatus,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        serialized_signers: &SerializedSigners,
        txn_data: &TransactionMetadata,
        log_context: &AdapterLogSchema,
        gas_meter: &mut impl AptosGasMeter,
        change_set_configs: &ChangeSetConfigs,
        traversal_context: &mut TraversalContext,
    ) -> (VMStatus, VMOutput) {
        self.failed_transaction_cleanup(
            prologue_session_change_set,
            err,
            gas_meter,
            txn_data,
            resolver,
            module_storage,
            serialized_signers,
            log_context,
            change_set_configs,
            traversal_context,
        )
    }

    fn execute_user_transaction_impl(
        &self,
        resolver: &impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        txn: &SignedTransaction,
        txn_data: TransactionMetadata,
        log_context: &AdapterLogSchema,
        gas_meter: &mut impl AptosGasMeter,
        mut trace_recorder: impl TraceRecorder,
    ) -> (VMStatus, VMOutput) {
        let _timer = VM_TIMER.timer_with_label("AptosVM::execute_user_transaction_impl");

        let traversal_storage = TraversalStorage::new();
        let mut traversal_context = TraversalContext::new(&traversal_storage);

        // 执行前重新校验交易。mempool 校验和执行之间状态可能变化，因此 VM 必须在当前 resolver
        // 上再次运行 prologue/认证检查。
        let mut prologue_session = PrologueSession::new(self, &txn_data, resolver);
        let initial_gas = gas_meter.balance();
        let serialized_signers = unwrap_or_discard!(prologue_session.execute(|session| {
            self.validate_signed_transaction(
                session,
                code_storage,
                txn,
                &txn_data,
                log_context,
                &mut traversal_context,
                gas_meter,
            )
        }));

        if self.features().is_account_abstraction_enabled()
            || self.features().is_derivable_account_abstraction_enabled()
        {
            let max_aa_gas = unwrap_or_discard!(self.gas_params(log_context))
                .vm
                .txn
                .max_aa_gas;
            if max_aa_gas < txn_data.max_gas_amount() {
                // Account Abstraction 认证阶段最多只能使用 `max_aa_gas`。认证完成后把余额恢复到
                // 用户声明的 max gas，后续 payload 执行按完整预算计费。
                unwrap_or_discard!(gas_meter
                    .inject_balance(txn_data.max_gas_amount().checked_sub(max_aa_gas).unwrap()));
            }
        } else {
            assert_eq!(initial_gas, gas_meter.balance());
        }

        let storage_gas_params = unwrap_or_discard!(self.storage_gas_params(log_context));
        let change_set_configs = &storage_gas_params.change_set_configs;
        let (prologue_change_set, mut user_session) = unwrap_or_discard!(prologue_session
            .into_user_session(self, &txn_data, resolver, change_set_configs, code_storage,));

        let should_create_account_resource_timer =
            VM_TIMER.timer_with_label("AptosVM::create_account_resource_lazily");
        let should_create_account_resource = unwrap_or_discard!(should_create_account_resource(
            &txn_data,
            self.features(),
            resolver,
            code_storage
        ));
        if should_create_account_resource {
            unwrap_or_discard!(
                user_session.execute(|session| create_account_if_does_not_exist(
                    session,
                    code_storage,
                    gas_meter,
                    txn.sender(),
                    &mut traversal_context,
                ))
            );
        }
        drop(should_create_account_resource_timer);

        let payload_timer =
            VM_TIMER.timer_with_label("AptosVM::execute_user_transaction_impl [payload]");

        // `validate_signed_transaction` 已经在 `TransactionPayloadV2` feature 未开启时丢弃
        // `TransactionPayloadInner` payload，因此这里无需重复检查 feature gate。
        let executable = match txn.executable_ref() {
            Ok(executable) => executable,
            Err(_) => return unwrap_or_discard!(Err(deprecated_module_bundle!())),
        };

        // 当解密管线明确要求 retry 时，不收费也不递增 sequence number，直接把交易重新入队。典型
        // 原因是每块解密批量上限已达，或区块中包含 epoch-ending vtxn，为避免泄露 sender 意图而
        // 跳过了解密。
        if let Some(reason) = txn.payload().decryption_failure_reason() {
            let message = match reason {
                DecryptionFailureReason::BatchLimitReached => {
                    Some("Encrypted transaction exceeded batch limit; retrying")
                },
                DecryptionFailureReason::ExecuteBlockLimitReached => {
                    Some("Encrypted transaction exceeded execute-block limit; retrying")
                },
                DecryptionFailureReason::EpochEndRetry => {
                    Some("Block contained an epoch-ending vtxn; retrying encrypted txn next epoch")
                },
                // TODO：`TrustedSetupExhausted` 是运维条件（epoch 存活时间超过 trusted setup 的
                // `num_rounds`）。当前继续走 failure epilogue 会因为系统问题向用户收费并递增
                // sequence number；应监控
                // `aptos_consensus_decryption_pipeline_txns_count{category="trusted_setup_exhausted"}`
                // 并在用户受影响前扩展 setup，后续考虑改成不收费的 discard 路径。
                DecryptionFailureReason::CryptoFailure
                | DecryptionFailureReason::ConfigUnavailable
                | DecryptionFailureReason::DecryptionKeyUnavailable
                | DecryptionFailureReason::ClaimedEntryFunctionMismatch
                | DecryptionFailureReason::PayloadHashMismatch
                | DecryptionFailureReason::EpochMismatch
                | DecryptionFailureReason::TrustedSetupExhausted => None,
            };
            if let Some(message) = message {
                return (
                    VMStatus::Error {
                        status_code: StatusCode::UNKNOWN_STATUS,
                        sub_status: None,
                        message: Some(message.to_string()),
                    },
                    VMOutput::empty_with_status(TransactionStatus::Retry),
                );
            }
        }

        let multisig_address = txn.multisig_address();
        let result = if let Some(multisig_address) = multisig_address {
            self.execute_multisig_transaction(
                resolver,
                code_storage,
                user_session,
                &serialized_signers,
                &prologue_change_set,
                gas_meter,
                &mut traversal_context,
                &txn_data,
                executable,
                multisig_address,
                log_context,
                change_set_configs,
                &mut trace_recorder,
            )
        } else {
            self.execute_script_or_entry_function(
                resolver,
                code_storage,
                user_session,
                &serialized_signers,
                gas_meter,
                &mut traversal_context,
                &txn_data,
                executable,
                log_context,
                change_set_configs,
                &mut trace_recorder,
            )
        };
        drop(payload_timer);

        let gas_usage = txn_data
            .max_gas_amount()
            .checked_sub(gas_meter.balance())
            .expect("Balance should always be less than or equal to max gas amount set");
        TXN_GAS_USAGE.observe(u64::from(gas_usage) as f64);

        let (vm_status, mut output) = result.unwrap_or_else(|err| {
            self.on_user_transaction_execution_failure(
                prologue_change_set,
                err,
                resolver,
                code_storage,
                &serialized_signers,
                &txn_data,
                log_context,
                gas_meter,
                change_set_configs,
                &mut traversal_context,
            )
        });
        if txn.is_encrypted_txn() {
            // 记录加密交易的 VM 执行结果，便于关联解密管线和最终 VM status。
            info!(
                "Encrypted user transaction executed. txn_hash={}, sender={}, status={:?}, gas_used={}, output_status={:?}, vm_status={:?}",
                txn.committed_hash(),
                txn.sender(),
                vm_status,
                gas_usage,
                output.status(),
                vm_status,
            );
        }

        // 只有用户交易成功时才保存完整执行 trace。失败交易的副作用会被丢弃，无需在 post-commit
        // 阶段回放 trace 做额外运行时检查。
        if output
            .status()
            .as_kept_status()
            .is_ok_and(|s| s.is_success())
        {
            output.set_trace(trace_recorder.finish());
        }

        (vm_status, output)
    }

    /// 执行用户交易的主入口，并允许调用方定制 gas meter。
    ///
    /// 该函数会创建交易 metadata、初始化 gas meter、按需启用 trace recorder，然后进入
    /// `execute_user_transaction_impl()`。返回的 gas meter 仍归调用方所有，便于测试或离线工具检查
    /// 计费细节。
    pub fn execute_user_transaction_with_custom_gas_meter<'a, C, G, F>(
        &self,
        resolver: &'a impl AptosMoveResolver,
        code_storage: &'a C,
        txn: &SignedTransaction,
        log_context: &AdapterLogSchema,
        make_gas_meter: F,
        auxiliary_info: &AuxiliaryInfo,
    ) -> Result<(VMStatus, VMOutput, G), VMStatus>
    where
        C: AptosCodeStorage + BlockSynchronizationKillSwitch,
        G: AptosGasMeter,
        F: FnOnce(
            u64,
            VMGasParameters,
            StorageGasParameters,
            Option<&TxnLimitsRequest>,
            Gas,
            &'a C,
        ) -> G,
    {
        self.check_authenticator_features(txn.authenticator_ref())?;
        let txn_metadata = TransactionMetadata::new(self, resolver, txn, auxiliary_info)?;

        let vm_params = self.gas_params(log_context)?.vm.clone();

        let initial_balance = if self.features().is_account_abstraction_enabled()
            || self.features().is_derivable_account_abstraction_enabled()
        {
            vm_params.txn.max_aa_gas.min(txn.max_gas_amount().into())
        } else {
            txn.max_gas_amount().into()
        };

        let mut gas_meter = make_gas_meter(
            self.gas_feature_version(),
            vm_params,
            self.storage_gas_params(log_context)?.clone(),
            txn_metadata.txn_limits.as_ref(),
            initial_balance,
            code_storage,
        );

        let (status, output) = if self.should_perform_async_runtime_checks_for_txn(txn) {
            self.execute_user_transaction_impl(
                resolver,
                code_storage,
                txn,
                txn_metadata,
                log_context,
                &mut gas_meter,
                FullTraceRecorder::new(),
            )
        } else {
            self.execute_user_transaction_impl(
                resolver,
                code_storage,
                txn,
                txn_metadata,
                log_context,
                &mut gas_meter,
                NoOpTraceRecorder,
            )
        };

        Ok((status, output, gas_meter))
    }

    /// 基于生产 gas meter 的替代用户交易执行入口。
    ///
    /// 离线分析工具可以在保持生产计费行为的同时包裹或扩展 gas meter，用于额外度量、profile 或
    /// 调试。
    pub fn execute_user_transaction_with_modified_gas_meter<'a, G, M, F>(
        &self,
        resolver: &'a impl AptosMoveResolver,
        code_storage: &'a (impl AptosCodeStorage + BlockSynchronizationKillSwitch),
        txn: &SignedTransaction,
        log_context: &AdapterLogSchema,
        modify_gas_meter: F,
        auxiliary_info: &AuxiliaryInfo,
    ) -> Result<(VMStatus, VMOutput, G), VMStatus>
    where
        F: FnOnce(
            MemoryTrackedGasMeterImpl<
                StandardGasMeter<StandardGasAlgebra<'a, NoopBlockSynchronizationKillSwitch>>,
                M,
            >,
        ) -> G,
        G: AptosGasMeter,
        M: MemoryAlgebra,
    {
        self.execute_user_transaction_with_custom_gas_meter(
            resolver,
            code_storage,
            txn,
            log_context,
            |gas_feature_version,
             vm_gas_params,
             storage_gas_params,
             txn_limits_request,
             meter_balance,
             _maybe_block_synchronization_kill_switch| {
                modify_gas_meter(make_prod_gas_meter_impl::<_, M>(
                    gas_feature_version,
                    vm_gas_params,
                    storage_gas_params,
                    txn_limits_request,
                    meter_balance,
                    &NoopBlockSynchronizationKillSwitch {},
                ))
            },
            auxiliary_info,
        )
    }

    /// 使用生产 gas meter 执行用户交易。
    ///
    /// 初始化失败时直接返回 discard output；成功进入执行后，具体 keep/discard/retry 由 VM 输出
    /// 和 cleanup 流程决定。
    pub fn execute_user_transaction(
        &self,
        resolver: &impl AptosMoveResolver,
        code_storage: &(impl AptosCodeStorage + BlockSynchronizationKillSwitch),
        txn: &SignedTransaction,
        log_context: &AdapterLogSchema,
        auxiliary_info: &AuxiliaryInfo,
    ) -> (VMStatus, VMOutput) {
        match self.execute_user_transaction_with_custom_gas_meter(
            resolver,
            code_storage,
            txn,
            log_context,
            make_prod_gas_meter,
            auxiliary_info,
        ) {
            Ok((vm_status, vm_output, _gas_meter)) => (vm_status, vm_output),
            Err(vm_status) => {
                let vm_output = discarded_output(vm_status.status_code());
                (vm_status, vm_output)
            },
        }
    }

    fn execute_write_set(
        &self,
        resolver: &impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        write_set_payload: &WriteSetPayload,
        txn_sender: Option<AccountAddress>,
        session_id: SessionId,
    ) -> Result<(VMChangeSet, ModuleWriteSet), VMStatus> {
        match write_set_payload {
            WriteSetPayload::Direct(change_set) => {
                // `Direct` writeset 永远不具备 delayed field 能力。执行后必须重启后续交易执行，
                // 因此它只能作为 delayed-field-enabled 上下文中的最后一笔交易。
                let (change_set, module_write_set) =
                    create_vm_change_set_with_module_write_set_when_delayed_field_optimization_disabled(
                        change_set.clone(),
                    );

                // `validate_waypoint_change_set` 会检查该条件，因此这里只记录错误。
                if !Self::should_restart_execution(change_set.events()) {
                    // 该不变量必须始终成立。尤其在 delayed-field-optimization-capable 上下文中，
                    // `Direct` writeset 已经包含物化写入；后续交易会假定 delayed fields 已交换且
                    // resource groups 已拆分，若继续执行会让版本化状态不一致。
                    error!(
                        "[aptos_vm] direct write set finished without requiring should_restart_execution");
                }

                Ok((change_set, module_write_set))
            },
            WriteSetPayload::Script { script, execute_as } => {
                let mut tmp_session = self.new_session(resolver, session_id, None);
                let senders = match txn_sender {
                    None => vec![serialized_signer(execute_as)],
                    Some(sender) => vec![serialized_signer(&sender), serialized_signer(execute_as)],
                };

                let traversal_storage = TraversalStorage::new();
                let mut traversal_context = TraversalContext::new(&traversal_storage);

                self.validate_and_execute_script(
                    &mut tmp_session,
                    &SerializedSigners::new(senders, None),
                    code_storage,
                    &mut UnmeteredGasMeter,
                    &mut traversal_context,
                    script,
                    &mut NoOpTraceRecorder,
                )?;

                let change_set_configs =
                    ChangeSetConfigs::unlimited_at_gas_feature_version(self.gas_feature_version());
                let change_set = tmp_session.finish(&change_set_configs, code_storage)?;

                // 脚本理论上可以发布模块，但应通过 native context 产生 publish request；直接执行
                // writeset script 时 module write set 必须保持为空。
                Ok((change_set, ModuleWriteSet::empty()))
            },
        }
    }

    fn read_change_set(
        &self,
        executor_view: &dyn ExecutorView,
        resource_group_view: &dyn ResourceGroupView,
        change_set: &VMChangeSet,
        module_write_set: &ModuleWriteSet,
    ) -> PartialVMResult<()> {
        assert!(
            change_set.aggregator_v1_write_set().is_empty(),
            "Waypoint change set should not have any aggregator writes."
        );

        // Move 执行满足 read-before-write 属性。这里的 write set 直接来自交易 payload，因此需要
        // 预先读取每个即将被更新的 access path，让存储层和 Block-STM 依赖跟踪看到相同读集。
        for state_key in module_write_set.writes().keys() {
            executor_view.read_state_value(state_key).map_err(|err| {
                PartialVMError::new(StatusCode::STORAGE_ERROR)
                    .with_message(format!("Cannot read module at {:?}: {:?}", state_key, err))
            })?;
        }
        for (state_key, write_op) in change_set.resource_write_set().iter() {
            executor_view.get_resource_state_value(state_key, None)?;
            if let AbstractResourceWriteOp::WriteResourceGroup(group_write) = write_op {
                for (tag, (_, maybe_layout)) in group_write.inner_ops() {
                    resource_group_view.get_resource_from_group(
                        state_key,
                        tag,
                        maybe_layout.as_deref(),
                    )?;
                }
            }
        }

        Ok(())
    }

    fn validate_waypoint_change_set(
        events: &[(ContractEvent, Option<MoveTypeLayout>)],
        log_context: &AdapterLogSchema,
    ) -> Result<(), VMStatus> {
        let has_new_block_event = events
            .iter()
            .any(|(e, _)| e.event_key() == Some(&new_block_event_key()));
        let has_new_epoch_event = events.iter().any(|(e, _)| e.is_new_epoch_event());
        if has_new_block_event && has_new_epoch_event {
            Ok(())
        } else {
            error!(
                *log_context,
                "[aptos_vm] waypoint txn needs to emit new epoch and block"
            );
            Err(VMStatus::error(StatusCode::INVALID_WRITE_SET, None))
        }
    }

    pub(crate) fn process_waypoint_change_set(
        &self,
        resolver: &impl AptosMoveResolver,
        code_storage: &impl AptosCodeStorage,
        write_set_payload: WriteSetPayload,
        log_context: &AdapterLogSchema,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        // TODO：允许用户指定 genesis id，以区分不同 genesis writeset。
        let genesis_id = HashValue::zero();
        let (change_set, module_write_set) = self.execute_write_set(
            resolver,
            code_storage,
            &write_set_payload,
            Some(account_config::reserved_vm_address()),
            SessionId::genesis(genesis_id),
        )?;

        Self::validate_waypoint_change_set(change_set.events(), log_context)?;
        self.read_change_set(
            resolver.as_executor_view(),
            resolver.as_resource_group_view(),
            &change_set,
            &module_write_set,
        )
        .map_err(|e| e.finish(Location::Undefined).into_vm_status())?;

        SYSTEM_TRANSACTIONS_EXECUTED.inc();

        let output = VMOutput::new(
            change_set,
            module_write_set,
            FeeStatement::zero(),
            TransactionStatus::Keep(ExecutionStatus::Success),
        );
        Ok((VMStatus::Executed, output))
    }

    fn process_block_prologue(
        &self,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        block_metadata: BlockMetadata,
        log_context: &AdapterLogSchema,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        fail_point!("move_adapter::process_block_prologue", |_| {
            Err(VMStatus::error(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                None,
            ))
        });

        let mut gas_meter = UnmeteredGasMeter;
        let mut session = self.new_session(resolver, SessionId::block_meta(&block_metadata), None);

        let args = serialize_values(
            &block_metadata.get_prologue_move_args(account_config::reserved_vm_address()),
        );

        let traversal_storage = TraversalStorage::new();
        let mut traversal_context = TraversalContext::new(&traversal_storage);

        session
            .execute_function_bypass_visibility(
                &BLOCK_MODULE,
                BLOCK_PROLOGUE,
                vec![],
                args,
                &mut gas_meter,
                &mut traversal_context,
                module_storage,
            )
            .map(|_return_vals| ())
            .or_else(|e| {
                expect_only_successful_execution(e, BLOCK_PROLOGUE.as_str(), log_context)
            })?;
        SYSTEM_TRANSACTIONS_EXECUTED.inc();

        let output = get_system_transaction_output(
            session,
            module_storage,
            &self.storage_gas_params(log_context)?.change_set_configs,
        )?;
        Ok((VMStatus::Executed, output))
    }

    fn process_block_prologue_ext(
        &self,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        block_metadata_ext: BlockMetadataExt,
        log_context: &AdapterLogSchema,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        fail_point!("move_adapter::process_block_prologue_ext", |_| {
            Err(VMStatus::error(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                None,
            ))
        });

        let mut gas_meter = UnmeteredGasMeter;
        let mut session = self.new_session(
            resolver,
            SessionId::block_meta_ext(&block_metadata_ext),
            None,
        );

        // 提取不同 `BlockMetadataExt` 版本共有字段，并选择对应的 prologue 函数。
        let (function_name, args) = match block_metadata_ext {
            BlockMetadataExt::V0(_) => unreachable!(),
            BlockMetadataExt::V1(v1) => {
                let args = vec![
                    MoveValue::Signer(AccountAddress::ZERO), // 以 0x0 身份运行系统 prologue。
                    MoveValue::Address(AccountAddress::from_bytes(v1.id.to_vec()).unwrap()),
                    MoveValue::U64(v1.epoch),
                    MoveValue::U64(v1.round),
                    MoveValue::Address(v1.proposer),
                    v1.failed_proposer_indices
                        .into_iter()
                        .map(|i| i as u64)
                        .collect::<Vec<_>>()
                        .as_move_value(),
                    v1.previous_block_votes_bitvec.as_move_value(),
                    MoveValue::U64(v1.timestamp_usecs),
                    v1.randomness
                        .as_ref()
                        .map(Randomness::randomness_cloned)
                        .as_move_value(),
                ];
                (BLOCK_PROLOGUE_EXT, args)
            },
            BlockMetadataExt::V2(v2) => {
                let args = vec![
                    MoveValue::Signer(AccountAddress::ZERO), // 以 0x0 身份运行系统 prologue。
                    MoveValue::Address(AccountAddress::from_bytes(v2.id.to_vec()).unwrap()),
                    MoveValue::U64(v2.epoch),
                    MoveValue::U64(v2.round),
                    MoveValue::Address(v2.proposer),
                    v2.failed_proposer_indices
                        .into_iter()
                        .map(|i| i as u64)
                        .collect::<Vec<_>>()
                        .as_move_value(),
                    v2.previous_block_votes_bitvec.as_move_value(),
                    MoveValue::U64(v2.timestamp_usecs),
                    v2.randomness
                        .as_ref()
                        .map(Randomness::randomness_cloned)
                        .as_move_value(),
                    v2.decryption_key
                        .as_ref()
                        .map(BlockTxnDecryptionKey::decryption_key_cloned)
                        .as_move_value(),
                ];
                (BLOCK_PROLOGUE_EXT_V2, args)
            },
        };

        let traversal_storage = TraversalStorage::new();
        let mut traversal_context = TraversalContext::new(&traversal_storage);

        session
            .execute_function_bypass_visibility(
                &BLOCK_MODULE,
                function_name,
                vec![],
                serialize_values(&args),
                &mut gas_meter,
                &mut traversal_context,
                module_storage,
            )
            .map(|_return_vals| ())
            .or_else(|e| {
                expect_only_successful_execution(e, function_name.as_str(), log_context)
            })?;
        SYSTEM_TRANSACTIONS_EXECUTED.inc();

        let output = get_system_transaction_output(
            session,
            module_storage,
            &self.storage_gas_params(log_context)?.change_set_configs,
        )?;
        Ok((VMStatus::Executed, output))
    }

    fn process_block_epilogue(
        &self,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        block_epilogue: BlockEpiloguePayload,
        log_context: &AdapterLogSchema,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        let (block_id, fee_distribution) = match block_epilogue {
            BlockEpiloguePayload::V0 { .. } => {
                let status = TransactionStatus::Keep(ExecutionStatus::Success);
                let output = VMOutput::empty_with_status(status);
                return Ok((VMStatus::Executed, output));
            },
            BlockEpiloguePayload::V1 {
                block_id,
                fee_distribution,
                ..
            } => (block_id, fee_distribution),
        };

        let mut gas_meter = UnmeteredGasMeter;
        let mut session = self.new_session(resolver, SessionId::block_epilogue(block_id), None);

        let (validator_indices, amounts) = match fee_distribution {
            FeeDistribution::V0 { amount } => amount
                .into_iter()
                .map(|(validator_index, amount)| {
                    (MoveValue::U64(validator_index), MoveValue::U64(amount))
                })
                .unzip(),
        };

        let args = vec![
            MoveValue::Signer(AccountAddress::ZERO), // 以 0x0 身份运行系统 epilogue。
            MoveValue::Vector(validator_indices),
            MoveValue::Vector(amounts),
        ];

        let traversal_storage = TraversalStorage::new();
        let mut traversal_context = TraversalContext::new(&traversal_storage);

        let output = match session
            .execute_function_bypass_visibility(
                &BLOCK_MODULE,
                BLOCK_EPILOGUE,
                vec![],
                serialize_values(&args),
                &mut gas_meter,
                &mut traversal_context,
                module_storage,
            )
            .map(|_return_vals| ())
            .or_else(|e| expect_only_successful_execution(e, BLOCK_EPILOGUE.as_str(), log_context))
        {
            Ok(_) => get_system_transaction_output(
                session,
                module_storage,
                &self.storage_gas_params(log_context)?.change_set_configs,
            )?,
            Err(e) => {
                error!(
                    "Unexpected error from BlockEpilogue txn: {e:?}, fallback to return success."
                );
                let status = TransactionStatus::Keep(ExecutionStatus::Success);
                VMOutput::empty_with_status(status)
            },
        };

        SYSTEM_TRANSACTIONS_EXECUTED.inc();

        // TODO(HotState)：根据交易中的 block end info 生成对应输出。可能需要借助 move resolver；
        // 简化方案是在交易和输出中都包含完整 slot。
        Ok((VMStatus::Executed, output))
    }

    pub fn execute_view_function(
        state_view: &impl StateView,
        module_id: ModuleId,
        func_name: Identifier,
        type_args: Vec<TypeTag>,
        arguments: Vec<Vec<u8>>,
        max_gas_amount: u64,
    ) -> ViewFunctionOutput {
        let (output, _) = Self::run_view_function(
            state_view,
            module_id,
            func_name,
            type_args,
            arguments,
            max_gas_amount,
            |gas_feature_version, vm_gas_params, storage_gas_params| {
                make_prod_gas_meter(
                    gas_feature_version,
                    vm_gas_params,
                    storage_gas_params,
                    None,
                    max_gas_amount.into(),
                    &NoopBlockSynchronizationKillSwitch {},
                )
            },
        );
        output
    }

    /// 基于生产 gas meter 的 view function 替代执行入口。
    ///
    /// gas profiling 可通过该入口包裹生产 gas meter，在保持生产计费行为的同时采集额外数据。
    /// 返回 view function 输出以及修改后的 gas meter；若 gas 参数加载在创建 meter 前失败，则
    /// 第二个返回值为 `None`。
    pub fn execute_view_function_with_modified_gas_meter<G, M, F>(
        state_view: &impl StateView,
        module_id: ModuleId,
        func_name: Identifier,
        type_args: Vec<TypeTag>,
        arguments: Vec<Vec<u8>>,
        max_gas_amount: u64,
        modify_gas_meter: F,
    ) -> (ViewFunctionOutput, Option<G>)
    where
        F: FnOnce(
            MemoryTrackedGasMeterImpl<
                StandardGasMeter<StandardGasAlgebra<'static, NoopBlockSynchronizationKillSwitch>>,
                M,
            >,
        ) -> G,
        G: AptosGasMeter,
        M: MemoryAlgebra,
    {
        Self::run_view_function(
            state_view,
            module_id,
            func_name,
            type_args,
            arguments,
            max_gas_amount,
            |gas_feature_version, vm_gas_params, storage_gas_params| {
                let gas_meter = make_prod_gas_meter_impl::<_, M>(
                    gas_feature_version,
                    vm_gas_params,
                    storage_gas_params,
                    None,
                    max_gas_amount.into(),
                    &NoopBlockSynchronizationKillSwitch {},
                );
                modify_gas_meter(gas_meter)
            },
        )
    }

    /// view function 的公共执行逻辑。
    ///
    /// 函数负责加载 gas 参数、通过闭包创建 gas meter、执行目标函数并把结果转换为
    /// `ViewFunctionOutput`。返回值同时携带 gas meter；若参数加载失败导致 meter 未创建，则返回
    /// `None`。
    fn run_view_function<G: AptosGasMeter>(
        state_view: &impl StateView,
        module_id: ModuleId,
        func_name: Identifier,
        type_args: Vec<TypeTag>,
        arguments: Vec<Vec<u8>>,
        max_gas_amount: u64,
        make_gas_meter: impl FnOnce(u64, VMGasParameters, StorageGasParameters) -> G,
    ) -> (ViewFunctionOutput, Option<G>) {
        let env = AptosEnvironment::new(state_view);
        let vm = AptosVM::new(&env);

        let log_context = AdapterLogSchema::new(state_view.id(), 0);

        let vm_gas_params = match vm.gas_params(&log_context) {
            Ok(gas_params) => gas_params.vm.clone(),
            Err(err) => {
                return (
                    ViewFunctionOutput::new_error_message(
                        format!("{}", err),
                        Some(err.status_code()),
                        0,
                    ),
                    None,
                )
            },
        };
        let storage_gas_params = match vm.storage_gas_params(&log_context) {
            Ok(gas_params) => gas_params.clone(),
            Err(err) => {
                return (
                    ViewFunctionOutput::new_error_message(
                        format!("{}", err),
                        Some(err.status_code()),
                        0,
                    ),
                    None,
                )
            },
        };

        let mut gas_meter =
            make_gas_meter(vm.gas_feature_version(), vm_gas_params, storage_gas_params);

        let resolver = state_view.as_move_resolver();
        let module_storage = state_view.as_aptos_code_storage(&env);

        let mut session = vm.new_session(&resolver, SessionId::Void, None);

        let traversal_storage = TraversalStorage::new();
        let mut traversal_context = TraversalContext::new(&traversal_storage);
        let execution_result = Self::execute_view_function_in_vm(
            &mut session,
            &vm,
            module_id,
            func_name,
            type_args,
            arguments,
            &mut gas_meter,
            &mut traversal_context,
            &module_storage,
        );
        let gas_used = Self::gas_used(max_gas_amount.into(), &gas_meter);
        let output = match execution_result {
            Ok(result) => ViewFunctionOutput::new(Ok(result), gas_used),
            Err(e) => {
                let vm_status = e.clone().into_vm_status();
                match vm_status {
                    VMStatus::MoveAbort { .. } => {},
                    _ => {
                        let message = e
                            .message()
                            .map(|m| m.to_string())
                            .unwrap_or_else(|| e.to_string());
                        return (
                            ViewFunctionOutput::new_error_message(
                                message,
                                Some(vm_status.status_code()),
                                gas_used,
                            ),
                            Some(gas_meter),
                        );
                    },
                }
                let txn_status = TransactionStatus::from_vm_status(
                    vm_status.clone(),
                    vm.features(),
                    vm.gas_feature_version() >= RELEASE_V1_38,
                );
                let execution_status = match txn_status {
                    TransactionStatus::Keep(status) => status,
                    _ => ExecutionStatus::MiscellaneousError(Some(vm_status.status_code())),
                };
                let status_with_abort_info = vm.inject_abort_info_if_available(
                    &module_storage,
                    &traversal_context,
                    &log_context,
                    execution_status,
                );
                ViewFunctionOutput::new_move_abort_error(
                    status_with_abort_info,
                    Some(vm_status.status_code()),
                    gas_used,
                )
            },
        };
        (output, Some(gas_meter))
    }

    fn gas_used(max_gas_amount: Gas, gas_meter: &impl AptosGasMeter) -> u64 {
        max_gas_amount
            .checked_sub(gas_meter.balance())
            .expect("Balance should always be less than or equal to max gas amount")
            .into()
    }

    fn execute_view_function_in_vm(
        session: &mut SessionExt<impl AptosMoveResolver>,
        vm: &AptosVM,
        module_id: ModuleId,
        func_name: Identifier,
        ty_args: Vec<TypeTag>,
        arguments: Vec<Vec<u8>>,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        module_storage: &impl AptosModuleStorage,
    ) -> Result<Vec<Vec<u8>>, VMError> {
        dispatch_loader!(module_storage, loader, {
            let func = loader.load_instantiated_function(
                &LegacyLoaderConfig::unmetered(),
                gas_meter,
                traversal_context,
                &module_id,
                &func_name,
                &ty_args,
            )?;

            let metadata = get_metadata(&func.owner_as_module()?.metadata);

            let arguments = view_function::validate_view_function(
                session,
                &loader,
                gas_meter,
                traversal_context,
                arguments,
                func_name.as_ident_str(),
                &func,
                metadata.as_ref().map(Arc::as_ref),
                vm.features().is_enabled(FeatureFlag::STRUCT_CONSTRUCTORS),
            )
            .map_err(|e| e.finish(Location::Module(module_id)))?;

            let result = session.execute_loaded_function(
                func,
                arguments,
                gas_meter,
                traversal_context,
                &loader,
                // view function 不提交状态，也不需要 post-commit 检查，因此不记录 trace。
                &mut NoOpTraceRecorder,
            )?;

            Ok(result
                .return_values
                .into_iter()
                .map(|(bytes, _ty)| bytes)
                .collect::<Vec<_>>())
        })
    }

    fn run_prologue_with_payload(
        &self,
        session: &mut SessionExt<impl AptosMoveResolver>,
        module_storage: &impl ModuleStorage,
        serialized_signers: &SerializedSigners,
        executable: TransactionExecutableRef,
        extra_config: TransactionExtraConfig,
        txn_data: &TransactionMetadata,
        log_context: &AdapterLogSchema,
        traversal_context: &mut TraversalContext,
    ) -> Result<(), VMStatus> {
        check_gas(
            self.gas_params(log_context)?,
            self.gas_feature_version(),
            session.resolver,
            module_storage,
            txn_data,
            self.features(),
            log_context,
        )?;
        if executable.is_empty() && !extra_config.is_multisig() {
            return Err(VMStatus::error(
                StatusCode::EMPTY_PAYLOAD_PROVIDED,
                Some("Empty provided for a non-multisig transaction".to_string()),
            ));
        }

        if executable.is_script()
            && extra_config.is_multisig()
            && !self.features().is_multisig_script_enabled()
        {
            return Err(VMStatus::error(
                StatusCode::FEATURE_UNDER_GATING,
                Some("Script payload not yet supported for multisig transactions".to_string()),
            ));
        }

        // 所有用户交易类型都运行 script prologue，multisig 也不例外；multisig 专属 prologue 在
        // 下方额外执行。
        transaction_validation::run_script_prologue(
            session,
            module_storage,
            serialized_signers,
            txn_data,
            self.features(),
            log_context,
            traversal_context,
            self.is_simulation,
        )?;

        if let Some(multisig_address) = extra_config.multisig_address() {
            // `simulation_enhancement` 开启后，simulation 路径也会运行 multisig prologue 来验证
            // multisig 交易，而不是只做普通 script prologue。
            if !self.is_simulation
                || self
                    .features()
                    .is_transaction_simulation_enhancement_enabled()
            {
                transaction_validation::run_multisig_prologue(
                    session,
                    module_storage,
                    txn_data,
                    executable,
                    multisig_address,
                    self.features(),
                    log_context,
                    traversal_context,
                )?
            }
        }
        Ok(())
    }

    pub fn should_restart_execution(events: &[(ContractEvent, Option<MoveTypeLayout>)]) -> bool {
        events.iter().any(|(event, _)| event.is_new_epoch_event())
    }

    /// 执行单笔交易，包括用户交易、block metadata、state checkpoint 等系统交易。
    ///
    /// # 前置条件
    ///
    /// VM 必须以执行模式创建，不能是 simulation VM。系统交易失败通常表示不变量或链上模块错误；
    /// 用户交易失败则会被转换成 keep/discard/retry 输出，由上层 Block-STM 或 executor 继续处理。
    pub fn execute_single_transaction(
        &self,
        txn: &SignatureVerifiedTransaction,
        resolver: &impl AptosMoveResolver,
        code_storage: &(impl AptosCodeStorage + BlockSynchronizationKillSwitch),
        log_context: &AdapterLogSchema,
        auxiliary_info: &AuxiliaryInfo,
    ) -> Result<(VMStatus, VMOutput), VMStatus> {
        assert!(!self.is_simulation, "VM has to be created for execution");

        if let SignatureVerifiedTransaction::Invalid(_) = txn {
            let vm_status = VMStatus::error(StatusCode::INVALID_SIGNATURE, None);
            let discarded_output = discarded_output(vm_status.status_code());
            return Ok((vm_status, discarded_output));
        }

        Ok(match txn.expect_valid() {
            Transaction::BlockMetadata(block_metadata) => {
                fail_point!("aptos_vm::execution::block_metadata");
                let (vm_status, output) = self.process_block_prologue(
                    resolver,
                    code_storage,
                    block_metadata.clone(),
                    log_context,
                )?;
                (vm_status, output)
            },
            Transaction::BlockMetadataExt(block_metadata_ext) => {
                fail_point!("aptos_vm::execution::block_metadata_ext");
                let (vm_status, output) = self.process_block_prologue_ext(
                    resolver,
                    code_storage,
                    block_metadata_ext.clone(),
                    log_context,
                )?;
                (vm_status, output)
            },
            Transaction::GenesisTransaction(write_set_payload) => {
                let (vm_status, output) = self.process_waypoint_change_set(
                    resolver,
                    code_storage,
                    write_set_payload.clone(),
                    log_context,
                )?;
                (vm_status, output)
            },
            Transaction::UserTransaction(txn) => {
                fail_point!("aptos_vm::execution::user_transaction");
                let _timer = TXN_TOTAL_SECONDS.start_timer();
                let (vm_status, output) = self.execute_user_transaction(
                    resolver,
                    code_storage,
                    txn,
                    log_context,
                    auxiliary_info,
                );

                if let StatusType::InvariantViolation = vm_status.status_type() {
                    match vm_status.status_code() {
                        // 用户提供错误 type argument 时可能触发 type resolution failure；这种情况
                        // 属于输入错误，不按 VM 不变量告警。
                        StatusCode::TYPE_RESOLUTION_FAILURE
                        if vm_status.sub_status()
                            == Some(move_core_types::vm_status::sub_status::type_resolution_failure::EUSER_TYPE_LOADING_FAILURE) => {},
                        // 已知 Move 函数失败和 type resolution failure 可能来自推测执行冲突，使用
                        // speculative logger 记录，避免普通错误通道误报。
                        StatusCode::UNEXPECTED_ERROR_FROM_KNOWN_MOVE_FUNCTION
                        | StatusCode::TYPE_RESOLUTION_FAILURE => {
                            speculative_error!(
                                log_context,
                                format!(
                                    "[aptos_vm] Transaction breaking invariant violation: {:?}\ntxn: {:?}",
                                    vm_status,
                                    bcs::to_bytes::<SignedTransaction>(txn),
                                ),
                            );
                        },
                        // paranoid mode 失败需要立即告警。
                        StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR
                        if vm_status.sub_status()
                            == Some(unknown_invariant_violation::EPARANOID_FAILURE) =>
                            {
                                error!(
                                *log_context,
                                "[aptos_vm] Transaction breaking paranoid mode: {:?}\ntxn: {:?}",
                                vm_status,
                                bcs::to_bytes::<SignedTransaction>(txn),
                            );
                            },
                        // paranoid mode 的引用计数检查失败。
                        StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR
                        if vm_status.sub_status()
                            == Some(unknown_invariant_violation::EREFERENCE_COUNTING_FAILURE) =>
                            {
                                error!(
                                *log_context,
                                "[aptos_vm] Transaction breaking paranoid mode: {:?}\ntxn: {:?}",
                                vm_status,
                                bcs::to_bytes::<SignedTransaction>(txn),
                            );
                            },
                        // paranoid mode 的引用安全检查失败。
                        StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR
                        if matches!(
                            vm_status.sub_status(),
                            Some(
                                unknown_invariant_violation::EREFERENCE_SAFETY_FAILURE
                                | unknown_invariant_violation::EINDEXED_REF_TAG_MISMATCH
                            )
                        ) =>
                        {
                            error!(
                            *log_context,
                            "[aptos_vm] Transaction breaking paranoid reference safety check (including enum tag guard). txn: {:?}, status: {:?}",
                            bcs::to_bytes::<SignedTransaction>(txn),
                            vm_status,
                            );
                        }
                        // delayed fields 的推测执行 abort 可由并行冲突有意触发，不作为真实不变量错误记录。
                        StatusCode::SPECULATIVE_EXECUTION_ABORT_ERROR => (),
                        // 其余不变量违例不应发生，直接进入普通错误日志。
                        //
                        // TODO：为不同错误类别补充分项指标。
                        _ => {
                            error!(
                                *log_context,
                                "[aptos_vm] Transaction breaking invariant violation: {:?}\ntxn: {:?}, ",
                                vm_status,
                                bcs::to_bytes::<SignedTransaction>(txn),
                            );
                        },
                    }
                }

                // 根据最终输出状态更新用户交易执行指标；`Retry` 不计入成功或丢弃。
                let counter_label = match output.status() {
                    TransactionStatus::Keep(_) => Some("success"),
                    TransactionStatus::Discard(_) => Some("discarded"),
                    TransactionStatus::Retry => None,
                };
                if let Some(label) = counter_label {
                    USER_TRANSACTIONS_EXECUTED.inc_with(&[label]);
                }
                (vm_status, output)
            },
            Transaction::StateCheckpoint(_) => {
                let status = TransactionStatus::Keep(ExecutionStatus::Success);
                let output = VMOutput::empty_with_status(status);
                (VMStatus::Executed, output)
            },
            Transaction::BlockEpilogue(block_epilogue) => self.process_block_epilogue(
                resolver,
                code_storage,
                block_epilogue.clone(),
                log_context,
            )?,
            Transaction::ValidatorTransaction(txn) => {
                let (vm_status, output) = self.process_validator_transaction(
                    resolver,
                    code_storage,
                    // TODO：移除这里的 clone，改为转移所有权或延迟解析。
                    txn.clone(),
                    log_context,
                )?;
                (vm_status, output)
            },
        })
    }
}

// TODO：后续可把 block executor 生产实现拆到独立文件，降低 `aptos_vm.rs` 体积。

/// `VMBlockExecutor` 的生产实现。
///
/// - 交易执行：`AptosVM`。
/// - 冲突处理：按输入顺序通过 Block-STM 调度、验证和重执行。
/// - 状态视图：Block-STM 提供的 MVHashMap 多版本缓存视图。
pub struct AptosVMBlockExecutor {
    /// 管理本 block executor 的 module cache 和执行环境。
    ///
    /// 调用方必须通过 manager API 访问 cache，保证不同 block/state view 下的模块缓存不会被错误
    /// 复用。
    module_cache_manager: AptosModuleCacheManager,
}

impl AptosVMBlockExecutor {
    /// 使用指定 `BlockExecutorConfig` 执行交易块，并为每笔交易返回输出。
    ///
    /// 配置决定 Block-STM 版本、并发度、fallback、module cache 和链上限制。函数只返回 VM 输出，
    /// 不提交状态。
    pub fn execute_block_with_config(
        &self,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        state_view: &(impl StateView + Sync),
        config: BlockExecutorConfig,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<BlockOutput<SignatureVerifiedTransaction, TransactionOutput>, VMStatus> {
        fail_point!("aptos_vm_block_executor::execute_block_with_config", |_| {
            Err(VMStatus::error(
                StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR,
                None,
            ))
        });

        let log_context = AdapterLogSchema::new(state_view.id(), 0);
        let num_txns = txn_provider.num_txns();
        debug!(
            log_context,
            "Executing block, transaction count: {}", num_txns
        );

        let result = AptosVMBlockExecutorWrapper::execute_block::<
            _,
            NoOpTransactionCommitHook<VMStatus>,
            DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        >(
            txn_provider,
            state_view,
            &self.module_cache_manager,
            config,
            transaction_slice_metadata,
            None,
        );
        if result.is_ok() {
            // 只在整块执行成功后记录每块交易数直方图。
            BLOCK_TRANSACTION_COUNT.observe(num_txns as f64);
        }
        result
    }
}

impl VMBlockExecutor for AptosVMBlockExecutor {
    fn new() -> Self {
        Self {
            module_cache_manager: AptosModuleCacheManager::new(),
        }
    }

    fn execute_block(
        &self,
        txn_provider: &DefaultTxnProvider<SignatureVerifiedTransaction, AuxiliaryInfo>,
        state_view: &(impl StateView + Sync),
        onchain_config: BlockExecutorConfigFromOnchain,
        transaction_slice_metadata: TransactionSliceMetadata,
    ) -> Result<BlockOutput<SignatureVerifiedTransaction, TransactionOutput>, VMStatus> {
        let config = BlockExecutorConfig {
            local: BlockExecutorLocalConfig {
                blockstm_v2: AptosVM::get_blockstm_v2_enabled(),
                concurrency_level: AptosVM::get_concurrency_level(),
                allow_fallback: true,
                discard_failed_blocks: AptosVM::get_discard_failed_blocks(),
                module_cache_config: BlockExecutorModuleCacheLocalConfig::default(),
                enable_pre_write: AptosVM::get_enable_pre_write(),
            },
            onchain: onchain_config,
        };
        self.execute_block_with_config(txn_provider, state_view, config, transaction_slice_metadata)
    }

    fn execute_block_sharded<S: StateView + Sync + Send + 'static, C: ExecutorClient<S>>(
        sharded_block_executor: &ShardedBlockExecutor<S, C>,
        transactions: PartitionedTransactions,
        state_view: Arc<S>,
        onchain_config: BlockExecutorConfigFromOnchain,
    ) -> Result<Vec<TransactionOutput>, VMStatus> {
        let log_context = AdapterLogSchema::new(state_view.id(), 0);
        info!(
            log_context,
            "Executing block, transaction count: {}",
            transactions.num_txns()
        );

        let count = transactions.num_txns();
        let ret = sharded_block_executor.execute_block(
            state_view,
            transactions,
            AptosVM::get_concurrency_level(),
            onchain_config,
        );
        if ret.is_ok() {
            // 只在分片执行成功后记录每块交易数直方图。
            BLOCK_TRANSACTION_COUNT.observe(count as f64);
        }
        ret
    }
}

impl VMValidator for AptosVM {
    /// 判断交易在当前状态视图下是否可被接受。
    ///
    /// 接受时返回 `None`；VM 拒绝时返回错误码。校验步骤包括：
    /// 1. `SignedTransaction` 签名与交易携带的公钥匹配。
    /// 2. payload 类型和脚本参数受当前 feature/config 允许。
    /// 3. 调用 `Account.prologue`，检查 sequence number、余额和 gas 等链上条件。
    ///
    /// 交易参数与 main function 类型签名的完整匹配仍在执行阶段完成，因此 validation 通过不代表
    /// payload 一定能成功执行。
    fn validate_transaction(
        &self,
        transaction: SignedTransaction,
        state_view: &impl StateView,
        module_storage: &impl ModuleStorage,
    ) -> VMValidatorResult {
        let _timer = TXN_VALIDATION_SECONDS.start_timer();
        let log_context = AdapterLogSchema::new(state_view.id(), 0);

        if let Err(err) = self.check_authenticator_features(transaction.authenticator_ref()) {
            return VMValidatorResult::error(err.status_code());
        }

        if !self
            .features()
            .is_enabled(FeatureFlag::ALLOW_SERIALIZED_SCRIPT_ARGS)
        {
            if let Ok(TransactionExecutableRef::Script(script)) =
                transaction.payload().executable_ref()
            {
                for arg in script.args() {
                    if let TransactionArgument::Serialized(_) = arg {
                        return VMValidatorResult::error(StatusCode::FEATURE_UNDER_GATING);
                    }
                }
            }
        }

        if transaction.payload().is_encrypted_variant()
            && !self.features().is_encrypted_transactions_enabled()
        {
            return VMValidatorResult::error(StatusCode::FEATURE_UNDER_GATING);
        }

        let Ok(txn) = transaction.check_signature() else {
            return VMValidatorResult::error(StatusCode::INVALID_SIGNATURE);
        };
        let auxiliary_info = AuxiliaryInfo::new_timestamp_not_yet_assigned(0);
        let resolver = self.as_move_resolver(&state_view);
        let txn_data = match TransactionMetadata::new(self, &resolver, &txn, &auxiliary_info) {
            Ok(data) => data,
            Err(err) => {
                return VMValidatorResult::new(Some(err.status_code()), 0);
            },
        };

        let mut session = self.new_session(
            &resolver,
            SessionId::prologue_meta(&txn_data),
            Some(txn_data.as_user_transaction_context()),
        );

        let vm_params = match self.gas_params(&log_context) {
            Ok(vm_params) => vm_params.vm.clone(),
            Err(err) => {
                return VMValidatorResult::new(Some(err.status_code()), 0);
            },
        };

        let storage_gas_params = match self.storage_gas_params(&log_context) {
            Ok(storage_params) => storage_params.clone(),
            Err(err) => {
                return VMValidatorResult::new(Some(err.status_code()), 0);
            },
        };

        let initial_balance = if self.features().is_account_abstraction_enabled()
            || self.features().is_derivable_account_abstraction_enabled()
        {
            vm_params.txn.max_aa_gas.min(txn_data.max_gas_amount())
        } else {
            txn_data.max_gas_amount()
        };

        let mut gas_meter = make_prod_gas_meter(
            self.gas_feature_version(),
            vm_params,
            storage_gas_params,
            txn_data.txn_limits.as_ref(),
            initial_balance,
            &NoopBlockSynchronizationKillSwitch {},
        );
        let storage = TraversalStorage::new();

        // 根据校验结果更新交易验证指标。`SEQUENCE_NUMBER_TOO_NEW` 被视作 admission 可接受状态，
        // 因为后续交易可能等待前序提交。
        let (counter_label, result) = match self.validate_signed_transaction(
            &mut session,
            module_storage,
            &txn,
            &txn_data,
            &log_context,
            &mut TraversalContext::new(&storage),
            &mut gas_meter,
        ) {
            Err(err) if err.status_code() != StatusCode::SEQUENCE_NUMBER_TOO_NEW => (
                "failure",
                VMValidatorResult::new(Some(err.status_code()), 0),
            ),
            _ => (
                "success",
                VMValidatorResult::new(None, txn.gas_unit_price()),
            ),
        };

        TRANSACTIONS_VALIDATED.inc_with(&[counter_label]);

        if txn.is_encrypted_txn() {
            info!(
                "Encrypted transaction detected. txn_hash={}, sender={}, result={:?}",
                txn.committed_hash(),
                txn.sender(),
                result,
            );
        }

        result
    }
}

// 通过 wrapper 暴露 simulation API，避免直接开放 `AptosVM` 的内部执行入口。
pub struct AptosSimulationVM;

impl AptosSimulationVM {
    /// 为 simulation 补入 randomness seed。
    ///
    /// 当 block 不需要 randomness 时，生产路径不会生成 seed；simulation 仍可能执行读取
    /// `PerBlockRandomness` 的交易，因此这里用临时 change set 提供随机种子。
    fn patch_randomness_seed<'a, S: ExecutorView>(
        base_view: &'a StorageAdapter<'a, S>,
    ) -> ExecutorViewWithChangeSet<'a> {
        let state_key = StateKey::resource(
            &AccountAddress::ONE,
            &StructTag::from_str("0x1::randomness::PerBlockRandomness").expect("should be valid"),
        )
        .expect("should succeed");
        let mut seed = vec![0u8; 32];
        rand::thread_rng().fill_bytes(&mut seed);
        let write_op = AbstractResourceWriteOp::Write(WriteOp::legacy_creation(
            bcs::to_bytes(&PerBlockRandomness {
                epoch: 0,
                round: 0,
                seed: Some(seed),
            })
            .expect("should succeed")
            .into(),
        ));
        let patch_change_set = VMChangeSet::new(
            BTreeMap::from([(state_key, write_op)]),
            vec![],
            BTreeMap::new(),
            BTreeMap::new(),
            BTreeMap::new(),
        );
        let executor_view = base_view.as_executor_view();
        let group_view = base_view.as_resource_group_view();
        ExecutorViewWithChangeSet::new(executor_view, group_view, patch_change_set)
    }

    /// 在新 VM 实例上模拟已签名交易，但不执行签名验证。
    ///
    /// # 前置条件
    ///
    /// 传入交易必须没有有效签名；该约束防止调用方把 simulation 入口误用为生产执行入口。
    pub fn create_vm_and_simulate_signed_transaction(
        transaction: &SignedTransaction,
        state_view: &impl StateView,
    ) -> (VMStatus, TransactionOutput) {
        assert_err!(
            transaction.verify_signature(),
            "Simulated transaction should not have a valid signature"
        );

        let env = AptosEnvironment::new(state_view);
        let mut vm = AptosVM::new(&env);
        vm.is_simulation = true;

        let log_context = AdapterLogSchema::new(state_view.id(), 0);
        let original_view = state_view.as_move_resolver();
        let patched_view = Self::patch_randomness_seed(&original_view);
        let resolver = vm.as_move_resolver(&patched_view);
        let code_storage = state_view.as_aptos_code_storage(&env);

        let (vm_status, vm_output) = vm.execute_user_transaction(
            &resolver,
            &code_storage,
            transaction,
            &log_context,
            &AuxiliaryInfo::new_timestamp_not_yet_assigned(0),
        );
        let txn_output = vm_output
            .try_materialize_into_transaction_output(&resolver)
            .expect("Materializing aggregator V1 deltas should never fail");
        (vm_status, txn_output)
    }
}

fn create_account_if_does_not_exist(
    session: &mut SessionExt<impl AptosMoveResolver>,
    module_storage: &impl AptosModuleStorage,
    gas_meter: &mut impl GasMeter,
    account: AccountAddress,
    traversal_context: &mut TraversalContext,
) -> VMResult<()> {
    session.execute_function_bypass_visibility(
        &ACCOUNT_MODULE,
        CREATE_ACCOUNT_IF_DOES_NOT_EXIST,
        vec![],
        serialize_values(&vec![MoveValue::Address(account)]),
        gas_meter,
        traversal_context,
        module_storage,
    )?;
    Ok(())
}

fn dispatchable_authenticate(
    session: &mut SessionExt<impl AptosMoveResolver>,
    gas_meter: &mut impl GasMeter,
    account: AccountAddress,
    function_info: FunctionInfo,
    auth_data: &AbstractAuthenticationData,
    traversal_context: &mut TraversalContext,
    module_storage: &impl ModuleStorage,
) -> VMResult<Vec<u8>> {
    let auth_data = bcs::to_bytes(auth_data).expect("from rust succeeds");
    let mut params = serialize_values(&vec![
        MoveValue::Signer(account),
        function_info.as_move_value(),
    ]);
    params.push(auth_data);
    session
        .execute_function_bypass_visibility(
            &ACCOUNT_ABSTRACTION_MODULE,
            AUTHENTICATE,
            vec![],
            params,
            gas_meter,
            traversal_context,
            module_storage,
        )
        .map(|mut return_vals| {
            assert!(
                return_vals.mutable_reference_outputs.is_empty()
                    && return_vals.return_values.len() == 1,
                "Abstraction authentication function must only have 1 return value"
            );
            let (signer_data, signer_layout) = return_vals.return_values.pop().expect("Must exist");
            assert_eq!(
                signer_layout,
                MoveTypeLayout::Signer,
                "Abstraction authentication function returned non-signer."
            );
            signer_data
        })
}

/// 判断交易是否应自动创建 sender 的 account resource。
///
/// 必须同时满足：
/// 1. 启用 `DEFAULT_ACCOUNT_RESOURCE`，或启用
///    `SPONSORED_AUTOMATIC_ACCOUNT_V1_CREATION` 且交易有 fee payer。
/// 2. replay protector 是 sequence number 0，表示新账户首笔交易。
/// 3. sender 地址当前还没有 `AccountResource`。
///
/// 该逻辑用于 sponsor 交易或默认 account resource feature 开启后的自动开户，让新账户无需先发
/// 显式创建账户交易。
pub(crate) fn should_create_account_resource(
    txn_data: &TransactionMetadata,
    features: &Features,
    resolver: &impl AptosMoveResolver,
    module_storage: &impl ModuleStorage,
) -> VMResult<bool> {
    if (features.is_enabled(FeatureFlag::DEFAULT_ACCOUNT_RESOURCE)
        || (features.is_enabled(FeatureFlag::SPONSORED_AUTOMATIC_ACCOUNT_V1_CREATION)
            && txn_data.fee_payer.is_some()))
        && txn_data.replay_protector == ReplayProtector::SequenceNumber(0)
    {
        let account_tag = AccountResource::struct_tag();

        // 不变量：
        // `Account` 资源定义位于 special address，读取其模块 metadata 不应收费；测试会保证该
        // 地址始终属于 special address，因此这里的 unmetered 访问是安全的。
        assert!(account_tag.address.is_special());
        let module = module_storage.unmetered_get_existing_deserialized_module(
            &account_tag.address,
            &account_tag.module,
        )?;

        let (maybe_bytes, _) = resolver
            .get_resource_bytes_with_metadata_and_layout(
                &txn_data.sender(),
                &account_tag,
                &module.metadata,
                None,
            )
            .map_err(|e| e.finish(Location::Undefined))?;
        return Ok(maybe_bytes.is_none());
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use crate::AptosVM;
    use aptos_types::{
        account_address::AccountAddress,
        account_config::{NEW_EPOCH_EVENT_MOVE_TYPE_TAG, NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG},
        contract_event::ContractEvent,
        event::EventKey,
    };

    #[test]
    fn vm_thread_safe() {
        fn assert_send<T: Send>() {}
        fn assert_sync<T: Sync>() {}

        assert_send::<AptosVM>();
        assert_sync::<AptosVM>();
    }

    #[test]
    fn should_restart_execution_on_new_epoch() {
        let new_epoch_event = ContractEvent::new_v1(
            EventKey::new(0, AccountAddress::ONE),
            0,
            NEW_EPOCH_EVENT_MOVE_TYPE_TAG.clone(),
            vec![],
        )
        .unwrap();
        let new_epoch_event_v2 =
            ContractEvent::new_v2(NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG.clone(), vec![]).unwrap();
        assert!(AptosVM::should_restart_execution(&[(
            new_epoch_event,
            None
        )]));
        assert!(AptosVM::should_restart_execution(&[(
            new_epoch_event_v2,
            None
        )]));
    }
}
