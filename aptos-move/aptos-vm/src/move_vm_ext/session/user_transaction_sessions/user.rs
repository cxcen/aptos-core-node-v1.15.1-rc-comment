// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    move_vm_ext::{
        convert_modules_into_write_ops,
        session::{
            respawned_session::RespawnedSession,
            user_transaction_sessions::session_change_sets::UserSessionChangeSet,
        },
        AptosMoveResolver, SessionId,
    },
    transaction_metadata::TransactionMetadata,
    verifier, AptosVM,
};
use aptos_gas_meter::AptosGasMeter;
use aptos_gas_schedule::gas_feature_versions::RELEASE_V1_30;
use aptos_types::{on_chain_config::Features, transaction::ModuleBundle};
use aptos_vm_types::{
    change_set::VMChangeSet, module_and_script_storage::module_storage::AptosModuleStorage,
    module_write_set::ModuleWriteSet, storage::change_set_configs::ChangeSetConfigs,
};
use derive_more::{Deref, DerefMut};
use move_binary_format::{compatibility::Compatibility, errors::Location, CompiledModule};
use move_core_types::{
    account_address::AccountAddress, ident_str, value::MoveValue, vm_status::VMStatus,
};
use move_vm_runtime::{
    dispatch_loader, execution_tracing::NoOpTraceRecorder, module_traversal::TraversalContext,
    FunctionDefinitionLoader, InstantiatedFunctionLoader, LegacyLoaderConfig, LoadedFunction,
    LoadedFunctionOwner, ModuleStorage, StagingModuleStorage, WithRuntimeEnvironment,
};

#[derive(Deref, DerefMut)]
pub struct UserSession<'r> {
    #[deref]
    #[deref_mut]
    pub session: RespawnedSession<'r>,
}

impl<'r> UserSession<'r> {
    pub fn new(
        vm: &AptosVM,
        txn_meta: &TransactionMetadata,
        resolver: &'r impl AptosMoveResolver,
        prologue_change_set: VMChangeSet,
    ) -> Self {
        let session_id = SessionId::txn_meta(txn_meta);

        let session = RespawnedSession::spawn(
            vm,
            session_id,
            resolver,
            prologue_change_set,
            Some(txn_meta.as_user_transaction_context()),
        );

        Self { session }
    }

    pub fn legacy_inherit_prologue_session(prologue_session: RespawnedSession<'r>) -> Self {
        Self {
            session: prologue_session,
        }
    }

    /// 在没有模块发布请求时结束用户 session。
    ///
    /// 该路径只合并 prologue change set 与用户主体 change set，不处理 module bundle，也不会运行
    /// `init_module`。返回的 change set 仍需由 epilogue 继续消费。
    pub(crate) fn finish(
        self,
        change_set_configs: &ChangeSetConfigs,
        module_storage: &impl ModuleStorage,
    ) -> Result<VMChangeSet, VMStatus> {
        let Self { session } = self;
        let change_set =
            session.finish_with_squashed_change_set(change_set_configs, module_storage, false)?;
        Ok(change_set)
    }

    /// 结束用户 session，同时处理模块发布请求并在需要时运行 `init_module`。
    ///
    /// 模块 bundle 会先进入 staged module storage，使新模块的 metadata 和资源组信息对
    /// `init_module` 可见。函数返回 `UserSessionChangeSet`，其中用户资源写集和 module 写集仍
    /// 分开保存，直到 epilogue 结束后才组合成最终 `VMOutput`。
    pub(crate) fn finish_with_module_publishing_and_initialization(
        mut self,
        resolver: &impl AptosMoveResolver,
        module_storage: &impl AptosModuleStorage,
        gas_meter: &mut impl AptosGasMeter,
        traversal_context: &mut TraversalContext,
        features: &Features,
        gas_feature_version: u64,
        change_set_configs: &ChangeSetConfigs,
        destination: AccountAddress,
        bundle: ModuleBundle,
        modules: &[CompiledModule],
        compatability_checks: Compatibility,
    ) -> Result<UserSessionChangeSet, VMStatus> {
        // 先把 module bundle 暂存到现有 module storage 之上。如果新增模块无法通过兼容性检查、
        // 形成循环依赖或其它加载约束失败，这里直接返回错误，用户 session 不会继续初始化模块。
        let staging_module_storage = StagingModuleStorage::create_with_compat_config(
            &destination,
            compatability_checks,
            module_storage,
            bundle.into_bytes(),
        )?;

        let init_func_name = ident_str!("init_module");
        for module in modules {
            // 不变量：
            // - 预处理 module bundle 时已经为旧版本模块计费。
            // - 新版本模块也已经完成计费。
            // 因此这里运行 `init_module` 时只处理初始化逻辑，不重新计算模块字节成本。
            if features.is_lazy_loading_enabled() {
                traversal_context
                    .check_is_special_or_visited(module.self_addr(), module.self_name())
                    .map_err(|err| err.finish(Location::Undefined))?;
            }

            if module_storage
                .unmetered_check_module_exists(module.self_addr(), module.self_name())?
            {
                // 模块此前已经存在，发布只是升级；不运行新模块初始化函数。
                continue;
            }

            self.session.execute(|session| {
                dispatch_loader!(&staging_module_storage, loader, {
                    #[allow(clippy::collapsible_else_if)]
                    if gas_feature_version <= RELEASE_V1_30 {
                        if let Ok(init_func) = loader.load_instantiated_function(
                            &LegacyLoaderConfig::unmetered(),
                            gas_meter,
                            traversal_context,
                            &module.self_id(),
                            init_func_name,
                            &[],
                        ) {
                            // 即使 loader 找到了 `init_module`，也必须先检查其签名和可见性是否满足
                            // 模块初始化规则。
                            verifier::module_init::legacy_verify_module_init_function(module)
                                .map_err(|e| e.finish(Location::Undefined))?;

                            session.execute_loaded_function(
                                init_func,
                                vec![MoveValue::Signer(destination).simple_serialize().unwrap()],
                                gas_meter,
                                traversal_context,
                                &loader,
                                // `init_module` 运行在刚发布的 staged state 上，不启用 trace
                                // record；就地检查能避免 trace 回放和新模块可见性之间产生偏差。
                                &mut NoOpTraceRecorder,
                            )?;
                        }
                    } else {
                        if let Ok((module, function)) = loader.load_function_definition(
                            gas_meter,
                            traversal_context,
                            &module.self_id(),
                            init_func_name,
                        ) {
                            verifier::module_init::verify_init_module_function(&function)?;

                            let ty_args_id =
                                loader.runtime_environment().ty_pool().intern_ty_args(&[]);
                            let loaded_function = LoadedFunction {
                                owner: LoadedFunctionOwner::Module(module),
                                ty_args: vec![],
                                ty_args_id,
                                function,
                            };
                            session.execute_loaded_function(
                                loaded_function,
                                vec![MoveValue::Signer(destination)
                                    .simple_serialize()
                                    .expect("Signer is always serializable")],
                                gas_meter,
                                traversal_context,
                                &loader,
                                // `init_module` 运行在刚发布的 staged state 上，不启用 trace
                                // record；就地检查能避免 trace 回放和新模块可见性之间产生偏差。
                                &mut NoOpTraceRecorder,
                            )?;
                        }
                    }
                });
                Ok::<_, VMStatus>(())
            })?;
        }

        // 获取模块初始化产生的 change set。这里必须使用 staged module storage，因为新模块的
        // 资源组 metadata 只有在暂存视图中才可见。
        let Self { session } = self;
        let change_set = session.finish_with_squashed_change_set(
            change_set_configs,
            &staging_module_storage,
            false,
        )?;

        let write_ops = convert_modules_into_write_ops(
            resolver,
            features,
            module_storage,
            staging_module_storage.release_verified_module_bundle(),
        )
        .map_err(|e| e.finish(Location::Undefined))?;
        let module_write_set = ModuleWriteSet::new(write_ops);
        UserSessionChangeSet::new(change_set, module_write_set, change_set_configs)
    }
}
