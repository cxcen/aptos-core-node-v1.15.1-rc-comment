// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::duplicated_attributes)]

use crate::{
    module_and_script_storage::module_storage::AptosModuleStorage,
    resolver::BlockSynchronizationKillSwitch,
};
use ambassador::{delegate_to_methods, Delegate};
use aptos_types::{
    error::PanicError,
    state_store::{state_key::StateKey, state_value::StateValueMetadata, StateView, TStateView},
    vm::modules::AptosModuleExtension,
};
use bytes::Bytes;
use move_binary_format::{
    errors::{PartialVMResult, VMResult},
    file_format::CompiledScript,
    CompiledModule,
};
use move_core_types::{
    account_address::AccountAddress, identifier::IdentStr, language_storage::ModuleId,
};
use move_vm_runtime::{
    ambassador_impl_ModuleStorage, ambassador_impl_WithRuntimeEnvironment, AsUnsyncCodeStorage,
    Module, ModuleStorage, NoOpLayoutCache, RuntimeEnvironment, Script, UnsyncCodeStorage,
    UnsyncModuleStorage, WithRuntimeEnvironment,
};
use move_vm_types::{
    code::{ambassador_impl_ScriptCache, Code, ModuleBytesStorage, ModuleCode, ScriptCache},
    module_storage_error,
};
use std::{ops::Deref, sync::Arc};

struct StateViewAdapter<'ctx, S, E> {
    environment: &'ctx E,
    state_view: &'ctx S,
}

impl<S, E> WithRuntimeEnvironment for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn runtime_environment(&self) -> &RuntimeEnvironment {
        self.environment.runtime_environment()
    }
}

impl<S, E> ModuleBytesStorage for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn fetch_module_bytes(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> VMResult<Option<Bytes>> {
        let state_key = StateKey::module(address, module_name);
        self.state_view
            .get_state_value_bytes(&state_key)
            .map_err(|e| module_storage_error!(address, module_name, e))
    }
}

impl<S, E> Deref for StateViewAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    type Target = S;

    fn deref(&self) -> &Self::Target {
        self.state_view
    }
}

/// 基于 `StateView` 的非线程安全 code storage 实现。
///
/// 客户端不直接构造该类型，而是通过 `AsAptosCodeStorage` 获取。它把 Aptos storage 的
/// key-value 读取适配成 Move VM loader 需要的 module bytes storage，并在同一对象内维护 script
/// cache。该 adapter 适合单交易 simulation、debugger 和非长期存活执行环境；长期环境会使用全局
/// cache 并在 reconfiguration 后按上层策略失效。
#[derive(Delegate)]
#[delegate(
    WithRuntimeEnvironment,
    where = "S: StateView, E: WithRuntimeEnvironment"
)]
#[delegate(ModuleStorage, where = "S: StateView, E: WithRuntimeEnvironment")]
pub struct AptosCodeStorageAdapter<'ctx, S, E> {
    storage: UnsyncCodeStorage<UnsyncModuleStorage<'ctx, StateViewAdapter<'ctx, S, E>>>,
}

impl<'ctx, S, E> NoOpLayoutCache for AptosCodeStorageAdapter<'ctx, S, E> {}

#[delegate_to_methods]
#[delegate(ScriptCache, target_ref = "as_script_cache")]
impl<S, E> AptosCodeStorageAdapter<'_, S, E>
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    /// 返回 script cache 视图。
    ///
    /// scripts 不写入 state，只按 hash 缓存反序列化/验证结果；module 解析仍走 `ModuleStorage`。
    fn as_script_cache(
        &self,
    ) -> &dyn ScriptCache<Key = [u8; 32], Deserialized = CompiledScript, Verified = Script> {
        &self.storage
    }

    /// 取出当前 code storage 中缓存的 verified modules，并转换为全局 cache 使用的格式。
    ///
    /// 这里会重新读取对应 state value，给 `AptosModuleExtension` 附上 storage metadata。若 module
    /// 已经从 storage 消失，说明 loader cache 与 state view 不一致，属于 code invariant error。
    pub fn into_verified_module_code_iter(
        self,
    ) -> Result<
        impl Iterator<
            Item = (
                ModuleId,
                Arc<ModuleCode<CompiledModule, Module, AptosModuleExtension>>,
            ),
        >,
        PanicError,
    > {
        let (state_view, verified_modules_iter) = self
            .storage
            .into_module_storage()
            .unpack_into_verified_modules_iter();

        Ok(verified_modules_iter
            .map(|(key, verified_code)| {
                // 该 module 已经进入本地 verified cache，因此此时必须仍能在 state view 中找到它；
                // 找不到表示 loader cache 和 storage view 的所有权边界被破坏。
                let extension = state_view
                    .get_state_value(&StateKey::module_id(&key))
                    .map_err(|err| {
                        let msg = format!(
                            "Failed to retrieve module {}::{} from storage {:?}",
                            key.address(),
                            key.name(),
                            err
                        );
                        PanicError::CodeInvariantError(msg)
                    })?
                    .map_or_else(
                        || {
                            let msg = format!(
                                "Module {}::{} should exist, but it does not anymore",
                                key.address(),
                                key.name()
                            );
                            Err(PanicError::CodeInvariantError(msg))
                        },
                        |state_value| Ok(AptosModuleExtension::new(state_value)),
                    )?;

                let module = ModuleCode::from_arced_verified(verified_code, Arc::new(extension));
                Ok((key, Arc::new(module)))
            })
            .collect::<Result<Vec<_>, PanicError>>()?
            .into_iter())
    }
}

impl<S: StateView, E: WithRuntimeEnvironment> AptosModuleStorage
    for AptosCodeStorageAdapter<'_, S, E>
{
    fn unmetered_get_module_state_value_metadata(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> PartialVMResult<Option<StateValueMetadata>> {
        let state_key = StateKey::module(address, module_name);
        Ok(self
            .storage
            .module_storage()
            .byte_storage()
            .state_view
            .get_state_value(&state_key)
            .map_err(|err| module_storage_error!(address, module_name, err).to_partial())?
            .map(|state_value| state_value.into_metadata()))
    }
}

impl<S: StateView, E: WithRuntimeEnvironment> BlockSynchronizationKillSwitch
    for AptosCodeStorageAdapter<'_, S, E>
{
    fn interrupt_requested(&self) -> bool {
        false
    }
}

/// 允许把 `StateView` 临时视为同时支持 scripts 和 modules 的 code storage。
///
/// 主要用于不经过长期存活环境或 BlockExecutor 的执行场景，例如单交易 simulation、Aptos debugger
/// 或直接执行 Move function。生成的 adapter 拥有自己的短生命周期 cache，不负责跨 reconfiguration
/// 的 cache 复用或失效。
pub trait AsAptosCodeStorage<'ctx, S, E> {
    fn as_aptos_code_storage(
        &'ctx self,
        environment: &'ctx E,
    ) -> AptosCodeStorageAdapter<'ctx, S, E>;
}

impl<'ctx, S, E> AsAptosCodeStorage<'ctx, S, E> for S
where
    S: StateView,
    E: WithRuntimeEnvironment,
{
    fn as_aptos_code_storage(
        &'ctx self,
        environment: &'ctx E,
    ) -> AptosCodeStorageAdapter<'ctx, S, E> {
        let adapter = StateViewAdapter {
            environment,
            state_view: self,
        };
        let storage = adapter.into_unsync_code_storage();
        AptosCodeStorageAdapter { storage }
    }
}
