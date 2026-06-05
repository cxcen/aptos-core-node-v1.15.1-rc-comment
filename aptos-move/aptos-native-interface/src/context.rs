// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::errors::{LimitExceededError, SafeNativeError, SafeNativeResult};
use aptos_gas_algebra::{
    AbstractValueSize, DynamicExpression, GasExpression, GasQuantity, InternalGasUnit,
};
use aptos_gas_schedule::{
    gas_feature_versions::RELEASE_V1_32, AbstractValueSizeGasParameters, MiscGasParameters,
    NativeGasParameters,
};
use aptos_types::on_chain_config::{Features, TimedFeatureFlag, TimedFeatures};
use move_binary_format::errors::{Location, PartialVMResult, VMResult};
use move_core_types::{
    gas_algebra::InternalGas, identifier::Identifier, language_storage::ModuleId,
};
use move_vm_runtime::{
    native_extensions::NativeContextExtensions,
    native_functions::{LoaderContext, NativeContext},
    Function,
};
use move_vm_types::values::Value;
use std::{
    ops::{Deref, DerefMut},
    sync::Arc,
};

/// VM 与 native function 之间的 Aptos 专用代理。
///
/// 它包装 Move VM 的 [`NativeContext`]，向 native 暴露 gas charging、feature flags、
/// timed features、abstract value size 和 loader context 等 Aptos 语义。native 应使用
/// [`SafeNativeContext`]，避免直接使用 [`NativeContext`] 时混淆错误分类或漏扣 gas。
#[allow(unused)]
pub struct SafeNativeContext<'a, 'b, 'c, 'd> {
    pub(crate) inner: &'d mut NativeContext<'a, 'b, 'c>,

    pub(crate) timed_features: &'d TimedFeatures,
    pub(crate) features: &'d Features,
    pub(crate) gas_feature_version: u64,

    pub(crate) native_gas_params: &'d NativeGasParameters,
    pub(crate) misc_gas_params: &'d MiscGasParameters,

    // 以下字段服务 legacy native context：当 native 不能直接访问 gas meter 时，先在 context 内累计
    // gas/memory，执行结束后再交给 VM 处理。feature 稳定后可移除这些字段。
    pub(crate) legacy_gas_used: InternalGas,
    pub(crate) legacy_enable_incremental_gas_charging: bool,
    pub(crate) legacy_heap_memory_usage: u64,

    pub(crate) gas_hook: Option<&'d (dyn Fn(DynamicExpression) + Send + Sync)>,
}

impl<'a, 'b, 'c> Deref for SafeNativeContext<'a, 'b, 'c, '_> {
    type Target = NativeContext<'a, 'b, 'c>;

    fn deref(&self) -> &Self::Target {
        self.inner
    }
}

impl DerefMut for SafeNativeContext<'_, '_, '_, '_> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.inner
    }
}

impl<'b, 'c> SafeNativeContext<'_, 'b, 'c, '_> {
    /// 必须先扣 gas，再执行 native 操作。
    ///
    /// native 中任何需要计费的 operation 或库调用之前都必须先调用本函数。扣费失败返回
    /// `LimitExceeded`，不是 user abort；调用方必须用 `?` 传播该错误。
    #[must_use = "must always propagate the error returned by this function to the native function that called it using the ? operator"]
    #[inline(always)]
    pub fn charge(
        &mut self,
        abstract_amount: impl GasExpression<NativeGasParameters, Unit = InternalGasUnit>,
    ) -> SafeNativeResult<()> {
        let amount = abstract_amount.evaluate(self.gas_feature_version, self.native_gas_params);

        if let Some(hook) = self.gas_hook {
            let node = abstract_amount.to_dynamic();
            hook(node);
        }

        if self.has_direct_gas_meter_access_in_native_context() {
            self.gas_meter()
                .charge_native_execution(amount)
                .map_err(LimitExceededError::from_err)?;
            Ok(())
        } else {
            self.legacy_gas_used += amount;
            if self.legacy_gas_used > self.legacy_gas_budget()
                && self.legacy_enable_incremental_gas_charging
            {
                Err(SafeNativeError::LimitExceeded(
                    LimitExceededError::LegacyOutOfGas,
                ))
            } else {
                Ok(())
            }
        }
    }

    /// 返回 native function 是否可以直接访问 gas meter 并立即扣 gas。
    ///
    /// 在较老 gas feature version 中，native 只累计 legacy gas，由 VM interpreter 在 native 返回后处理。
    pub fn has_direct_gas_meter_access_in_native_context(&self) -> bool {
        self.gas_feature_version >= RELEASE_V1_32
    }

    /// 为指定 module 的传递依赖扣 dependency gas。
    ///
    /// 该路径用于 native dynamic dispatch；如果依赖数量或总大小超限，会返回 limit exceeded。
    pub fn charge_gas_for_dependencies(&mut self, module_id: ModuleId) -> SafeNativeResult<()> {
        self.inner
            .loader_context()
            .charge_gas_for_dependencies(module_id)
            .map_err(LimitExceededError::from_err)
    }

    /// 在当前 native gas parameter 环境中立即求值 gas expression。
    ///
    /// 当 native 分支逻辑依赖 gas parameter 数值时，可用它读取具体数量而不执行扣费。
    pub fn eval_gas<E>(&self, abstract_amount: E) -> GasQuantity<E::Unit>
    where
        E: GasExpression<NativeGasParameters>,
    {
        abstract_amount.evaluate(self.gas_feature_version, self.native_gas_params)
    }

    /// 计算输入值的 abstract value size。
    pub fn abs_val_size(&self, val: &Value) -> PartialVMResult<AbstractValueSize> {
        self.misc_gas_params
            .abs_val
            .abstract_value_size(val, self.gas_feature_version)
    }

    /// 同时返回 native extensions、loader context 和 abstract value size 参数。
    ///
    /// 该函数允许调用者使用可变 loader context，同时只读借用 extensions 和 gas parameters。
    pub fn extensions_with_loader_context_and_gas_params(
        &mut self,
    ) -> (
        &NativeContextExtensions<'b>,
        LoaderContext<'_, 'c>,
        &AbstractValueSizeGasParameters,
        u64,
    ) {
        let (extensions, native_layout_converter) = self.inner.extensions_with_loader_context();
        (
            extensions,
            native_layout_converter,
            &self.misc_gas_params.abs_val,
            self.gas_feature_version,
        )
    }

    /// 计算输入值解引用后的 abstract value size。
    pub fn abs_val_size_dereferenced(&self, val: &Value) -> PartialVMResult<AbstractValueSize> {
        self.misc_gas_params
            .abs_val
            .abstract_value_size_dereferenced(val, self.gas_feature_version)
    }

    /// 返回定义 abstract value size 的 gas 参数。
    pub fn abs_val_gas_params(&self) -> &AbstractValueSizeGasParameters {
        &self.misc_gas_params.abs_val
    }

    /// 返回当前 gas feature version。
    pub fn gas_feature_version(&self) -> u64 {
        self.gas_feature_version
    }

    pub fn max_value_nest_depth(&self) -> Option<u64> {
        self.module_storage()
            .runtime_environment()
            .vm_config()
            .enable_depth_checks
            .then(|| {
                self.module_storage()
                    .runtime_environment()
                    .vm_config()
                    .max_value_nest_depth
            })
            .flatten()
    }

    /// 返回链上 feature flags。
    pub fn get_feature_flags(&self) -> &Features {
        self.features
    }

    /// 检查指定 timed feature 是否启用。
    pub fn timed_feature_enabled(&self, flag: TimedFeatureFlag) -> bool {
        self.timed_features.is_enabled(flag)
    }

    /// 记录 native 额外 heap memory usage。
    ///
    /// 如果 native context 可直接访问 gas meter，会立即记录并在超出 memory limit 时返回错误；
    /// 否则先累计 legacy heap memory usage，并在 native 执行结束后交给 VM/gas meter 处理。
    pub fn use_heap_memory(&mut self, amount: u64) -> SafeNativeResult<()> {
        if self.timed_feature_enabled(TimedFeatureFlag::FixMemoryUsageTracking) {
            if self.has_direct_gas_meter_access_in_native_context() {
                self.gas_meter()
                    .use_heap_memory_in_native_context(amount)
                    .map_err(LimitExceededError::from_err)?;
            } else {
                self.legacy_heap_memory_usage =
                    self.legacy_heap_memory_usage.saturating_add(amount);
            }
        }
        Ok(())
    }

    /// 加载指定 module 中的 function definition。
    ///
    /// 该 module 必须已经被 traversal context 访问并完成 dependency gas 计费，否则返回 VM 错误。
    pub fn load_function(
        &mut self,
        module_id: &ModuleId,
        function_name: &Identifier,
    ) -> VMResult<Arc<Function>> {
        // INVARIANT:
        //   function access 本身不再为 module loading 计费，因为本函数只用于 native dynamic dispatch，
        //   而 dispatch 前已经预扣 dependency gas：
        //      1. native 先加载并计费目标 module；
        //      2. dispatch native 再从 native context 调用本函数。
        //   当前步骤 (2) 的 native 实现会检查 module loading 是否已计费；这里仍保留 invariant 检查，
        //   防止遗漏扣费。
        let module = if self.features.is_lazy_loading_enabled() {
            self.inner
                .traversal_context()
                .check_is_special_or_visited(module_id.address(), module_id.name())
                .map_err(|err| err.finish(Location::Undefined))?;
            self.inner
                .module_storage()
                .unmetered_get_existing_lazily_verified_module(module_id)?
        } else {
            self.inner
                .module_storage()
                .unmetered_get_existing_eagerly_verified_module(
                    module_id.address(),
                    module_id.name(),
                )?
        };
        module.get_function(function_name)
    }
}
