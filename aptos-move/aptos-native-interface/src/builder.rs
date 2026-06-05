// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    context::SafeNativeContext,
    errors::{LimitExceededError, SafeNativeError, SafeNativeResult},
};
use aptos_gas_algebra::DynamicExpression;
use aptos_gas_schedule::{MiscGasParameters, NativeGasParameters};
use aptos_types::on_chain_config::{Features, TimedFeatures};
use move_vm_runtime::native_functions::{NativeContext, NativeFunction};
use move_vm_types::{
    limits::check_abort_message_limit, loaded_data::runtime_types::Type,
    natives::function::NativeResult, values::Value,
};
use smallvec::SmallVec;
use std::{collections::VecDeque, sync::Arc};

/// 所有 native function 共享的数据，主要来自链上配置和 gas schedule。
#[derive(Debug)]
struct SharedData {
    gas_feature_version: u64,
    native_gas_params: NativeGasParameters,
    misc_gas_params: MiscGasParameters,
    timed_features: TimedFeatures,
    features: Features,
}

/// 用于构造 safe native function 的工厂对象。
///
/// builder 把 gas feature version、native gas parameters、misc gas parameters、feature flags 和
/// timed features 捕获进闭包，使 native 可以通过 `SafeNativeContext` 访问这些配置。
pub struct SafeNativeBuilder {
    data: Arc<SharedData>,
    enable_incremental_gas_charging: bool,
    gas_hook: Option<Arc<dyn Fn(DynamicExpression) + Send + Sync>>,
}

impl SafeNativeBuilder {
    /// 创建新的 safe native builder。
    ///
    /// 传入的配置会被后续创建的所有 native function 共享。
    pub fn new(
        gas_feature_version: u64,
        native_gas_params: NativeGasParameters,
        misc_gas_params: MiscGasParameters,
        timed_features: TimedFeatures,
        features: Features,
        gas_hook: Option<Arc<dyn Fn(DynamicExpression) + Send + Sync>>,
    ) -> Self {
        Self {
            data: Arc::new(SharedData {
                gas_feature_version,
                native_gas_params,
                misc_gas_params,
                timed_features,
                features,
            }),
            enable_incremental_gas_charging: true,
            gas_hook,
        }
    }

    /// 临时设置在闭包内创建的 native 是否启用 incremental gas charging。
    ///
    /// 这允许某一组 native 使用不同默认值，而不影响其他 native 的构造。
    pub fn with_incremental_gas_charging<F, R>(&mut self, enable: bool, action: F) -> R
    where
        F: FnOnce(&mut Self) -> R,
    {
        let old = self.enable_incremental_gas_charging;
        self.enable_incremental_gas_charging = enable;
        let res = action(self);
        self.enable_incremental_gas_charging = old;
        res
    }

    /// 将 raw native function 转换为 Move VM 可调用的 native closure。
    ///
    /// 生成的 closure 会创建 [`SafeNativeContext`]，让 native 使用 Aptos 的 gas、feature 和错误分类
    /// 语义，而不是直接暴露 Move VM 的 [`NativeContext`]。
    pub fn make_native<F>(&self, native: F) -> NativeFunction
    where
        F: for<'a> Fn(
                &mut SafeNativeContext,
                &'a [Type],
                VecDeque<Value>,
            ) -> SafeNativeResult<SmallVec<[Value; 1]>>
            + Send
            + Sync
            + 'static,
    {
        let data = Arc::clone(&self.data);
        let hook = self.gas_hook.clone();

        let enable_incremental_gas_charging = self.enable_incremental_gas_charging;

        let closure = move |context: &mut NativeContext, ty_args: &[Type], args| {
            use SafeNativeError::*;

            let mut context = SafeNativeContext {
                inner: context,

                timed_features: &data.timed_features,
                features: &data.features,
                gas_feature_version: data.gas_feature_version,
                native_gas_params: &data.native_gas_params,
                misc_gas_params: &data.misc_gas_params,

                legacy_gas_used: 0.into(),
                legacy_enable_incremental_gas_charging: enable_incremental_gas_charging,
                legacy_heap_memory_usage: 0,

                gas_hook: hook.as_deref(),
            };

            let res: Result<SmallVec<[Value; 1]>, SafeNativeError> =
                native(&mut context, ty_args, args);

            // 如果 native context 直接启用 metering，native 内部必须已经完成 gas 与 memory tracking。
            let legacy_heap_memory_usage = context.legacy_heap_memory_usage;
            if context.has_direct_gas_meter_access_in_native_context() {
                assert_eq!(context.legacy_gas_used, 0.into());
                assert_eq!(legacy_heap_memory_usage, 0);
            }
            context
                .inner
                .gas_meter()
                .use_heap_memory_in_native_context(legacy_heap_memory_usage)?;

            match res {
                Ok(ret_vals) => Ok(NativeResult::ok(context.legacy_gas_used, ret_vals)),
                Err(err) => match err {
                    Abort {
                        abort_code,
                        abort_message,
                    } => {
                        if let Some(abort_message) = abort_message.as_ref() {
                            check_abort_message_limit(abort_message.len())?;
                        }
                        Ok(NativeResult::Abort {
                            cost: context.legacy_gas_used,
                            abort_code,
                            abort_message,
                        })
                    },
                    LimitExceeded(err) => match err {
                        LimitExceededError::LegacyOutOfGas => {
                            assert!(!context.has_direct_gas_meter_access_in_native_context());
                            Ok(NativeResult::out_of_gas(context.legacy_gas_used))
                        },
                        LimitExceededError::LimitExceeded(err) => {
                            // 直接返回 VM error，让 native function 提前结束。gas 已在执行过程中扣除，
                            // 结尾不需要再通过 `NativeResult` 追加扣费。
                            assert!(context.has_direct_gas_meter_access_in_native_context());
                            Err(err.unpack())
                        },
                    },
                    // TODO(Gas): 检查该错误是否确实是 invariant violation。
                    InvariantViolation(err) => Err(err),
                    FunctionDispatch {
                        module_name,
                        func_name,
                        ty_args,
                        args,
                    } => Ok(NativeResult::CallFunction {
                        cost: context.legacy_gas_used,
                        module_name,
                        func_name,
                        ty_args,
                        args,
                    }),
                    LoadModule { module_name } => Ok(NativeResult::LoadModule { module_name }),
                },
            }
        };

        Arc::new(closure)
    }

    pub fn make_named_natives<'a, 'b, I, S, F>(
        &'a self,
        natives: I,
    ) -> impl Iterator<Item = (String, NativeFunction)> + 'a
    where
        'b: 'a,
        F: for<'c> Fn(
                &mut SafeNativeContext,
                &'c [Type],
                VecDeque<Value>,
            ) -> SafeNativeResult<SmallVec<[Value; 1]>>
            + Send
            + Sync
            + 'static,
        S: Into<String>,
        I: IntoIterator<Item = (S, F)> + 'b,
    {
        natives
            .into_iter()
            .map(|(func_name, func)| (func_name.into(), self.make_native(func)))
    }
}
