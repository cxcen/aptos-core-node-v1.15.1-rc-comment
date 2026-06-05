// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! state storage usage 查询 native。
//!
//! 该 native 只暴露执行开始时 VM 持有的 base state view usage，用于 epoch 边界逻辑；
//! 它不读取 speculative writes。resolver 失败映射为 `VM_EXTENSION_ERROR`，成功时通过
//! `SmallVec` 返回包含 items/bytes 的 Move struct。

use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeResult,
};
use aptos_types::{state_store::state_key::StateKey, vm_status::StatusCode};
use aptos_vm_types::resolver::StateStorageView;
use better_any::{Tid, TidAble};
use move_binary_format::errors::PartialVMError;
use move_vm_runtime::{
    native_extensions::{NativeRuntimeRefCheckModelsCompleted, SessionListener},
    native_functions::NativeFunction,
};
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Struct, Value},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/// 持有 state storage usage 查询能力的 native context。
#[derive(Tid)]
pub struct NativeStateStorageContext<'a> {
    resolver: &'a dyn StateStorageView<Key = StateKey>,
}

// 该扩展只持有 pre-block view 引用，session 生命周期回调都是 no-op。
impl<'a> SessionListener for NativeStateStorageContext<'a> {
    fn start(&mut self, _session_hash: &[u8; 32], _script_hash: &[u8], _session_counter: u8) {}

    fn finish(&mut self) {}

    fn abort(&mut self) {}
}

impl<'a> NativeRuntimeRefCheckModelsCompleted for NativeStateStorageContext<'a> {
    // 不返回引用，不需要 ref-check model。
}

impl<'a> NativeStateStorageContext<'a> {
    pub fn new(resolver: &'a dyn StateStorageView<Key = StateKey>) -> Self {
        Self { resolver }
    }
}

/***************************************************************************************************
 * native get_state_storage_usage_only_at_epoch_beginning
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
/// 注意：返回值基于 VM 为整个 block/chunk 持有的 base state view。
/// 只有在区块第一笔交易调用时才具备确定性，因为执行层只在该边界保证 fresh state view。
fn native_get_usage(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    _args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert!(_ty_args.is_empty());
    assert!(_args.is_empty());

    context.charge(STATE_STORAGE_GET_USAGE_BASE_COST)?;

    let ctx = context.extensions().get::<NativeStateStorageContext>();
    let usage = ctx.resolver.get_usage().map_err(|err| {
        PartialVMError::new(StatusCode::VM_EXTENSION_ERROR)
            .with_message(format!("Failed to get state storage usage: {}", err))
    })?;

    Ok(smallvec![Value::struct_(Struct::pack(vec![
        Value::u64(usage.items() as u64),
        Value::u64(usage.bytes() as u64),
    ]))])
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [(
        "get_state_storage_usage_only_at_epoch_beginning",
        native_get_usage as RawSafeNative,
    )];

    builder.make_named_natives(natives)
}
