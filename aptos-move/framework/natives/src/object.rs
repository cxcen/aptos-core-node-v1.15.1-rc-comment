// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! object 相关 native。
//!
//! `exists_at<T>` 通过 VM context 查询某地址下资源是否存在，并按读取到的 item/bytes
//! 追加 gas；resolver 失败是 `VM_EXTENSION_ERROR`。派生 object address native 只做
//! deterministic address derivation 和 session-local cache，不写 storage。

use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_assert_eq, safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext,
    SafeNativeResult,
};
use aptos_types::transaction::authenticator::AuthenticationKey;
use better_any::{Tid, TidAble};
use move_core_types::{
    account_address::AccountAddress,
    gas_algebra::{InternalGas, InternalGasPerByte},
    vm_status::StatusCode,
};
use move_vm_runtime::{
    native_extensions::{NativeRuntimeRefCheckModelsCompleted, SessionListener},
    native_functions::NativeFunction,
};
use move_vm_types::{
    loaded_data::runtime_types::Type, natives::function::PartialVMError, values::Value,
};
use smallvec::{smallvec, SmallVec};
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
};

/// object native 的 session-local 缓存。
#[derive(Default, Tid)]
pub struct NativeObjectContext {
    // TODO: 若需要进一步优化，可评估：
    //   - 是否缓存所有 derive_from 位置或只缓存部分热点；
    //   - 基于 address 长度，BTreeMap 或 HashMap 哪个更快；
    //   - 是否把其它 address deriving 也移到 native/cache。
    derived_from_object_addresses:
        RefCell<HashMap<(AccountAddress, AccountAddress), AccountAddress>>,
}

impl SessionListener for NativeObjectContext {
    fn start(&mut self, _session_hash: &[u8; 32], _script_hash: &[u8], _session_counter: u8) {
        // 派生地址 cache 只节省计算，不影响行为；跨 prologue/user session/epilogue 保留也安全。
    }

    fn finish(&mut self) {
        // 不写 storage。
    }

    fn abort(&mut self) {
        // 只含计算缓存，无需 abort 回滚。
    }
}

impl NativeRuntimeRefCheckModelsCompleted for NativeObjectContext {
    // object native 不返回引用，不需要 ref-check model。
}

/***************************************************************************************************
 * native exists_at<T>
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
#[derive(Clone, Debug)]
pub struct ExistsAtGasParameters {
    pub base: InternalGas,
    pub per_byte_loaded: InternalGasPerByte,
    pub per_item_loaded: InternalGas,
}

fn native_exists_at(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 1);
    safely_assert_eq!(args.len(), 1);

    let type_ = &ty_args[0];
    let address = safely_pop_arg!(args, AccountAddress);

    context.charge(OBJECT_EXISTS_AT_BASE)?;

    let (exists, num_bytes) = context.exists_at(address, type_).map_err(|err| {
        PartialVMError::new(StatusCode::VM_EXTENSION_ERROR).with_message(format!(
            "Failed to read resource: {:?} at {}. With error: {}",
            type_, address, err
        ))
    })?;

    if let Some(num_bytes) = num_bytes {
        context.charge(
            OBJECT_EXISTS_AT_PER_ITEM_LOADED + OBJECT_EXISTS_AT_PER_BYTE_LOADED * num_bytes,
        )?;
    }

    Ok(smallvec![Value::bool(exists)])
}

/***************************************************************************************************
 * native fun create_user_derived_object_address_impl
 *
 *   gas cost: base_cost
 *
 **************************************************************************************************/
fn native_create_user_derived_object_address_impl(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 2);

    context.charge(OBJECT_USER_DERIVED_ADDRESS_BASE)?;

    let object_context = context.extensions().get::<NativeObjectContext>();
    let derive_from = safely_pop_arg!(args, AccountAddress);
    let source = safely_pop_arg!(args, AccountAddress);

    let derived_address = *object_context
        .derived_from_object_addresses
        .borrow_mut()
        .entry((derive_from, source))
        .or_insert_with(|| {
            AuthenticationKey::object_address_from_object(&source, &derive_from).account_address()
        });

    Ok(smallvec![Value::address(derived_address)])
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        ("exists_at", native_exists_at as RawSafeNative),
        (
            "create_user_derived_object_address_impl",
            native_create_user_derived_object_address_impl,
        ),
    ];

    builder.make_named_natives(natives)
}
