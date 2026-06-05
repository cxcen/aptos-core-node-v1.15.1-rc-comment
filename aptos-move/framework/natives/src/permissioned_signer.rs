// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! permissioned signer 相关 native。
//!
//! 这些 native 只在 `PERMISSIONED_SIGNER` feature gate 打开时可用；关闭时统一返回
//! `EPERMISSION_SIGNER_DISABLED` Move abort。参数从尾部逆序弹出，扣固定 gas 后返回
//! `SmallVec` 中的 bool/address/signer。把 master signer 当 permissioned signer 读取
//! 权限地址时返回 `ENOT_PERMISSIONED_SIGNER`，不是 VM invariant violation。

use aptos_gas_schedule::gas_params::natives::{
    aptos_framework::{
        IS_PERMISSIONED_SIGNER_BASE, PERMISSION_ADDRESS_BASE, SIGNER_FROM_PERMISSIONED_HANDLE_BASE,
    },
    move_stdlib::SIGNER_BORROW_ADDRESS_BASE,
};
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_core_types::account_address::AccountAddress;
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{SignerRef, Value},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

mod abort_codes {
    /// 对 master signer 读取 permission 信息。
    pub const ENOT_PERMISSIONED_SIGNER: u64 = 3;
}

const EPERMISSION_SIGNER_DISABLED: u64 = 9;

/***************************************************************************************************
 * native fun is_permissioned_signer_impl
 *
 *   返回传入 signer 是否为 permissioned signer；gas cost: base_cost。
 *
 **************************************************************************************************/
fn native_is_permissioned_signer_impl(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(arguments.len() == 1);

    if !context
        .get_feature_flags()
        .is_enabled(aptos_types::on_chain_config::FeatureFlag::PERMISSIONED_SIGNER)
    {
        return SafeNativeResult::Err(SafeNativeError::abort(EPERMISSION_SIGNER_DISABLED));
    }

    let signer = safely_pop_arg!(arguments, SignerRef);

    context.charge(IS_PERMISSIONED_SIGNER_BASE)?;
    let result = signer.is_permissioned()?;

    Ok(smallvec![Value::bool(result)])
}

/***************************************************************************************************
 * native fun permission_address
 *
 *   若传入 signer 是 permissioned signer，返回其 permission storage address；
 *   gas cost: base_cost。
 *
 **************************************************************************************************/
fn native_permission_address(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(args.len() == 1);

    if !context
        .get_feature_flags()
        .is_enabled(aptos_types::on_chain_config::FeatureFlag::PERMISSIONED_SIGNER)
    {
        return SafeNativeResult::Err(SafeNativeError::abort(EPERMISSION_SIGNER_DISABLED));
    }

    let signer = safely_pop_arg!(args, SignerRef);

    context.charge(PERMISSION_ADDRESS_BASE)?;
    if !signer.is_permissioned()? {
        return Err(SafeNativeError::abort(
            abort_codes::ENOT_PERMISSIONED_SIGNER,
        ));
    }

    Ok(smallvec![signer.permission_address()?])
}

/***************************************************************************************************
 * native fun signer_from_permissioned_handle_impl
 *
 *   根据 master address 和 permission address 构造 permissioned signer；
 *   gas cost: base_cost。
 *
 **************************************************************************************************/
fn native_signer_from_permissioned(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(arguments.len() == 2);

    if !context
        .get_feature_flags()
        .is_enabled(aptos_types::on_chain_config::FeatureFlag::PERMISSIONED_SIGNER)
    {
        return SafeNativeResult::Err(SafeNativeError::abort(EPERMISSION_SIGNER_DISABLED));
    }

    let permission_addr = safely_pop_arg!(arguments, AccountAddress);
    let master_addr = safely_pop_arg!(arguments, AccountAddress);
    context.charge(SIGNER_FROM_PERMISSIONED_HANDLE_BASE)?;

    Ok(smallvec![Value::permissioned_signer(
        master_addr,
        permission_addr
    )])
}

/***************************************************************************************************
 * native fun borrow_address
 *
 *   返回 signer 地址；当 feature gate 关闭时拒绝 permissioned signer。
 *   gas cost: base_cost。
 *
 **************************************************************************************************/
#[inline]
fn native_borrow_address(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(_ty_args.is_empty());
    debug_assert!(arguments.len() == 1);

    let signer_reference = safely_pop_arg!(arguments, SignerRef);

    if !context
        .get_feature_flags()
        .is_enabled(aptos_types::on_chain_config::FeatureFlag::PERMISSIONED_SIGNER)
        && signer_reference.is_permissioned()?
    {
        return SafeNativeResult::Err(SafeNativeError::abort(EPERMISSION_SIGNER_DISABLED));
    }

    context.charge(SIGNER_BORROW_ADDRESS_BASE)?;

    Ok(smallvec![signer_reference.borrow_signer()?])
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        (
            "is_permissioned_signer_impl",
            native_is_permissioned_signer_impl as RawSafeNative,
        ),
        (
            "is_permissioned_signer",
            native_is_permissioned_signer_impl as RawSafeNative,
        ),
        ("permission_address", native_permission_address),
        (
            "signer_from_permissioned_handle_impl",
            native_signer_from_permissioned,
        ),
        ("borrow_address", native_borrow_address),
    ];

    builder.make_named_natives(natives)
}
