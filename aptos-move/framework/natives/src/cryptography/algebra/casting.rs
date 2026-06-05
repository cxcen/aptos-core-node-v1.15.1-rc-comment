// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    abort_unless_feature_flag_enabled,
    cryptography::algebra::{
        abort_invariant_violated, AlgebraContext, Structure, BLS12381_R_SCALAR, BN254_R_SCALAR,
        E_CASTING_BLS12381_R_SCALAR_LOADING_FAILED, MOVE_ABORT_CODE_NOT_IMPLEMENTED,
    },
    safe_borrow_element, structure_from_ty_arg,
};
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use aptos_types::on_chain_config::FeatureFlag;
use ark_ff::Field;
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use num_traits::One;
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

fn feature_flag_of_casting(
    super_opt: Option<Structure>,
    sub_opt: Option<Structure>,
) -> Option<FeatureFlag> {
    // 只允许 GT 与其宿主 Fq12 之间转换；其他 type tag 组合视为未实现。
    match (super_opt, sub_opt) {
        (Some(Structure::BLS12381Fq12), Some(Structure::BLS12381Gt)) => {
            Some(FeatureFlag::BLS12_381_STRUCTURES)
        },
        (Some(Structure::BN254Fq12), Some(Structure::BN254Gt)) => {
            Some(FeatureFlag::BN254_STRUCTURES)
        },
        _ => None,
    }
}

macro_rules! abort_unless_casting_enabled {
    ($context:ident, $super_opt:expr, $sub_opt:expr) => {
        let flag_opt = feature_flag_of_casting($super_opt, $sub_opt);
        abort_unless_feature_flag_enabled!($context, flag_opt);
    };
}

pub fn downcast_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    // type 参数顺序为 <Super, Sub>；Move 参数是一个 Super handle。
    // feature gate 未开启或类型组合不支持时返回 Move not_implemented abort。
    let super_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let sub_opt = structure_from_ty_arg!(context, &ty_args[1]);
    abort_unless_casting_enabled!(context, super_opt, sub_opt);
    match (super_opt, sub_opt) {
        (Some(Structure::BLS12381Fq12), Some(Structure::BLS12381Gt)) => {
            // 弹出 Fq12 handle；handle 越界或实际类型不匹配表示 native handle 表不变式被破坏。
            let handle = safely_pop_arg!(args, u64) as usize;
            safe_borrow_element!(context, handle, ark_bls12_381::Fq12, element_ptr, element);
            let r_scalar = BLS12381_R_SCALAR.as_ref().ok_or_else(|| {
                SafeNativeError::abort_with_message(
                    E_CASTING_BLS12381_R_SCALAR_LOADING_FAILED,
                    "BLS12381 R scalar loading failed",
                )
            })?;
            // 按 r 阶幂检查元素是否落在 GT 子群；检查失败返回 (false, 原 handle)，不 abort。
            context.charge(ALGEBRA_ARK_BLS12_381_FQ12_POW_U256)?;
            if element.pow(r_scalar.0) == ark_bls12_381::Fq12::one() {
                Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
            } else {
                Ok(smallvec![Value::bool(false), Value::u64(handle as u64)])
            }
        },
        (Some(Structure::BN254Fq12), Some(Structure::BN254Gt)) => {
            // BN254 的 r 阶常量静态可用；同样用 r 阶幂等于 1 判断 GT 子群成员。
            let handle = safely_pop_arg!(args, u64) as usize;
            safe_borrow_element!(context, handle, ark_bn254::Fq12, element_ptr, element);
            context.charge(ALGEBRA_ARK_BN254_FQ12_POW_U256)?;
            if element.pow(BN254_R_SCALAR.0) == ark_bn254::Fq12::one() {
                Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
            } else {
                Ok(smallvec![Value::bool(false), Value::u64(handle as u64)])
            }
        },
        _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED)),
    }
}

pub fn upcast_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    // type 参数顺序为 <Sub, Super>；upcast 只改变 Move 侧类型视图，handle 原样返回且不计额外 gas。
    let sub_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let super_opt = structure_from_ty_arg!(context, &ty_args[1]);
    abort_unless_casting_enabled!(context, super_opt, sub_opt);
    match (sub_opt, super_opt) {
        (Some(Structure::BLS12381Gt), Some(Structure::BLS12381Fq12)) => {
            let handle = safely_pop_arg!(args, u64);
            Ok(smallvec![Value::u64(handle)])
        },
        (Some(Structure::BN254Gt), Some(Structure::BN254Fq12)) => {
            let handle = safely_pop_arg!(args, u64);
            Ok(smallvec![Value::u64(handle)])
        },
        _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED)),
    }
}
