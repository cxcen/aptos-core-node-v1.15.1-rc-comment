// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    abort_unless_feature_flag_enabled,
    cryptography::{
        algebra::{
            abort_invariant_violated, AlgebraContext, Structure,
            E_SCALAR_MUL_MSM_COMPUTATION_FAILED, E_SCALAR_MUL_MSM_WINDOW_SIZE_FAILED,
            E_TOO_MUCH_MEMORY_USED, MEMORY_LIMIT_IN_BYTES,
            MOVE_ABORT_CODE_INPUT_VECTOR_SIZES_NOT_MATCHING, MOVE_ABORT_CODE_NOT_IMPLEMENTED,
        },
        helpers::log2_ceil,
    },
    safe_borrow_element, store_element, structure_from_ty_arg,
};
use aptos_gas_algebra::{Arg, GasExpression};
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_pop_arg, with_native_rayon, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use aptos_types::on_chain_config::FeatureFlag;
use ark_ec::{CurveGroup, PrimeGroup};
use ark_ff::Field;
use move_core_types::gas_algebra::NumArgs;
use move_vm_types::{loaded_data::runtime_types::Type, values::Value};
use smallvec::{smallvec, SmallVec};
use std::{collections::VecDeque, rc::Rc};

fn feature_flag_of_group_scalar_mul(
    group_opt: Option<Structure>,
    scalar_field_opt: Option<Structure>,
) -> Option<FeatureFlag> {
    // 只允许同一曲线族的 group/Fr 标量组合；跨曲线或非群类型组合视为未实现。
    match (group_opt, scalar_field_opt) {
        (Some(Structure::BLS12381G1), Some(Structure::BLS12381Fr))
        | (Some(Structure::BLS12381G2), Some(Structure::BLS12381Fr))
        | (Some(Structure::BLS12381Gt), Some(Structure::BLS12381Fr)) => {
            Some(FeatureFlag::BLS12_381_STRUCTURES)
        },
        (Some(Structure::BN254G1), Some(Structure::BN254Fr))
        | (Some(Structure::BN254G2), Some(Structure::BN254Fr))
        | (Some(Structure::BN254Gt), Some(Structure::BN254Fr)) => {
            Some(FeatureFlag::BN254_STRUCTURES)
        },

        _ => None,
    }
}

macro_rules! abort_unless_group_scalar_mul_enabled {
    ($context:ident, $group_opt:expr, $scalar_field_opt:expr) => {
        let flag_opt = feature_flag_of_group_scalar_mul($group_opt, $scalar_field_opt);
        abort_unless_feature_flag_enabled!($context, flag_opt);
    };
}

macro_rules! ark_scalar_mul_internal {
    ($context:expr, $args:ident, $group_typ:ty, $scalar_typ:ty, $op:ident, $gas:expr) => {{
        // Move 实参顺序为 (element_handle, scalar_handle)；native 先弹 scalar。
        let scalar_handle = safely_pop_arg!($args, u64) as usize;
        let element_handle = safely_pop_arg!($args, u64) as usize;
        safe_borrow_element!($context, element_handle, $group_typ, element_ptr, element);
        safe_borrow_element!($context, scalar_handle, $scalar_typ, scalar_ptr, scalar);
        let scalar_bigint: ark_ff::BigInteger256 = (*scalar).into();
        // handle/type 不匹配是 invariant violation；成功路径按具体群标量乘 gas 计费。
        $context.charge($gas)?;
        let new_element = element.$op(scalar_bigint);
        let new_handle = store_element!($context, new_element)?;
        Ok(smallvec![Value::u64(new_handle as u64)])
    }};
}

/// 返回给定项数的 MSM window size；无法计算时返回 `None`。
///
/// 例如 `num_entries == 0` 时 `log2_ceil` 为 `None`。调用方会把这映射成 Move abort，
/// 因为空 MSM 不满足 native 的安全/计费前置条件。
fn ark_msm_window_size(num_entries: usize) -> Option<usize> {
    if num_entries < 32 {
        Some(3)
    } else {
        log2_ceil(num_entries).map(|log2| (log2 * 69 / 100) + 2)
    }
}

/// 对 <https://github.com/arkworks-rs/algebra/blob/v0.4.0/ec/src/scalar_mul/variable_base/mod.rs#L89>
/// 中 variable-base MSM 的近似 gas 模型。
macro_rules! ark_msm_bigint_wnaf_cost {
    ($cost_add:expr, $cost_double:expr, $num_entries:expr $(,)?) => {{
        let num_entries: usize = $num_entries;
        let window_size = match ark_msm_window_size(num_entries) {
            Some(w) => w,
            None => {
                return Err(SafeNativeError::abort_with_message(
                    E_SCALAR_MUL_MSM_WINDOW_SIZE_FAILED,
                    "MSM window size computation failed",
                ))
            },
        };
        // 以 255-bit scalar 估算窗口数和 bucket 数；该宏只计算 gas 表达式，不执行 MSM。
        let num_windows = 255_usize.div_ceil(window_size);
        let num_buckets = 1_usize << window_size;
        $cost_add * NumArgs::from(((num_entries + num_buckets + 1) * num_windows) as u64)
            + $cost_double * NumArgs::from((num_buckets * num_windows) as u64)
    }};
}

pub fn scalar_mul_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    // type 参数顺序为 <Group, ScalarField>；feature gate 未启用或组合不支持时返回 Move abort。
    let group_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let scalar_field_opt = structure_from_ty_arg!(context, &ty_args[1]);
    abort_unless_group_scalar_mul_enabled!(context, group_opt, scalar_field_opt);
    match (group_opt, scalar_field_opt) {
        (Some(Structure::BLS12381G1), Some(Structure::BLS12381Fr)) => {
            ark_scalar_mul_internal!(
                context,
                args,
                ark_bls12_381::G1Projective,
                ark_bls12_381::Fr,
                mul_bigint,
                ALGEBRA_ARK_BLS12_381_G1_PROJ_SCALAR_MUL
            )
        },
        (Some(Structure::BLS12381G2), Some(Structure::BLS12381Fr)) => {
            ark_scalar_mul_internal!(
                context,
                args,
                ark_bls12_381::G2Projective,
                ark_bls12_381::Fr,
                mul_bigint,
                ALGEBRA_ARK_BLS12_381_G2_PROJ_SCALAR_MUL
            )
        },
        (Some(Structure::BLS12381Gt), Some(Structure::BLS12381Fr)) => {
            // GT 标量乘在 Fq12 上实现为 r 阶子群元素的幂运算。
            let scalar_handle = safely_pop_arg!(args, u64) as usize;
            let element_handle = safely_pop_arg!(args, u64) as usize;
            safe_borrow_element!(
                context,
                element_handle,
                ark_bls12_381::Fq12,
                element_ptr,
                element
            );
            safe_borrow_element!(
                context,
                scalar_handle,
                ark_bls12_381::Fr,
                scalar_ptr,
                scalar
            );
            let scalar_bigint: ark_ff::BigInteger256 = (*scalar).into();
            context.charge(ALGEBRA_ARK_BLS12_381_FQ12_POW_U256)?;
            let new_element = element.pow(scalar_bigint);
            let new_handle = store_element!(context, new_element)?;
            Ok(smallvec![Value::u64(new_handle as u64)])
        },
        (Some(Structure::BN254G1), Some(Structure::BN254Fr)) => {
            ark_scalar_mul_internal!(
                context,
                args,
                ark_bn254::G1Projective,
                ark_bn254::Fr,
                mul_bigint,
                ALGEBRA_ARK_BN254_G1_PROJ_SCALAR_MUL
            )
        },
        (Some(Structure::BN254G2), Some(Structure::BN254Fr)) => {
            ark_scalar_mul_internal!(
                context,
                args,
                ark_bn254::G2Projective,
                ark_bn254::Fr,
                mul_bigint,
                ALGEBRA_ARK_BN254_G2_PROJ_SCALAR_MUL
            )
        },
        (Some(Structure::BN254Gt), Some(Structure::BN254Fr)) => {
            // BN254 GT 同样通过 Fq12 pow 实现群标量乘。
            let scalar_handle = safely_pop_arg!(args, u64) as usize;
            let element_handle = safely_pop_arg!(args, u64) as usize;
            safe_borrow_element!(
                context,
                element_handle,
                ark_bn254::Fq12,
                element_ptr,
                element
            );
            safe_borrow_element!(context, scalar_handle, ark_bn254::Fr, scalar_ptr, scalar);
            let scalar_bigint: ark_ff::BigInteger256 = (*scalar).into();
            context.charge(ALGEBRA_ARK_BN254_FQ12_POW_U256)?;
            let new_element = element.pow(scalar_bigint);
            let new_handle = store_element!(context, new_element)?;
            Ok(smallvec![Value::u64(new_handle as u64)])
        },
        _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED)),
    }
}

macro_rules! ark_msm_internal {
    (
        $context:expr,
        $args:ident,
        $proj_to_affine_cost:expr,
        $proj_add_cost:expr,
        $proj_double_cost:expr,
        $element_typ:ty,
        $scalar_typ:ty
    ) => {{
        // Move 实参顺序为 (element_handles, scalar_handles)；native 先弹 scalar_handles。
        let scalar_handles = safely_pop_arg!($args, Vec<u64>);
        let element_handles = safely_pop_arg!($args, Vec<u64>);
        let num_elements = element_handles.len();
        let num_scalars = scalar_handles.len();
        if num_elements != num_scalars {
            // 长度不匹配是用户输入错误，返回 Move invalid_argument abort。
            return Err(SafeNativeError::abort(
                MOVE_ABORT_CODE_INPUT_VECTOR_SIZES_NOT_MATCHING,
            ));
        }
        let mut bases = Vec::with_capacity(num_elements);
        // 先按元素个数收取 projective-to-affine 转换 gas；handle/type 错误为 invariant violation。
        $context.charge($proj_to_affine_cost * NumArgs::from(num_elements as u64))?;
        for handle in element_handles {
            safe_borrow_element!(
                $context,
                handle as usize,
                $element_typ,
                element_ptr,
                element
            );
            bases.push(element.into_affine());
        }
        let mut scalars = Vec::with_capacity(num_scalars);
        for handle in scalar_handles {
            safe_borrow_element!($context, handle as usize, $scalar_typ, scalar_ptr, scalar);
            scalars.push(scalar.clone());
        }
        // 再按 WNAF 近似模型收取 MSM 主计算 gas。空向量会在 window size 计算处 abort。
        $context.charge(ark_msm_bigint_wnaf_cost!(
            $proj_add_cost,
            $proj_double_cost,
            num_elements,
        ))?;
        let new_element: $element_typ = with_native_rayon(|| {
            ark_ec::VariableBaseMSM::msm(bases.as_slice(), scalars.as_slice())
        })
        .map_err(|_e| {
            // rayon 或 arkworks 计算失败映射为 Move internal abort code。
            SafeNativeError::abort_with_message(
                E_SCALAR_MUL_MSM_COMPUTATION_FAILED,
                "MSM computation failed",
            )
        })?;
        let new_handle = store_element!($context, new_element)?;
        Ok(smallvec![Value::u64(new_handle as u64)])
    }};
}

pub fn multi_scalar_mul_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    // type 参数顺序为 <Group, ScalarField>；只支持 G1/G2 与同曲线 Fr 的 MSM。
    let structure_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let scalar_opt = structure_from_ty_arg!(context, &ty_args[1]);
    abort_unless_group_scalar_mul_enabled!(context, structure_opt, scalar_opt);
    match (structure_opt, scalar_opt) {
        (Some(Structure::BLS12381G1), Some(Structure::BLS12381Fr)) => {
            ark_msm_internal!(
                context,
                args,
                ALGEBRA_ARK_BLS12_381_G1_PROJ_TO_AFFINE.per::<Arg>(),
                ALGEBRA_ARK_BLS12_381_G1_PROJ_ADD.per::<Arg>(),
                ALGEBRA_ARK_BLS12_381_G1_PROJ_DOUBLE.per::<Arg>(),
                ark_bls12_381::G1Projective,
                ark_bls12_381::Fr
            )
        },
        (Some(Structure::BLS12381G2), Some(Structure::BLS12381Fr)) => {
            ark_msm_internal!(
                context,
                args,
                ALGEBRA_ARK_BLS12_381_G2_PROJ_TO_AFFINE.per::<Arg>(),
                ALGEBRA_ARK_BLS12_381_G2_PROJ_ADD.per::<Arg>(),
                ALGEBRA_ARK_BLS12_381_G2_PROJ_DOUBLE.per::<Arg>(),
                ark_bls12_381::G2Projective,
                ark_bls12_381::Fr
            )
        },
        (Some(Structure::BN254G1), Some(Structure::BN254Fr)) => {
            ark_msm_internal!(
                context,
                args,
                ALGEBRA_ARK_BN254_G1_PROJ_TO_AFFINE.per::<Arg>(),
                ALGEBRA_ARK_BN254_G1_PROJ_ADD.per::<Arg>(),
                ALGEBRA_ARK_BN254_G1_PROJ_DOUBLE.per::<Arg>(),
                ark_bn254::G1Projective,
                ark_bn254::Fr
            )
        },
        (Some(Structure::BN254G2), Some(Structure::BN254Fr)) => {
            ark_msm_internal!(
                context,
                args,
                ALGEBRA_ARK_BN254_G2_PROJ_TO_AFFINE.per::<Arg>(),
                ALGEBRA_ARK_BN254_G2_PROJ_ADD.per::<Arg>(),
                ALGEBRA_ARK_BN254_G2_PROJ_DOUBLE.per::<Arg>(),
                ark_bn254::G2Projective,
                ark_bn254::Fr
            )
        },
        _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED)),
    }
}
