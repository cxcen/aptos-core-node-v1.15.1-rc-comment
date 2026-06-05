// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! algebra element 序列化/反序列化 native。
//!
//! `serialize_internal<S, F>` 从 handle 表读取结构 `S` 并按格式 `F` 输出字节；
//! `deserialize_internal<S, F>` 从 `VectorRef` 借用输入字节，先做固定长度检查以保证 gas
//! 安全，再用 arkworks 反序列化并返回 `(bool, handle)`。无效字节返回 `(false, 0)`；
//! 不支持的结构/格式或 feature gate 关闭返回 not-implemented abort；arkworks 非预期错误
//! 是 invariant violation。

use crate::{
    abort_unless_feature_flag_enabled,
    cryptography::algebra::{
        abort_invariant_violated, AlgebraContext, SerializationFormat, Structure,
        BLS12381_R_SCALAR, BN254_R_SCALAR, E_SERIALIZATION_BLS12381GT_CONST_LOADING_FAILED,
        E_TOO_MUCH_MEMORY_USED, MEMORY_LIMIT_IN_BYTES, MOVE_ABORT_CODE_NOT_IMPLEMENTED,
    },
    safe_borrow_element, store_element, structure_from_ty_arg,
};
use aptos_gas_schedule::{
    gas_feature_versions::RELEASE_V1_16, gas_params::natives::aptos_framework::*,
};
use aptos_native_interface::{
    safely_pop_arg, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use aptos_types::on_chain_config::FeatureFlag;
use ark_ec::CurveGroup;
use ark_ff::Field;
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Value, VectorRef},
};
use num_traits::One;
use smallvec::{smallvec, SmallVec};
use std::{collections::VecDeque, rc::Rc};

pub fn feature_flag_of_serialization_format(
    format_opt: Option<SerializationFormat>,
) -> Option<FeatureFlag> {
    match format_opt {
        Some(SerializationFormat::BLS12381FrLsb)
        | Some(SerializationFormat::BLS12381FrMsb)
        | Some(SerializationFormat::BLS12381Fq12LscLsb)
        | Some(SerializationFormat::BLS12381G1Uncompressed)
        | Some(SerializationFormat::BLS12381G1Compressed)
        | Some(SerializationFormat::BLS12381G2Uncompressed)
        | Some(SerializationFormat::BLS12381G2Compressed)
        | Some(SerializationFormat::BLS12381Gt) => Some(FeatureFlag::BLS12_381_STRUCTURES),
        Some(SerializationFormat::BN254FrLsb)
        | Some(SerializationFormat::BN254FrMsb)
        | Some(SerializationFormat::BN254FqLsb)
        | Some(SerializationFormat::BN254FqMsb)
        | Some(SerializationFormat::BN254Fq12LscLsb)
        | Some(SerializationFormat::BN254G1Uncompressed)
        | Some(SerializationFormat::BN254G1Compressed)
        | Some(SerializationFormat::BN254G2Uncompressed)
        | Some(SerializationFormat::BN254G2Compressed)
        | Some(SerializationFormat::BN254Gt) => Some(FeatureFlag::BN254_STRUCTURES),
        _ => None,
    }
}

macro_rules! abort_unless_serialization_format_enabled {
    ($context:ident, $format_opt:expr) => {
        let flag_opt = feature_flag_of_serialization_format($format_opt);
        abort_unless_feature_flag_enabled!($context, flag_opt);
    };
}

macro_rules! format_from_ty_arg {
    ($context:expr, $typ:expr) => {{
        let type_tag = $context.type_to_type_tag($typ)?;
        SerializationFormat::try_from(type_tag).ok()
    }};
}

macro_rules! serialize_element {
    (
        $context:expr,
        $args:ident,
        $structure_to_match:expr,
        $format_to_match:expr,
        [$(($field_structure:pat, $field_format:pat, $field_ty:ty, $field_serialization_func:ident,$reverse:expr, $field_serialization_gas:expr)),* $(,)?],
        [$(($curve_structure:pat,$curve_format:pat, $curve_ty:ty, $curve_serialization_func:ident, $curve_serialization_gas:expr, $into_affine_gas:expr)),* $(,)?]
    ) => {
        match ($structure_to_match, $format_to_match) {
        $(
          ($field_structure,$field_format) => {
            let handle = safely_pop_arg!($args, u64) as usize;
            safe_borrow_element!($context, handle, $field_ty, element_ptr, element);
            let mut buf = vec![];
            // 字段元素序列化按格式固定扣 gas；MSB 格式通过反转 little-endian 缓冲区实现。
            $context.charge($field_serialization_gas)?;
            element
                .$field_serialization_func(&mut buf)
                .map_err(|_e| abort_invariant_violated())?;
            if $reverse {
                buf.reverse();
            }
            Ok(smallvec![Value::vector_u8(buf)])
          }
        )*
        $(
          ($curve_structure,$curve_format) => {
            let handle = safely_pop_arg!($args, u64) as usize;
            safe_borrow_element!(
                $context,
                handle,
                $curve_ty,
                element_ptr,
                element
            );
            if $context.gas_feature_version() >= RELEASE_V1_16 {
                $context.charge($into_affine_gas)?;
            }
            let element_affine = element.into_affine();
            let mut buf = Vec::new();
            // 曲线点先转 affine，再按 compressed/uncompressed 格式序列化。
            $context.charge($curve_serialization_gas)?;
            element_affine
                .$curve_serialization_func(&mut buf)
                .map_err(|_e| abort_invariant_violated())?;
            Ok(smallvec![Value::vector_u8(buf)])
          }
        )*
          _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED,))
        }
    };
}

pub fn serialize_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    let structure_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let format_opt = format_from_ty_arg!(context, &ty_args[1]);
    abort_unless_serialization_format_enabled!(context, format_opt);
    if let (Some(structure), Some(format)) = (structure_opt, format_opt) {
        serialize_element!(
            context,
            args,
            structure,
            format,
            [
                (
                    Structure::BLS12381Fr,
                    SerializationFormat::BLS12381FrLsb,
                    ark_bls12_381::Fr,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BLS12_381_FR_SERIALIZE
                ),
                (
                    Structure::BLS12381Fr,
                    SerializationFormat::BLS12381FrMsb,
                    ark_bls12_381::Fr,
                    serialize_uncompressed,
                    true,
                    ALGEBRA_ARK_BLS12_381_FR_SERIALIZE
                ),
                (
                    Structure::BLS12381Fq12,
                    SerializationFormat::BLS12381Fq12LscLsb,
                    ark_bls12_381::Fq12,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BLS12_381_FQ12_SERIALIZE
                ),
                (
                    Structure::BLS12381Gt,
                    SerializationFormat::BLS12381Gt,
                    ark_bls12_381::Fq12,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BLS12_381_FQ12_SERIALIZE
                ),
                (
                    Structure::BN254Fr,
                    SerializationFormat::BN254FrLsb,
                    ark_bn254::Fr,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BN254_FR_SERIALIZE
                ),
                (
                    Structure::BN254Fr,
                    SerializationFormat::BN254FrMsb,
                    ark_bn254::Fr,
                    serialize_uncompressed,
                    true,
                    ALGEBRA_ARK_BN254_FR_SERIALIZE
                ),
                (
                    Structure::BN254Fq,
                    SerializationFormat::BN254FqLsb,
                    ark_bn254::Fq,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BN254_FQ_SERIALIZE
                ),
                (
                    Structure::BN254Fq,
                    SerializationFormat::BN254FqMsb,
                    ark_bn254::Fq,
                    serialize_uncompressed,
                    true,
                    ALGEBRA_ARK_BN254_FQ_SERIALIZE
                ),
                (
                    Structure::BN254Fq12,
                    SerializationFormat::BN254Fq12LscLsb,
                    ark_bn254::Fq12,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BN254_FQ12_SERIALIZE
                ),
                (
                    Structure::BN254Gt,
                    SerializationFormat::BN254Gt,
                    ark_bn254::Fq12,
                    serialize_uncompressed,
                    false,
                    ALGEBRA_ARK_BN254_FQ12_SERIALIZE
                )
            ],
            [
                (
                    Structure::BLS12381G1,
                    SerializationFormat::BLS12381G1Uncompressed,
                    ark_bls12_381::G1Projective,
                    serialize_uncompressed,
                    ALGEBRA_ARK_BLS12_381_G1_AFFINE_SERIALIZE_UNCOMP,
                    ALGEBRA_ARK_BLS12_381_G1_PROJ_TO_AFFINE
                ),
                (
                    Structure::BLS12381G1,
                    SerializationFormat::BLS12381G1Compressed,
                    ark_bls12_381::G1Projective,
                    serialize_compressed,
                    ALGEBRA_ARK_BLS12_381_G1_AFFINE_SERIALIZE_COMP,
                    ALGEBRA_ARK_BLS12_381_G1_PROJ_TO_AFFINE
                ),
                (
                    Structure::BLS12381G2,
                    SerializationFormat::BLS12381G2Uncompressed,
                    ark_bls12_381::G2Projective,
                    serialize_uncompressed,
                    ALGEBRA_ARK_BLS12_381_G2_AFFINE_SERIALIZE_UNCOMP,
                    ALGEBRA_ARK_BLS12_381_G2_PROJ_TO_AFFINE
                ),
                (
                    Structure::BLS12381G2,
                    SerializationFormat::BLS12381G2Compressed,
                    ark_bls12_381::G2Projective,
                    serialize_compressed,
                    ALGEBRA_ARK_BLS12_381_G2_AFFINE_SERIALIZE_COMP,
                    ALGEBRA_ARK_BLS12_381_G2_PROJ_TO_AFFINE
                ),
                (
                    Structure::BN254G1,
                    SerializationFormat::BN254G1Uncompressed,
                    ark_bn254::G1Projective,
                    serialize_uncompressed,
                    ALGEBRA_ARK_BN254_G1_AFFINE_SERIALIZE_UNCOMP,
                    ALGEBRA_ARK_BN254_G1_PROJ_TO_AFFINE
                ),
                (
                    Structure::BN254G1,
                    SerializationFormat::BN254G1Compressed,
                    ark_bn254::G1Projective,
                    serialize_compressed,
                    ALGEBRA_ARK_BN254_G1_AFFINE_SERIALIZE_COMP,
                    ALGEBRA_ARK_BN254_G1_PROJ_TO_AFFINE
                ),
                (
                    Structure::BN254G2,
                    SerializationFormat::BN254G2Uncompressed,
                    ark_bn254::G2Projective,
                    serialize_uncompressed,
                    ALGEBRA_ARK_BN254_G2_AFFINE_SERIALIZE_UNCOMP,
                    ALGEBRA_ARK_BN254_G2_PROJ_TO_AFFINE
                ),
                (
                    Structure::BN254G2,
                    SerializationFormat::BN254G2Compressed,
                    ark_bn254::G2Projective,
                    serialize_compressed,
                    ALGEBRA_ARK_BN254_G2_AFFINE_SERIALIZE_COMP,
                    ALGEBRA_ARK_BN254_G2_PROJ_TO_AFFINE
                ),
            ]
        )
    } else {
        Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED))
    }
}

/// 使用 arkworks 实现字段/GT 反序列化的宏。
macro_rules! ark_deserialize_internal {
    ($context:expr, $bytes:expr, $ark_typ:ty, $ark_deser_func:ident, $gas:expr) => {{
        $context.charge($gas)?;
        match <$ark_typ>::$ark_deser_func($bytes) {
            Ok(element) => {
                let handle = store_element!($context, element)?;
                Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
            },
            Err(ark_serialize::SerializationError::InvalidData)
            | Err(ark_serialize::SerializationError::UnexpectedFlags) => {
                // 输入字节不是合法编码，按 Move API 语义返回 false 而不是 abort。
                Ok(smallvec![Value::bool(false), Value::u64(0)])
            },
            _ => Err(SafeNativeError::InvariantViolation(
                abort_invariant_violated(),
            )),
        }
    }};
}

macro_rules! ark_ec_point_deserialize_internal {
    ($context:expr, $bytes:expr, $typ:ty, $deser_func:ident, $gas:expr) => {{
        $context.charge($gas)?;
        match <$typ>::$deser_func($bytes) {
            Ok(element) => {
                let element_proj = ark_ec::short_weierstrass::Projective::from(element);
                let handle = store_element!($context, element_proj)?;
                Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
            },
            Err(ark_serialize::SerializationError::InvalidData)
            | Err(ark_serialize::SerializationError::UnexpectedFlags) => {
                // 输入字节不是合法曲线点编码，按 Move API 语义返回 false。
                Ok(smallvec![Value::bool(false), Value::u64(0)])
            },
            _ => Err(SafeNativeError::InvariantViolation(
                abort_invariant_violated(),
            )),
        }
    }};
}

pub fn deserialize_internal(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(2, ty_args.len());
    let structure_opt = structure_from_ty_arg!(context, &ty_args[0]);
    let format_opt = format_from_ty_arg!(context, &ty_args[1]);
    abort_unless_serialization_format_enabled!(context, format_opt);
    let vector_ref = safely_pop_arg!(args, VectorRef);
    let bytes_ref = vector_ref.as_bytes_ref()?;
    let bytes = bytes_ref.as_slice();
    match (structure_opt, format_opt) {
        (Some(Structure::BLS12381Fr), Some(SerializationFormat::BLS12381FrLsb)) => {
            // 合法 BLS12381FrLsb 编码固定 32 字节。Arkworks 反序列化成本随输入长度增长，
            // 因此长度不对时先返回 false 以保证 gas 安全；本文件其它分支同理。
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::Fr,
                deserialize_uncompressed,
                ALGEBRA_ARK_BLS12_381_FR_DESER
            )
        },
        (Some(Structure::BLS12381Fr), Some(SerializationFormat::BLS12381FrMsb)) => {
            // 合法 BLS12381FrMsb 编码固定 32 字节。
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            let mut bytes_copy: Vec<u8> = bytes.to_vec();
            bytes_copy.reverse();
            let bytes = bytes_copy.as_slice();
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::Fr,
                deserialize_uncompressed,
                ALGEBRA_ARK_BLS12_381_FR_DESER
            )
        },
        (Some(Structure::BLS12381Fq12), Some(SerializationFormat::BLS12381Fq12LscLsb)) => {
            // 合法 BLS12381Fq12LscLsb 编码固定 576 字节。
            if bytes.len() != 576 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::Fq12,
                deserialize_uncompressed,
                ALGEBRA_ARK_BLS12_381_FQ12_DESER
            )
        },
        (Some(Structure::BLS12381G1), Some(SerializationFormat::BLS12381G1Uncompressed)) => {
            // 合法 BLS12381G1 affine uncompressed 编码固定 96 字节。
            if bytes.len() != 96 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::G1Affine,
                deserialize_uncompressed,
                ALGEBRA_ARK_BLS12_381_G1_AFFINE_DESER_UNCOMP
            )
        },
        (Some(Structure::BLS12381G1), Some(SerializationFormat::BLS12381G1Compressed)) => {
            // 合法 BLS12381G1 affine compressed 编码固定 48 字节。
            if bytes.len() != 48 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::G1Affine,
                deserialize_compressed,
                ALGEBRA_ARK_BLS12_381_G1_AFFINE_DESER_COMP
            )
        },
        (Some(Structure::BLS12381G2), Some(SerializationFormat::BLS12381G2Uncompressed)) => {
            // 合法 BLS12381G2 affine uncompressed 编码固定 192 字节。
            if bytes.len() != 192 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::G2Affine,
                deserialize_uncompressed,
                ALGEBRA_ARK_BLS12_381_G2_AFFINE_DESER_UNCOMP
            )
        },
        (Some(Structure::BLS12381G2), Some(SerializationFormat::BLS12381G2Compressed)) => {
            // 合法 BLS12381G2 affine compressed 编码固定 96 字节。
            if bytes.len() != 96 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bls12_381::G2Affine,
                deserialize_compressed,
                ALGEBRA_ARK_BLS12_381_G2_AFFINE_DESER_COMP
            )
        },
        (Some(Structure::BLS12381Gt), Some(SerializationFormat::BLS12381Gt)) => {
            // 合法 BLS12381Gt 编码固定 576 字节，且必须满足 r 阶子群检查。
            if bytes.len() != 576 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            context.charge(ALGEBRA_ARK_BLS12_381_FQ12_DESER)?;
            let r_scalar = BLS12381_R_SCALAR.as_ref().ok_or_else(|| {
                SafeNativeError::abort_with_message(
                    E_SERIALIZATION_BLS12381GT_CONST_LOADING_FAILED,
                    "BLS12381 GT constant loading failed",
                )
            })?;
            match <ark_bls12_381::Fq12>::deserialize_uncompressed(bytes) {
                Ok(element) => {
                    context.charge(
                        ALGEBRA_ARK_BLS12_381_FQ12_POW_U256 + ALGEBRA_ARK_BLS12_381_FQ12_EQ,
                    )?;
                    if element.pow(r_scalar.0) == ark_bls12_381::Fq12::one() {
                        let handle = store_element!(context, element)?;
                        Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
                    } else {
                        Ok(smallvec![Value::bool(false), Value::u64(0)])
                    }
                },
                _ => Ok(smallvec![Value::bool(false), Value::u64(0)]),
            }
        },
        (Some(Structure::BN254Fr), Some(SerializationFormat::BN254FrLsb)) => {
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bn254::Fr,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_FR_DESER
            )
        },
        (Some(Structure::BN254Fr), Some(SerializationFormat::BN254FrMsb)) => {
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            let mut bytes_copy: Vec<u8> = bytes.to_vec();
            bytes_copy.reverse();
            let bytes = bytes_copy.as_slice();
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bn254::Fr,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_FR_DESER
            )
        },
        (Some(Structure::BN254Fq), Some(SerializationFormat::BN254FqLsb)) => {
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bn254::Fq,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_FQ_DESER
            )
        },
        (Some(Structure::BN254Fq), Some(SerializationFormat::BN254FqMsb)) => {
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            let mut bytes_copy: Vec<u8> = bytes.to_vec();
            bytes_copy.reverse();
            let bytes = bytes_copy.as_slice();
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bn254::Fq,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_FQ_DESER
            )
        },
        (Some(Structure::BN254Fq12), Some(SerializationFormat::BN254Fq12LscLsb)) => {
            // 合法 BN254Fq12LscLsb 编码固定 32*12 = 384 字节。
            if bytes.len() != 384 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_deserialize_internal!(
                context,
                bytes,
                ark_bn254::Fq12,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_FQ12_DESER
            )
        },
        (Some(Structure::BN254G1), Some(SerializationFormat::BN254G1Uncompressed)) => {
            // 合法 BN254G1 affine uncompressed 编码固定 64 字节。
            if bytes.len() != 64 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bn254::G1Affine,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_G1_AFFINE_DESER_UNCOMP
            )
        },
        (Some(Structure::BN254G1), Some(SerializationFormat::BN254G1Compressed)) => {
            // 合法 BN254G1 affine compressed 编码固定 32 字节。
            if bytes.len() != 32 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bn254::G1Affine,
                deserialize_compressed,
                ALGEBRA_ARK_BN254_G1_AFFINE_DESER_COMP
            )
        },
        (Some(Structure::BN254G2), Some(SerializationFormat::BN254G2Uncompressed)) => {
            // 合法 BN254G2 affine uncompressed 编码固定 128 字节。
            if bytes.len() != 128 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bn254::G2Affine,
                deserialize_uncompressed,
                ALGEBRA_ARK_BN254_G2_AFFINE_DESER_UNCOMP
            )
        },
        (Some(Structure::BN254G2), Some(SerializationFormat::BN254G2Compressed)) => {
            // 合法 BN254G2 affine compressed 编码固定 64 字节。
            if bytes.len() != 64 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            ark_ec_point_deserialize_internal!(
                context,
                bytes,
                ark_bn254::G2Affine,
                deserialize_compressed,
                ALGEBRA_ARK_BN254_G2_AFFINE_DESER_COMP
            )
        },
        (Some(Structure::BN254Gt), Some(SerializationFormat::BN254Gt)) => {
            // 合法 BN254Gt 编码固定 32*12 = 384 字节，且必须满足 r 阶子群检查。
            if bytes.len() != 384 {
                return Ok(smallvec![Value::bool(false), Value::u64(0)]);
            }
            context.charge(ALGEBRA_ARK_BN254_FQ12_DESER)?;
            match <ark_bn254::Fq12>::deserialize_uncompressed(bytes) {
                Ok(element) => {
                    context.charge(ALGEBRA_ARK_BN254_FQ12_POW_U256 + ALGEBRA_ARK_BN254_FQ12_EQ)?;
                    if element.pow(BN254_R_SCALAR.0) == ark_bn254::Fq12::one() {
                        let handle = store_element!(context, element)?;
                        Ok(smallvec![Value::bool(true), Value::u64(handle as u64)])
                    } else {
                        Ok(smallvec![Value::bool(false), Value::u64(0)])
                    }
                },
                _ => Ok(smallvec![Value::bool(false), Value::u64(0)]),
            }
        },
        _ => Err(SafeNativeError::abort(MOVE_ABORT_CODE_NOT_IMPLEMENTED)),
    }
}
