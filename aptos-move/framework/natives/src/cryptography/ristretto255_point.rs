// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为 Move 扩展 `RistrettoPoint` 结构体；Move 值只保存 u64 handle，
//! 实际点对象保存在 Rust native 的 session-local `PointStore` 中。

use crate::cryptography::{
    helpers::log2_floor,
    ristretto255::{
        pop_64_byte_slice, pop_scalar_from_bytes, scalar_from_struct, COMPRESSED_POINT_NUM_BYTES,
    },
};
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    safely_assert_eq, safely_pop_arg, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use better_any::{Tid, TidAble};
use curve25519_dalek::{
    constants::RISTRETTO_BASEPOINT_TABLE,
    ristretto::{CompressedRistretto, RistrettoPoint},
    traits::{Identity, VartimeMultiscalarMul},
};
use move_core_types::gas_algebra::{NumArgs, NumBytes};
use move_vm_runtime::native_extensions::{NativeRuntimeRefCheckModelsCompleted, SessionListener};
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Reference, StructRef, Value, VectorRef},
};
use sha2::Sha512;
use smallvec::{smallvec, SmallVec};
use std::{
    cell::RefCell,
    collections::VecDeque,
    convert::TryFrom,
    fmt::Display,
    ops::{Add, AddAssign, Mul, MulAssign, Neg, Sub, SubAssign},
};
//
// 公开数据结构与常量
//

/// `RistrettoPoint` handle 的 Rust 表示。
///
/// 每次向 `PointStore` 新增点时递增生成 handle；handle 只在当前 VM session 内有效。
#[derive(Copy, Clone, Debug, PartialOrd, Ord, PartialEq, Eq)]
pub struct RistrettoPointHandle(pub u64);

impl Display for RistrettoPointHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "RistrettoPoint-{:X}", self.0)
    }
}

/// RistrettoPoint native 上下文扩展。
///
/// 该扩展必须挂到传入 VM session 的 `NativeContextExtensions` 中，相关 native 才能访问
/// session-local 的点表。
#[derive(Default, Tid)]
pub struct NativeRistrettoPointContext {
    pub point_data: RefCell<PointStore>,
}

//
// 私有数据结构与常量
//

/// 限制每个 VM session 最多分配约 1.6MB Ristretto 点内存（每个点约 160 字节）。
const NUM_POINTS_LIMIT: usize = 10000;

/// 等价于 Move 中的 `std::error::resource_exhausted(4)`。
const E_TOO_MANY_POINTS_CREATED: u64 = 0x09_0004;

/// 等价于 Move 中的 `std::errors::internal(1)`。
const E_INVALID_POINT_HANDLE: u64 = 0x0A_0001;

/// 等价于 Move 中的 `std::errors::internal(2)`。
const E_MSM_LOG2_FAILED: u64 = 0x0A_0002;

/// 等价于 Move 中的 `std::errors::internal(3)`。
const E_RISTRETTO255_POINT_DUPLICATE_HANDLE: u64 = 0x0A_0003;

/// 等价于 Move 中的 `std::errors::internal(4)`；表示 Ristretto 标量字节长度非法。
pub(crate) const E_RISTRETTO255_SCALAR_INVALID_BYTES_LENGTH: u64 = 0x0A_0004;

/// `NativeRistrettoPointContext` 的可变数据。
///
/// 它被包在外层 context 的 `RefCell` 中，使 native 在持有 context 引用时仍能更新点表。
#[derive(Default)]
pub struct PointStore {
    points: Vec<RistrettoPoint>,
}

/// Move `RistrettoPoint` 结构体中 `handle` 字段的索引。
const HANDLE_FIELD_INDEX: usize = 0;

//
// 原生 RistrettoPoint 上下文的实现
//

impl SessionListener for NativeRistrettoPointContext {
    fn start(&mut self, _session_hash: &[u8; 32], _script_hash: &[u8], _session_counter: u8) {
        self.point_data.borrow_mut().points.clear();
    }

    fn finish(&mut self) {
        // 没有需要写回 storage 的状态。
    }

    fn abort(&mut self) {
        // abort 时无需回滚 storage；下一次 session start 会重置 context。
    }
}

impl NativeRuntimeRefCheckModelsCompleted for NativeRistrettoPointContext {
    // 这些 native 不返回 Move 引用，不需要补充 ref-check model。
}

impl NativeRistrettoPointContext {
    /// 创建 RistrettoPoint native context。
    ///
    /// 调用方必须通过 extension 把它传入 VM session。
    pub fn new() -> Self {
        Self {
            point_data: Default::default(),
        }
    }
}

impl PointStore {
    /// 覆盖一个先前已分配的 Ristretto 点。
    pub fn set_point(&mut self, handle: &RistrettoPointHandle, point: RistrettoPoint) {
        self.points[handle.0 as usize] = point
    }

    /// 获取先前已分配的 Ristretto 点；handle 无效时返回 Move internal abort。
    pub fn get_point(&self, handle: &RistrettoPointHandle) -> SafeNativeResult<&RistrettoPoint> {
        self.points.get(handle.0 as usize).ok_or_else(|| {
            SafeNativeError::abort_with_message(E_INVALID_POINT_HANDLE, "Invalid point handle")
        })
    }

    /// 获取先前已分配的可变 Ristretto 点；handle 无效时返回 Move internal abort。
    pub fn get_point_mut(
        &mut self,
        handle: &RistrettoPointHandle,
    ) -> SafeNativeResult<&mut RistrettoPoint> {
        self.points.get_mut(handle.0 as usize).ok_or_else(|| {
            SafeNativeError::abort_with_message(E_INVALID_POINT_HANDLE, "Invalid point handle")
        })
    }

    /// 使用 `split_at_mut` 从向量中返回两个不同 Ristretto 点的可变引用。
    ///
    /// Rust 的线性类型禁止直接返回 `(&mut points[i], &mut points[j])`；如果传入同一个
    /// handle 两次，返回 Move internal abort，防止 in-place native 产生别名写入。
    pub fn get_two_muts(
        &mut self,
        a: &RistrettoPointHandle,
        b: &RistrettoPointHandle,
    ) -> SafeNativeResult<(&mut RistrettoPoint, &mut RistrettoPoint)> {
        use std::cmp::Ordering;

        let (sw, a, b) = match Ord::cmp(a, b) {
            Ordering::Less => (false, a.0 as usize, b.0 as usize),
            Ordering::Greater => (true, b.0 as usize, a.0 as usize),
            Ordering::Equal => {
                return Err(SafeNativeError::abort_with_message(
                    E_RISTRETTO255_POINT_DUPLICATE_HANDLE,
                    "Duplicate Ristretto point handle",
                ))
            },
        };

        let (left, right) = self.points.split_at_mut_checked(a + 1).ok_or_else(|| {
            SafeNativeError::abort_with_message(
                E_INVALID_POINT_HANDLE,
                "Invalid Ristretto point handle: split index out of bounds",
            )
        })?;
        let a_ref = left.get_mut(a).ok_or_else(|| {
            SafeNativeError::abort_with_message(
                E_INVALID_POINT_HANDLE,
                "Invalid Ristretto point handle: first handle out of bounds",
            )
        })?;
        let b_ref = right.get_mut(b - (a + 1)).ok_or_else(|| {
            SafeNativeError::abort_with_message(
                E_INVALID_POINT_HANDLE,
                "Invalid Ristretto point handle: second handle out of bounds",
            )
        })?;

        if sw {
            Ok((b_ref, a_ref))
        } else {
            Ok((a_ref, b_ref))
        }
    }

    /// 把点加入 store 并返回 `RistrettoPointHandle` ID。
    ///
    /// 超过每个 session 的点数量上限时返回 Move `resource_exhausted` abort。
    fn safe_add_point(&mut self, point: RistrettoPoint) -> SafeNativeResult<u64> {
        let id = self.points.len();
        if id >= NUM_POINTS_LIMIT {
            Err(SafeNativeError::abort_with_message(
                E_TOO_MANY_POINTS_CREATED,
                format!(
                    "Too many points created: {}, limit is {}",
                    id, NUM_POINTS_LIMIT
                ),
            ))
        } else {
            self.points.push(point);
            Ok(id as u64)
        }
    }
}

//
// point 操作的部分 gas 参数实现
//

/// 如果 `bytes` 是合法 Ristretto 点的规范压缩编码，则返回该点；否则返回 `None`。
///
/// 此函数始终先收取解压 gas。长度错误、非规范编码、小子群/非法点等都通过
/// curve25519-dalek 的 Ristretto 解压检查折叠成 `None`，由上层 native 决定返回
/// `false` 还是 `(u64::MAX, false)`，而不是抛出 invariant violation。
fn decompress_maybe_non_canonical_point_bytes(
    context: &mut SafeNativeContext,
    bytes: Vec<u8>,
) -> SafeNativeResult<Option<RistrettoPoint>> {
    context.charge(RISTRETTO255_POINT_DECOMPRESS * NumArgs::one())?;

    let compressed = match compressed_point_from_bytes(bytes) {
        Some(point) => point,
        None => return Ok(None),
    };

    Ok(compressed.decompress())
}

//
// point 操作的 native 实现
//

pub(crate) fn native_point_identity(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 0);

    // 无参数 native：按固定成本计费后创建 identity 点并返回新 handle。
    context.charge(RISTRETTO255_POINT_IDENTITY * NumArgs::one())?;
    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();
    let point = RistrettoPoint::identity();
    let result_handle = point_data.safe_add_point(point)?;

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_point_is_canonical(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 参数顺序：只弹出压缩点字节。无效编码不是 abort，而是返回 false。
    let bytes = safely_pop_arg!(args, Vec<u8>);

    let opt_point = decompress_maybe_non_canonical_point_bytes(context, bytes)?;

    Ok(smallvec![Value::bool(opt_point.is_some())])
}

pub(crate) fn native_point_decompress(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 参数顺序：只弹出压缩点字节。解压失败返回哨兵 handle 和 false。
    let bytes = safely_pop_arg!(args, Vec<u8>);

    let point = match decompress_maybe_non_canonical_point_bytes(context, bytes)? {
        Some(point) => point,
        None => {
            // 注意：这种情况下返回 (u64::MAX, false)，让 Move 层避免使用无效 handle。
            return Ok(smallvec![Value::u64(u64::MAX), Value::bool(false)]);
        },
    };

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    // 用当前已生成点数量作为本交易临时范围内唯一且确定的 ID，
    // 再把 Ristretto 点存入向量并用该 ID 作为索引。
    let id = point_data.safe_add_point(point)?;

    Ok(smallvec![Value::u64(id), Value::bool(true)])
}

pub(crate) fn native_point_clone(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(ty_args.len(), 0);
    assert_eq!(args.len(), 1);

    // 参数顺序：弹出裸 u64 handle。handle 无效返回 Move internal abort。
    context.charge(RISTRETTO255_POINT_CLONE * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();
    let handle = pop_as_ristretto_handle(&mut args)?;
    let point = point_data.get_point(&handle)?;
    let clone = *point;
    let result_handle = point_data.safe_add_point(clone)?;

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_point_compress(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 参数顺序：弹出 `&RistrettoPoint` 结构引用，读取其中 handle 后压缩对应 native 点。
    context.charge(RISTRETTO255_POINT_COMPRESS * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let point_data = point_context.point_data.borrow();
    let handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let point = point_data.get_point(&handle)?;
    Ok(smallvec![Value::vector_u8(point.compress().to_bytes())])
}

pub(crate) fn native_point_mul(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 3);

    // Move 实参顺序为 (point, scalar, in_place)；弹栈顺序相反。
    // 标量解析失败表示 Move 层未满足规范编码前置条件。
    context.charge(RISTRETTO255_POINT_MUL * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let in_place = safely_pop_arg!(args, bool);
    let scalar = pop_scalar_from_bytes(&mut args)?;
    let point_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;

    // 计算 result = scalar * point；in_place 为 true 时覆盖原点，否则分配新点。
    let result_handle = match in_place {
        false => {
            let point = point_data.get_point(&point_handle)?.mul(scalar);
            point_data.safe_add_point(point)?
        },
        true => {
            point_data.get_point_mut(&point_handle)?.mul_assign(scalar);
            point_handle.0
        },
    };

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_point_equals(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 2);

    // Move 实参顺序为 (a, b)；弹栈顺序相反，先取 b 的 handle 再取 a。
    context.charge(RISTRETTO255_POINT_EQUALS * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let point_data = point_context.point_data.borrow_mut();

    let b_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let a_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let a = point_data.get_point(&a_handle)?;
    let b = point_data.get_point(&b_handle)?;
    // 检查 a == b；无效 handle 返回 Move internal abort。
    Ok(smallvec![Value::bool(a.eq(b))])
}

pub(crate) fn native_point_neg(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 2);

    // Move 实参顺序为 (point, in_place)；弹栈顺序相反。
    context.charge(RISTRETTO255_POINT_NEG * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let in_place = safely_pop_arg!(args, bool);
    let point_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;

    // 计算 result = -point；in_place 为 true 时覆盖原点，否则分配新点。
    let result_handle = match in_place {
        false => {
            let point = point_data.get_point(&point_handle)?.neg();
            point_data.safe_add_point(point)?
        },
        true => {
            let neg = point_data.get_point_mut(&point_handle)?.neg();
            point_data.set_point(&point_handle, neg);
            point_handle.0
        },
    };

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_point_add(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 3);

    // Move 实参顺序为 (a, b, in_place)；弹栈顺序相反，先取 in_place、b、a。
    context.charge(RISTRETTO255_POINT_ADD * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let in_place = safely_pop_arg!(args, bool);
    let b_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let a_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;

    // 计算 result = a + b；in_place 为 true 时把结果写回 a。
    let result_handle = match in_place {
        false => {
            let a = point_data.get_point(&a_handle)?;
            let b = point_data.get_point(&b_handle)?;
            let point = a.add(b);
            point_data.safe_add_point(point)?
        },
        true => {
            // 注意：调用 Move 的 add_assign 时，Move 线性类型保证不会同时拿到
            // `&mut a` 和 `&a = &b`；native 自身的不变式保证不会构造两个不同
            // Move `RistrettoPoint` 却指向同一个 handle。
            debug_assert!(a_handle != b_handle);
            let (a, b) = point_data.get_two_muts(&a_handle, &b_handle)?;

            a.add_assign(&*b);
            a_handle.0
        },
    };

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_point_sub(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 3);

    // Move 实参顺序为 (a, b, in_place)；弹栈顺序相反，先取 in_place、b、a。
    context.charge(RISTRETTO255_POINT_SUB * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let in_place = safely_pop_arg!(args, bool);
    let b_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;
    let a_handle = get_point_handle(&safely_pop_arg!(args, StructRef))?;

    // 计算 result = a - b；in_place 为 true 时把结果写回 a。
    let result_handle = match in_place {
        false => {
            let a = point_data.get_point(&a_handle)?;
            let b = point_data.get_point(&b_handle)?;
            let point = a.sub(b);
            point_data.safe_add_point(point)?
        },
        true => {
            // 注意：调用 Move 的 sub_assign 时，Move 线性类型保证 a 和 b 不是同一个
            // RistrettoPoint 引用；native 自身的不变式保证不同 Move 点不会共享 handle。
            debug_assert!(a_handle != b_handle);
            let (a, b) = point_data.get_two_muts(&a_handle, &b_handle)?;

            a.sub_assign(&*b);
            a_handle.0
        },
    };

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_basepoint_mul(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 参数顺序：弹出一个规范标量字节串，返回 scalar * BASEPOINT 的新点 handle。
    context.charge(RISTRETTO255_BASEPOINT_MUL * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let a = pop_scalar_from_bytes(&mut args)?;

    let basepoint = RISTRETTO_BASEPOINT_TABLE;
    let result = basepoint.mul(&a);
    let result_handle = point_data.safe_add_point(result)?;

    Ok(smallvec![Value::u64(result_handle)])
}

#[allow(non_snake_case)]
pub(crate) fn native_basepoint_double_mul(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 3);

    // Move 实参顺序为 (a, A_handle, b)；弹栈顺序相反，计算 a * A + b * BASEPOINT。
    context.charge(RISTRETTO255_BASEPOINT_DOUBLE_MUL * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let b = pop_scalar_from_bytes(&mut args)?;
    let A_handle = pop_ristretto_handle(&mut args)?;
    let a = pop_scalar_from_bytes(&mut args)?;

    // 计算 result = a * A + b * BASEPOINT，并返回新分配的 `RistrettoPointHandle`。
    let A_ref = point_data.get_point(&A_handle)?;
    let result = RistrettoPoint::vartime_double_scalar_mul_basepoint(&a, A_ref, &b);
    let result_handle = point_data.safe_add_point(result)?;

    Ok(smallvec![Value::u64(result_handle)])
}

// 注意：这个 native 名称本应更明确地带上 *_sha2_512_*。
pub(crate) fn native_new_point_from_sha512(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    let bytes = safely_pop_arg!(args, Vec<u8>);

    // 先按输入消息长度收取 SHA-512 per-byte gas，再 hash-to-Ristretto 并分配新点。
    context.charge(
        RISTRETTO255_POINT_FROM_64_UNIFORM_BYTES * NumArgs::one()
            + RISTRETTO255_SHA512_PER_HASH * NumArgs::one()
            + RISTRETTO255_SHA512_PER_BYTE * NumBytes::new(bytes.len() as u64),
    )?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();
    let point = RistrettoPoint::hash_from_bytes::<Sha512>(&bytes);
    let result_handle = point_data.safe_add_point(point)?;

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_new_point_from_64_uniform_bytes(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(ty_args.len(), 0);
    safely_assert_eq!(args.len(), 1);

    // 参数必须是 64 字节均匀字节串；长度错误表示 Move 包装层违反 native 前置条件。
    context.charge(RISTRETTO255_POINT_FROM_64_UNIFORM_BYTES * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let slice = pop_64_byte_slice(&mut args)?;

    let point = RistrettoPoint::from_uniform_bytes(&slice);
    let result_handle = point_data.safe_add_point(point)?;

    Ok(smallvec![Value::u64(result_handle)])
}

pub(crate) fn native_double_scalar_mul(
    context: &mut SafeNativeContext,
    mut _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    assert_eq!(args.len(), 4);

    // Move 实参顺序为 (handle1, handle2, scalar1, scalar2)；弹栈顺序相反。
    context.charge(RISTRETTO255_POINT_DOUBLE_MUL * NumArgs::one())?;

    let point_context = context.extensions().get::<NativeRistrettoPointContext>();
    let mut point_data = point_context.point_data.borrow_mut();

    let scalar2 = pop_scalar_from_bytes(&mut args)?;
    let scalar1 = pop_scalar_from_bytes(&mut args)?;
    let handle2 = pop_as_ristretto_handle(&mut args)?;
    let handle1 = pop_as_ristretto_handle(&mut args)?;

    let points = vec![
        point_data.get_point(&handle1)?,
        point_data.get_point(&handle2)?,
    ];

    let scalars = [scalar1, scalar2];

    let result = RistrettoPoint::vartime_multiscalar_mul(scalars.iter(), points);

    let result_handle = point_data.safe_add_point(result)?;

    Ok(smallvec![Value::u64(result_handle)])
}

/// 这个实现对旧版 `native_multi_scalar_mul` 做了两点升级：
/// 1. 使用 `SafeNativeContext::charge` 的 safe native，避免 DoS 风险。
/// 2. gas 计算不再使用浮点数。
///
/// 前置条件：标量和点的数量都大于 0，且二者长度相同；这些由 Move 包装函数保证。
/// 违反这些前置条件属于 Move/native 边界不变式问题，长度相关 gas 模型不能在这里静默修正。
pub(crate) fn safe_native_multi_scalar_mul_no_floating_point(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    safely_assert_eq!(args.len(), 2);

    // Move 实参顺序为 (points, scalars)；弹栈顺序相反，先取 scalars 再取 points。
    let scalars_ref = safely_pop_arg!(args, VectorRef);
    let points_ref = safely_pop_arg!(args, VectorRef);

    // 调用方保证的不变式：num > 0 且标量数量等于点数量。
    let num = scalars_ref.len()?.value_as::<u64>()? as usize;

    // 不变式：log2_floor(num + 1) > 0。因为调用方保证 num >= 1，所以 num + 1 >= 2，
    // 推出 log2_floor(num + 1) >= 1，后续不会除以零。
    let log2_val = log2_floor(num + 1).ok_or_else(|| {
        SafeNativeError::abort_with_message(E_MSM_LOG2_FAILED, "MSM log2 computation failed")
    })?;
    context.charge(
        RISTRETTO255_POINT_PARSE_ARG * NumArgs::new(num as u64)
            + RISTRETTO255_SCALAR_PARSE_ARG * NumArgs::new(num as u64)
            + RISTRETTO255_POINT_MUL * NumArgs::new((num / log2_val) as u64),
    )?;

    // 解析标量：每个 Move `Scalar` 都必须是规范 32 字节编码。
    let mut scalars = Vec::with_capacity(num);
    for i in 0..num {
        let move_scalar = scalars_ref.borrow_elem(i)?;
        let scalar = scalar_from_struct(move_scalar)?;

        scalars.push(scalar);
    }

    let result = {
        let point_data = context
            .extensions()
            .get::<NativeRistrettoPointContext>()
            .point_data
            .borrow();

        // 解析点 handle：无效 handle 返回 Move internal abort。
        let mut points = Vec::with_capacity(num);
        for i in 0..num {
            let move_point = points_ref.borrow_elem(i)?;
            let point_handle = get_point_handle_from_struct(move_point)?;

            points.push(point_data.get_point(&point_handle)?);
        }

        // 注意：curve25519 中 size-n MSM 使用的变时算法大致为：
        //  1. n <= 190 时使用 Strauss，见 https://www.jstor.org/stable/2310929
        //  2. n > 190 时使用 Pippenger，大致需要 O(n / log_2 n) 次标量乘
        // 为了简单，gas 模型按 O(n / log_2 n) 估算复杂度。
        RistrettoPoint::vartime_multiscalar_mul(scalars.iter(), points)
    };

    let mut point_data_mut = context
        .extensions()
        .get::<NativeRistrettoPointContext>()
        .point_data
        .borrow_mut();

    let result_handle = point_data_mut.safe_add_point(result)?;

    Ok(smallvec![Value::u64(result_handle)])
}

// =========================================================================================
// 辅助函数

pub fn get_point_handle(move_point: &StructRef) -> SafeNativeResult<RistrettoPointHandle> {
    let field_ref = move_point
        .borrow_field(HANDLE_FIELD_INDEX)?
        .value_as::<Reference>()?;

    let handle = field_ref.read_ref()?.value_as::<u64>()?;

    Ok(RistrettoPointHandle(handle))
}

/// 从 Move `RistrettoPoint` 结构体取出 `RistrettoPointHandle`。
pub fn get_point_handle_from_struct(move_point: Value) -> SafeNativeResult<RistrettoPointHandle> {
    let move_struct = move_point.value_as::<StructRef>()?;

    get_point_handle(&move_struct)
}

/// 从 native 参数栈弹出 `RistrettoPointHandle`。
///
/// 用于 Move 实参是包装 u64 handle 的 `&RistrettoPoint` 结构体引用的场景。
fn pop_ristretto_handle(args: &mut VecDeque<Value>) -> SafeNativeResult<RistrettoPointHandle> {
    get_point_handle(&safely_pop_arg!(args, StructRef))
}

/// 从 native 参数栈弹出 `RistrettoPointHandle`。
///
/// 用于 Move 实参已经是裸 u64 handle 的场景。
/// TODO：重命名此函数和上面的函数，让二者差异更清楚。
fn pop_as_ristretto_handle(args: &mut VecDeque<Value>) -> SafeNativeResult<RistrettoPointHandle> {
    let handle = safely_pop_arg!(args, u64);

    Ok(RistrettoPointHandle(handle))
}

/// 检查输入是否恰好为 `COMPRESSED_POINT_NUM_BYTES` 字节；是则返回 `Some(CompressedRistretto)`。
///
/// 此处只检查长度，不做 Ristretto 合法性/小子群检查；真正的点合法性由 `decompress()` 完成。
fn compressed_point_from_bytes(bytes: Vec<u8>) -> Option<CompressedRistretto> {
    match <[u8; COMPRESSED_POINT_NUM_BYTES]>::try_from(bytes) {
        Ok(slice) => Some(CompressedRistretto(slice)),
        Err(_) => None,
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_extension_update() {
        let mut ctx = NativeRistrettoPointContext::new();
        ctx.point_data
            .borrow_mut()
            .points
            .push(RistrettoPoint::identity());
        ctx.start(&[0; 32], &[], 0);

        let NativeRistrettoPointContext { point_data } = ctx;
        assert!(point_data.into_inner().points.is_empty());
    }
}
