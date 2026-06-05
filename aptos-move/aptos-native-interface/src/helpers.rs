// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

/// `SafeNativeResult<T>` 版本的 `pop_arg!`。
///
/// native 参数不足时返回 `SafeNativeError::InvariantViolation(UNKNOWN_INVARIANT_VIOLATION_ERROR)`，
/// 因为这表示 native 签名与 VM 传参不一致，而不是用户 Move abort。
#[macro_export]
macro_rules! safely_pop_arg {
    ($args:ident, $t:ty) => {{
        use $crate::reexports::move_vm_types::natives::function::{PartialVMError, StatusCode};
        match $args.pop_back() {
            Some(val) => match val.value_as::<$t>() {
                Ok(v) => v,
                Err(e) => return Err($crate::SafeNativeError::InvariantViolation(e)),
            },
            None => {
                return Err($crate::SafeNativeError::InvariantViolation(
                    PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR),
                ))
            },
        }
    }};
    ($args:ident) => {{
        use $crate::reexports::move_vm_types::natives::function::{PartialVMError, StatusCode};
        match $args.pop_back() {
            Some(val) => val,
            None => {
                return Err($crate::SafeNativeError::InvariantViolation(
                    PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR),
                ))
            },
        }
    }};
}

/// 从 struct 的指定字段读取特定类型的值。
///
/// 字段越界或类型不匹配会返回 `SafeNativeError::InvariantViolation`，避免通过隐式 `Into`
/// 把 VM 内部错误误分类。
#[macro_export]
macro_rules! safely_get_struct_field_as {
    ($value:expr, $idx:expr, $t:ty) => {{
        // 注意：这里显式映射为 safe error，避免走 `Into` 的隐式转换。
        $value
            .borrow_field($idx)
            .map_err($crate::SafeNativeError::InvariantViolation)?
            .value_as::<Reference>()
            .map_err($crate::SafeNativeError::InvariantViolation)?
            .read_ref()
            .map_err($crate::SafeNativeError::InvariantViolation)?
            .value_as::<$t>()
            .map_err($crate::SafeNativeError::InvariantViolation)?
    }};
}

/// `SafeNativeResult<T>` 版本的 `assert_eq!`。
///
/// 条件不成立时不 panic，而是返回 `SafeNativeError::InvariantViolation`。
#[macro_export]
macro_rules! safely_assert_eq {
    ($left:expr, $right:expr $(,)?) => {{
        use $crate::reexports::move_vm_types::natives::function::{PartialVMError, StatusCode};
        match (&$left, &$right) {
            (left_val, right_val) => {
                if !(*left_val == *right_val) {
                    return Err($crate::SafeNativeError::InvariantViolation(
                        PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR),
                    ));
                }
            },
        }
    }};
}

/// `SafeNativeResult<T>` 版本的 `pop_vec_arg`。
///
/// 这里与上面的参数弹出逻辑有重复，但保持宏展开点的错误分类一致。
#[macro_export]
macro_rules! safely_pop_vec_arg {
    ($arguments:ident, $t:ty) => {{
        // 这里复制 `pop_arg!` 的逻辑，以便把错误显式映射为 `SafeNativeError`。
        use $crate::reexports::move_vm_types::natives::function::{PartialVMError, StatusCode};
        let value_vec = match $arguments.pop_back().map(|v| v.value_as::<Vec<Value>>()) {
            None => {
                return Err($crate::SafeNativeError::InvariantViolation(
                    PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
                ))
            }
            Some(Err(e)) => return Err($crate::SafeNativeError::InvariantViolation(e)),
            Some(Ok(v)) => v,
        };

        // 逐个弹出 `Value` 并转换为目标 `$t`，任一转换失败都视为 native invariant violation。
        let mut vec_vec = vec![];
        for value in value_vec {
            let vec = match value.value_as::<$t>() {
                Err(e) => return Err($crate::SafeNativeError::InvariantViolation(e)),
                Ok(v) => v,
            };
            vec_vec.push(vec);
        }

        vec_vec
    }};
}
