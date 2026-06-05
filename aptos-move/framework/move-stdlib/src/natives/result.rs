// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Move `Result` 类型的 VM value helper。
//!
//! 这里不是 native 注册文件，而是供 reflection 等 native 打包/解包 `Result` variant。
//! variant tag 或字段不符合预期时返回 invariant violation，表示 VM 构造出的值不满足
//! Move 类型布局。

use move_vm_types::{
    natives::function::{PartialVMError, PartialVMResult},
    values::{Struct, StructRef, Value},
};

const OK_VARIANT: u16 = 0;
const ERR_VARIANT: u16 = 1;

pub fn ok_result(val: Value) -> Value {
    Value::struct_(Struct::pack_variant(OK_VARIANT, vec![val]))
}

pub fn err_result(err: Value) -> Value {
    Value::struct_(Struct::pack_variant(ERR_VARIANT, vec![err]))
}

pub fn is_ok_result_ref(value: Value) -> PartialVMResult<bool> {
    value
        .value_as::<StructRef>()?
        .test_variant(OK_VARIANT)?
        .value_as::<bool>()
}

pub fn unwrap_result(value: Value) -> PartialVMResult<Value> {
    let (tag, mut vals) = value.value_as::<Struct>()?.unpack_with_tag()?;
    let val = vals.next();
    match val {
        Some(x) if tag == OK_VARIANT => Ok(x),
        _ => Err(PartialVMError::new_invariant_violation(
            "invalid result value: expected Ok(_)",
        )),
    }
}

pub fn unwrap_err_result(value: Value) -> PartialVMResult<Value> {
    let (tag, mut vals) = value.value_as::<Struct>()?.unpack_with_tag()?;
    let val = vals.next();
    match val {
        Some(x) if tag == ERR_VARIANT => Ok(x),
        _ => Err(PartialVMError::new_invariant_violation(
            "invalid result value: expected Err(_)",
        )),
    }
}
