// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use crate::transaction_context::NativeTransactionContext;
use aptos_gas_schedule::gas_params::natives::aptos_framework::*;
use aptos_native_interface::{
    RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError, SafeNativeResult,
};
use move_core_types::{
    gas_algebra::NumBytes,
    language_storage::{StructTag, TypeTag},
};
use move_vm_runtime::native_functions::NativeFunction;
use move_vm_types::{
    loaded_data::runtime_types::Type,
    values::{Struct, Value},
};
use smallvec::{smallvec, SmallVec};
use std::{collections::VecDeque, fmt::Write};

fn type_of_internal(struct_tag: &StructTag) -> Result<SmallVec<[Value; 1]>, std::fmt::Error> {
    let mut name = struct_tag.name.to_string();
    if let Some(first_ty) = struct_tag.type_args.first() {
        write!(name, "<")?;
        write!(name, "{}", first_ty.to_canonical_string())?;
        for ty in struct_tag.type_args.iter().skip(1) {
            write!(name, ", {}", ty.to_canonical_string())?;
        }
        write!(name, ">")?;
    }

    let struct_value = Struct::pack(vec![
        Value::address(struct_tag.address),
        Value::vector_u8(struct_tag.module.as_bytes().to_vec()),
        Value::vector_u8(name.as_bytes().to_vec()),
    ]);
    Ok(smallvec![Value::struct_(struct_value)])
}

/***************************************************************************************************
 * native fun type_of
 *
 *   返回结构体类型的 module address、module name 与 struct name。
 *
 *   本 native 没有 Move 实参，只从 ty_args[0] 取得 TypeTag。若 ty_args[0] 不是 struct，
 *   返回 Move abort；type layout/tag 转换失败则按 VM 错误传播。
 *
 *   gas 计费：base_cost + unit_cost * type_size。base 在生成 TypeTag 前扣除；按字符串
 *   长度的 per-byte 费用在得到 canonical string 后扣除。
 *
 **************************************************************************************************/
fn native_type_of(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.len() == 1);
    debug_assert!(arguments.is_empty());

    context.charge(TYPE_INFO_TYPE_OF_BASE)?;

    let type_tag = context.type_to_type_tag(&ty_args[0])?;

    if context.eval_gas(TYPE_INFO_TYPE_OF_PER_BYTE_IN_STR) > 0.into() {
        let type_tag_str = type_tag.to_canonical_string();
        // 理想情况下应在上面的 `type_to_type_tag()` 和 `type_tag.to_string()` 前扣费；
        // 目前另有上限约束，避免该 native 在扣费前执行过多工作。
        context
            .charge(TYPE_INFO_TYPE_OF_PER_BYTE_IN_STR * NumBytes::new(type_tag_str.len() as u64))?;
    }

    if let TypeTag::Struct(struct_tag) = type_tag {
        Ok(type_of_internal(&struct_tag).expect("type_of should never fail."))
    } else {
        Err(SafeNativeError::abort_with_message(
            super::status::NFE_EXPECTED_STRUCT_TYPE_TAG,
            format!(
                "Expected a struct type, found: {}",
                type_tag.to_short_string()
            ),
        ))
    }
}

/***************************************************************************************************
 * native fun type_name
 *
 *   返回 ty_args[0] 的 canonical TypeTag 字符串。
 *
 *   本 native 没有 Move 实参；TypeTag 转换错误按 VM 错误传播，不映射成 Move abort。
 *
 *   gas 计费：base_cost + unit_cost * type_size。base 在转换前扣除；per-byte 在得到
 *   canonical string 后按字符串长度扣除。
 *
 **************************************************************************************************/
fn native_type_name(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.len() == 1);
    debug_assert!(arguments.is_empty());

    context.charge(TYPE_INFO_TYPE_NAME_BASE)?;

    let type_tag = context.type_to_type_tag(&ty_args[0])?;
    let type_name = type_tag.to_canonical_string();

    // TODO: 理想情况下应在上面的 `type_to_type_tag()` 和 `type_tag.to_string()` 前扣费。
    context.charge(TYPE_INFO_TYPE_NAME_PER_BYTE_IN_STR * NumBytes::new(type_name.len() as u64))?;

    Ok(smallvec![Value::struct_(Struct::pack(vec![
        Value::vector_u8(type_name.as_bytes().to_vec())
    ]))])
}

/***************************************************************************************************
 * native fun chain_id
 *
 *   从 NativeTransactionContext 返回 chain ID。
 *
 *   本 native 没有 Move 实参，也没有 Move abort 分支。
 *
 *   gas 计费：base_cost，在读取 context 前扣除。
 *
 **************************************************************************************************/
fn native_chain_id(
    context: &mut SafeNativeContext,
    _ty_args: &[Type],
    arguments: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(_ty_args.is_empty());
    debug_assert!(arguments.is_empty());

    context.charge(TYPE_INFO_CHAIN_ID_BASE)?;

    let chain_id = context
        .extensions()
        .get::<NativeTransactionContext>()
        .chain_id();

    Ok(smallvec![Value::u8(chain_id)])
}

/***************************************************************************************************
 * module
 *
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        ("type_of", native_type_of as RawSafeNative),
        ("type_name", native_type_name),
        ("chain_id_internal", native_chain_id),
    ];

    builder.make_named_natives(natives)
}

#[cfg(test)]
mod tests {
    use super::*;
    use move_core_types::{account_address::AccountAddress, identifier::Identifier};
    use move_vm_types::values::VMValueCast;

    #[test]
    fn test_type_of_internal() {
        let dummy_st = StructTag {
            address: AccountAddress::random(),
            module: Identifier::new("DummyModule").unwrap(),
            name: Identifier::new("DummyStruct").unwrap(),
            type_args: vec![TypeTag::Vector(Box::new(TypeTag::U8))],
        };

        let dummy_as_strings = dummy_st.to_canonical_string();
        let mut dummy_as_strings = dummy_as_strings.split("::");
        let dummy_as_type_of = type_of_internal(&dummy_st).unwrap().pop().unwrap();
        let dummy_as_type_of: Struct = dummy_as_type_of.cast().unwrap();
        let mut dummy_as_type_of = dummy_as_type_of.unpack().unwrap();

        let account_addr =
            AccountAddress::from_hex_literal(dummy_as_strings.next().unwrap()).unwrap();
        assert!(Value::address(account_addr)
            .equals(&dummy_as_type_of.next().unwrap())
            .unwrap());
        let module = dummy_as_strings.next().unwrap().as_bytes().to_owned();
        assert!(Value::vector_u8(module)
            .equals(&dummy_as_type_of.next().unwrap())
            .unwrap());
        let name = dummy_as_strings.next().unwrap().as_bytes().to_owned();
        assert!(Value::vector_u8(name)
            .equals(&dummy_as_type_of.next().unwrap())
            .unwrap());
    }
}
