// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

use crate::string_utils::native_format_debug;
use aptos_native_interface::{
    safely_pop_arg, RawSafeNative, SafeNativeBuilder, SafeNativeContext, SafeNativeError,
    SafeNativeResult,
};
use move_vm_runtime::native_functions::NativeFunction;
#[allow(unused_imports)]
use move_vm_types::{
    loaded_data::runtime_types::Type,
    natives::function::NativeResult,
    values::{Reference, Struct, Value},
};
use smallvec::{smallvec, SmallVec};
use std::collections::VecDeque;

/***************************************************************************************************
 * native fun print
 *
 *   debug::native_print 只在 testing feature 打开时实际输出；关闭时保持链上可重放，
 *   不读取参数也不产生 stdout 副作用。本 native 不显式扣 gas。
 *
 *   参数弹栈：Move 侧传入一个 String 结构体值，testing 模式下从 VecDeque 尾部弹出，
 *   再取其第 0 个字段的 bytes 按 UTF-8 打印。结构不符合预期属于 VM invariant
 *   violation，而不是 Move abort。
 *
 **************************************************************************************************/
#[inline]
fn native_print(
    _context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.len() == 1);

    let should_print = cfg!(feature = "testing");

    if should_print {
        let val = safely_pop_arg!(args, Struct);
        let bytes = val.unpack()?.next().unwrap();

        println!(
            "[debug] {}",
            std::str::from_utf8(&bytes.value_as::<Vec<u8>>()?).unwrap()
        );
    }

    Ok(smallvec![])
}

/***************************************************************************************************
 * native fun print_stack_trace
 *
 *   返回当前 VM stack trace 的 Move String。只有 testing feature 打开时才向 context
 *   请求堆栈内容；否则返回空字符串。本 native 不显式扣 gas，也没有 Move abort 分支。
 *
 **************************************************************************************************/
#[inline]
fn native_stack_trace(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.is_empty());

    let mut s = String::new();

    let should_print = cfg!(feature = "testing");

    if should_print {
        context.print_stack_trace(&mut s)?;
    }

    let move_str = Value::struct_(Struct::pack(vec![Value::vector_u8(s.into_bytes())]));
    Ok(smallvec![move_str])
}

#[inline]
fn native_old_debug_print(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    mut args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    let should_print = cfg!(feature = "testing");

    if should_print {
        // 旧 framework 入口保留 &T 参数形态：testing 模式下从尾部弹出引用并 read_ref。
        // 引用读取失败表示 VM 内部不变量被破坏；格式化失败也按 string_utils 的规则返回。
        let x = safely_pop_arg!(args, Reference);
        let val = x.read_ref().map_err(SafeNativeError::InvariantViolation)?;

        println!(
            "[debug] {}",
            native_format_debug(context, &ty_args[0], val)?
        );
    }
    Ok(smallvec![])
}

#[inline]
fn native_old_print_stacktrace(
    context: &mut SafeNativeContext,
    ty_args: &[Type],
    args: VecDeque<Value>,
) -> SafeNativeResult<SmallVec<[Value; 1]>> {
    debug_assert!(ty_args.is_empty());
    debug_assert!(args.is_empty());

    let should_print = cfg!(feature = "testing");

    if should_print {
        // 旧入口直接打印 stack trace 到 stdout；没有返回 Move String。
        let mut s = String::new();
        context.print_stack_trace(&mut s)?;
        println!("{}", s);
    }
    Ok(smallvec![])
}

/***************************************************************************************************
 * module
 **************************************************************************************************/
pub fn make_all(
    builder: &SafeNativeBuilder,
) -> impl Iterator<Item = (String, NativeFunction)> + '_ {
    let natives = [
        ("native_print", native_print as RawSafeNative),
        ("native_stack_trace", native_stack_trace),
        // 为保持链上可重放和旧 framework 兼容性，仍注册这些旧版 debug natives。
        ("print", native_old_debug_print),
        ("print_stack_trace", native_old_print_stacktrace),
    ];

    builder.make_named_natives(natives)
}
