// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

pub mod add;
pub mod div;
pub mod double;
pub mod inv;
pub mod mul;
pub mod neg;
pub mod scalar_mul;
pub mod sqr;
pub mod sub;

#[macro_export]
macro_rules! ark_binary_op_internal {
    ($context:expr, $args:ident, $ark_typ:ty, $ark_func:ident, $gas:expr) => {{
        // Move 实参顺序为 (handle_1, handle_2)；native 弹栈顺序相反。
        // handle 越界或 downcast 类型不匹配表示 native handle 表不变式被破坏。
        let handle_2 = aptos_native_interface::safely_pop_arg!($args, u64) as usize;
        let handle_1 = aptos_native_interface::safely_pop_arg!($args, u64) as usize;
        safe_borrow_element!($context, handle_1, $ark_typ, element_1_ptr, element_1);
        safe_borrow_element!($context, handle_2, $ark_typ, element_2_ptr, element_2);
        // 所有成功路径先按具体 arkworks 运算计费，再把结果写入 session-local algebra context。
        $context.charge($gas)?;
        let new_element = element_1.$ark_func(element_2);
        let new_handle = store_element!($context, new_element)?;
        Ok(smallvec![Value::u64(new_handle as u64)])
    }};
}

#[macro_export]
macro_rules! ark_unary_op_internal {
    ($context:expr, $args:ident, $ark_typ:ty, $ark_func:ident, $gas:expr) => {{
        // 单参数算术 native：弹出 handle，校验其 native 类型，计费后分配结果 handle。
        let handle = aptos_native_interface::safely_pop_arg!($args, u64) as usize;
        safe_borrow_element!($context, handle, $ark_typ, element_ptr, element);
        $context.charge($gas)?;
        let new_element = element.$ark_func();
        let new_handle = store_element!($context, new_element)?;
        Ok(smallvec![Value::u64(new_handle as u64)])
    }};
}
