// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// Copyright (c) The Diem Core Contributors
// Copyright (c) The Move Contributors
// SPDX-License-Identifier: Apache-2.0

//! Move stdlib native 注册入口。
//!
//! stdlib native 通过 `SafeNativeBuilder` 注册到 `move_std_addr`。这里显式关闭
//! incremental gas charging，让各 native 自己按输入长度、layout 构造、序列化或
//! VM value 操作扣 gas。正常返回仍使用 `SmallVec<[Value; 1]>`；Move 级输入失败
//! 走 abort，VM value/layout 不变量破坏走 `InvariantViolation`。

pub mod bcs;
pub mod cmp;
pub mod hash;
pub mod mem;
pub mod reflect;
pub mod result;
pub mod signer;
pub mod string;
#[cfg(feature = "testing")]
pub mod unit_test;
pub mod vector;

use aptos_native_interface::SafeNativeBuilder;
use move_core_types::account_address::AccountAddress;
use move_vm_runtime::native_functions::{make_table_from_iter, NativeFunctionTable};

pub fn all_natives(
    move_std_addr: AccountAddress,
    builder: &mut SafeNativeBuilder,
) -> NativeFunctionTable {
    let mut natives = vec![];

    macro_rules! add_natives {
        ($module_name:expr, $natives:expr) => {
            natives.extend(
                $natives.map(|(func_name, func)| ($module_name.to_string(), func_name, func)),
            );
        };
    }

    builder.with_incremental_gas_charging(false, |builder| {
        add_natives!("bcs", bcs::make_all(builder));
        add_natives!("cmp", cmp::make_all(builder));
        add_natives!("hash", hash::make_all(builder));
        add_natives!("mem", mem::make_all(builder));
        add_natives!("reflect", reflect::make_all(builder));
        add_natives!("signer", signer::make_all(builder));
        add_natives!("string", string::make_all(builder));
        add_natives!("vector", vector::make_all(builder));
        #[cfg(feature = "testing")]
        {
            add_natives!("unit_test", unit_test::make_all(builder));
        }
    });

    make_table_from_iter(move_std_addr, natives)
}
