// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! Aptos framework native function 注册入口。
//!
//! 所有 native 都通过 `SafeNativeBuilder` 包装成 `SafeNativeResult<SmallVec<[Value; 1]>>`：
//! 参数由各 native 从 `VecDeque<Value>` 尾部按 Move 调用参数的逆序弹出，gas 由
//! `SafeNativeContext::charge` 在反序列化、读取和计算前后分段扣除。正常返回值放入
//! `SmallVec`；Move 级失败用 `SafeNativeError::abort`/`abort_with_message`；VM 扩展
//! 不变量破坏用 `InvariantViolation`；需要 VM 继续执行动态调用时返回
//! `SafeNativeError::FunctionDispatch`。

#![forbid(unsafe_code)]

pub mod account;

pub mod account_abstraction;
pub mod aggregator_natives;
pub mod code;
pub mod consensus_config;
pub mod create_signer;
pub mod cryptography;
pub mod debug;
pub mod dispatchable_fungible_asset;
pub mod event;
pub mod function_info;
pub mod hash;
pub mod object;
pub mod object_code_deployment;
pub mod permissioned_signer;
pub mod randomness;
pub mod state_storage;
pub mod string_utils;
pub mod transaction_context;
pub mod type_info;
pub mod util;

use crate::cryptography::multi_ed25519;
use aggregator_natives::{aggregator, aggregator_factory, aggregator_v2};
use aptos_native_interface::{RawSafeNative, SafeNativeBuilder};
use cryptography::ed25519;
use flate2::read::GzDecoder;
use move_core_types::account_address::AccountAddress;
use move_vm_runtime::native_functions::{make_table_from_iter, NativeFunctionTable};
use std::io::Read;

pub mod status {
    // 解析 struct type tag 失败。
    pub const NFE_EXPECTED_STRUCT_TYPE_TAG: u64 = 0x1;
    // address 字节解析失败，通常是长度不正确。
    pub const NFE_UNABLE_TO_PARSE_ADDRESS: u64 = 0x2;
}

/// 构造 Aptos framework 下所有 Move native 的注册表。
///
/// `framework_addr` 决定 native 绑定到哪个 framework 地址；`inject_create_signer_for_gov_sim`
/// 只在治理模拟场景额外暴露 signer 创建 native，不改变普通执行路径。
pub fn all_natives(
    framework_addr: AccountAddress,
    builder: &SafeNativeBuilder,
    inject_create_signer_for_gov_sim: bool,
) -> NativeFunctionTable {
    let mut natives = vec![];

    macro_rules! add_natives_from_module {
        ($module_name:expr, $natives:expr) => {
            natives.extend(
                $natives.map(|(func_name, func)| ($module_name.to_string(), func_name, func)),
            );
        };
    }

    add_natives_from_module!("account", account::make_all(builder));
    add_natives_from_module!("create_signer", create_signer::make_all(builder));
    add_natives_from_module!("ed25519", ed25519::make_all(builder));
    add_natives_from_module!("crypto_algebra", cryptography::algebra::make_all(builder));
    add_natives_from_module!("genesis", create_signer::make_all(builder));
    add_natives_from_module!("multi_ed25519", multi_ed25519::make_all(builder));
    add_natives_from_module!("bls12381", cryptography::bls12381::make_all(builder));
    add_natives_from_module!("secp256k1", cryptography::secp256k1::make_all(builder));
    add_natives_from_module!("aptos_hash", hash::make_all(builder));
    add_natives_from_module!(
        "ristretto255",
        cryptography::ristretto255::make_all(builder)
    );
    add_natives_from_module!("type_info", type_info::make_all(builder));
    add_natives_from_module!("util", util::make_all(builder));
    add_natives_from_module!("from_bcs", util::make_all(builder));
    add_natives_from_module!("randomness", randomness::make_all(builder));
    add_natives_from_module!(
        "ristretto255_bulletproofs",
        cryptography::bulletproofs::make_all(builder)
    );
    add_natives_from_module!(
        "confidential_range_proofs",
        cryptography::bulletproofs::make_batch_verify_native(builder)
    );
    add_natives_from_module!(
        "transaction_context",
        transaction_context::make_all(builder)
    );
    add_natives_from_module!("code", code::make_all(builder));
    add_natives_from_module!("event", event::make_all(builder));
    add_natives_from_module!("state_storage", state_storage::make_all(builder));
    add_natives_from_module!("aggregator", aggregator::make_all(builder));
    add_natives_from_module!("aggregator_factory", aggregator_factory::make_all(builder));
    add_natives_from_module!("aggregator_v2", aggregator_v2::make_all(builder));
    add_natives_from_module!("object", object::make_all(builder));
    add_natives_from_module!("debug", debug::make_all(builder));
    add_natives_from_module!("string_utils", string_utils::make_all(builder));
    add_natives_from_module!("consensus_config", consensus_config::make_all(builder));
    add_natives_from_module!("function_info", function_info::make_all(builder));
    add_natives_from_module!(
        "dispatchable_fungible_asset",
        dispatchable_fungible_asset::make_all(builder)
    );
    add_natives_from_module!(
        "permissioned_signer",
        permissioned_signer::make_all(builder)
    );
    add_natives_from_module!(
        "account_abstraction",
        account_abstraction::make_all(builder)
    );

    if inject_create_signer_for_gov_sim {
        add_natives_from_module!(
            "aptos_governance",
            builder.make_named_natives([(
                "create_signer",
                create_signer::native_create_signer as RawSafeNative
            )])
        );
    }

    make_table_from_iter(framework_addr, natives)
}

pub fn unzip_metadata(data: &[u8]) -> anyhow::Result<Vec<u8>> {
    let mut d = GzDecoder::new(data);
    let mut res = vec![];
    d.read_to_end(&mut res)?;
    Ok(res)
}

pub fn unzip_metadata_str(data: &[u8]) -> anyhow::Result<String> {
    let r = unzip_metadata(data)?;
    let s = String::from_utf8(r)?;
    Ok(s)
}
