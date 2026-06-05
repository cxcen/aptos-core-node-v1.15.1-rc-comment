// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::module_and_script_storage::module_storage::AptosModuleStorage;
use move_binary_format::file_format::CompiledScript;
use move_vm_runtime::Script;
use move_vm_types::code::ScriptCache;

/// Aptos 链上执行使用的 code storage trait。
///
/// 它同时具备 `AptosModuleStorage` 和 script cache 能力：modules 走 Move VM loader/module
/// storage 路径，scripts 以交易脚本 hash 为 key 缓存反序列化和验证结果。该 trait 只描述 VM
/// 执行期的 code 读取/cache 能力，不代表 storage 后端的提交格式。
pub trait AptosCodeStorage:
    AptosModuleStorage + ScriptCache<Key = [u8; 32], Deserialized = CompiledScript, Verified = Script>
{
}

impl<T> AptosCodeStorage for T where
    T: AptosModuleStorage
        + ScriptCache<Key = [u8; 32], Deserialized = CompiledScript, Verified = Script>
{
}
