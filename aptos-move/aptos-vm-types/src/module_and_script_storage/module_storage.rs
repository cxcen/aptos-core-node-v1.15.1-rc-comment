// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::state_store::state_value::StateValueMetadata;
use move_binary_format::errors::PartialVMResult;
use move_core_types::{account_address::AccountAddress, identifier::IdentStr};
use move_vm_runtime::ModuleStorage;

/// Aptos 链上执行使用的 module storage trait。
///
/// 该 trait 扩展 Move VM 的 `ModuleStorage`，额外暴露 module state value metadata。metadata
/// 用于 storage fee/deposit 和 module write set 转换；真正的 module bytes 读取、验证和缓存仍由
/// Move VM loader 的 `ModuleStorage` 负责。
pub trait AptosModuleStorage: ModuleStorage {
    /// 返回 module 对应的 state value metadata。
    ///
    /// storage 读取错误会返回 error；module 不存在时返回 `None`。
    ///
    /// 注意：该 API 不计量。调用方必须只在 module 已通过 loader/module storage 路径读取并计量后使用，
    /// 通常用于 output pricing 阶段补充 metadata。
    fn unmetered_get_module_state_value_metadata(
        &self,
        address: &AccountAddress,
        module_name: &IdentStr,
    ) -> PartialVMResult<Option<StateValueMetadata>>;
}
