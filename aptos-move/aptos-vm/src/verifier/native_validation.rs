// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_binary_format::{
    access::ModuleAccess,
    errors::{Location, PartialVMError, VMResult},
    CompiledModule,
};
use move_core_types::vm_status::StatusCode;

/// 校验只有系统地址可以发布新的非 entry native 函数。
///
/// 用户模块不能通过发布 native 函数绕过 VM 执行边界；该检查只拒绝非法模块，不安装 native。
pub(crate) fn validate_module_natives(modules: &[CompiledModule]) -> VMResult<()> {
    for module in modules {
        let module_address = module.self_addr();
        for native in module.function_defs().iter().filter(|def| def.is_native()) {
            if native.is_entry || !module_address.is_special() {
                return Err(
                    PartialVMError::new(StatusCode::USER_DEFINED_NATIVE_NOT_ALLOWED)
                        .with_message(
                            "Cannot publish native function to non-special address".to_string(),
                        )
                        .finish(Location::Module(module.self_id())),
                );
            }
        }
    }
    Ok(())
}
