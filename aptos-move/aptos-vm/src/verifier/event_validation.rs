// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::{
    on_chain_config::Features,
    vm::module_metadata::{get_metadata_from_compiled_code, RuntimeModuleMetadataV1},
};
use move_binary_format::{
    access::ModuleAccess,
    binary_views::BinaryIndexedView,
    errors::{Location, PartialVMError, VMError, VMResult},
    file_format::{
        Bytecode, CompiledScript, FunctionHandle,
        SignatureToken::{Struct, StructInstantiation},
    },
    CompiledModule,
};
use move_core_types::{account_address::AccountAddress, vm_status::StatusCode};
use move_vm_runtime::{module_traversal::TraversalContext, ModuleStorage};
use std::collections::HashSet;

const EVENT_MODULE_NAME: &str = "event";
const EVENT_EMIT_FUNCTION_NAME: &str = "emit";

fn metadata_validation_err(msg: &str) -> Result<(), VMError> {
    Err(metadata_validation_error(msg))
}

fn metadata_validation_error(msg: &str) -> VMError {
    PartialVMError::new(StatusCode::EVENT_METADATA_VALIDATION_ERROR)
        .with_message(format!("metadata and code bundle mismatch: {}", msg))
        .finish(Location::Undefined)
}

/// 逐个模块校验 event metadata。
///
/// 校验会提取新模块的 event metadata，检查 `emit` 调用和 `#[event]` 标记是否匹配，并确认升级兼容：
/// 已存在的 event attribute 不能被移除。该 verifier 只拒绝非法模块发布，不提交模块。
pub(crate) fn validate_module_events(
    features: &Features,
    module_storage: &impl ModuleStorage,
    traversal_context: &TraversalContext,
    new_modules: &[CompiledModule],
) -> VMResult<()> {
    for new_module in new_modules {
        let mut new_event_structs = get_metadata_from_compiled_code(new_module).map_or_else(
            || Ok(HashSet::new()),
            |metadata| extract_event_metadata(&metadata),
        )?;

        // 检查所有 `emit` 调用的结构体都带有正确 event attribute。
        validate_emit_calls(&new_event_structs, new_module)?;

        // 不变量：这里无需为模块访问额外计 gas。本函数读取的是旧版本模块；若旧版本存在，
        // 在首次处理 publish request 时已经完成相关计费。
        if features.is_lazy_loading_enabled() {
            traversal_context
                .check_is_special_or_visited(new_module.address(), new_module.name())
                .map_err(|err| err.finish(Location::Undefined))?;
        }

        let old_module_metadata_if_exists = module_storage
            .unmetered_get_deserialized_module(new_module.address(), new_module.name())?
            .and_then(|module| {
                // TODO(loader_v2)：可优化为直接读取 metadata。
                get_metadata_from_compiled_code(module.as_ref())
            });
        if let Some(metadata) = old_module_metadata_if_exists {
            let original_event_structs = extract_event_metadata(&metadata)?;
            for member in original_event_structs {
                // event attribute 被移除时拒绝升级。
                if !new_event_structs.remove(&member) {
                    metadata_validation_err("Invalid change in event attributes")?;
                }
            }
        }
    }
    Ok(())
}

/// 校验所有 `0x1::event::emit` 调用都使用同一模块内定义且带 event attribute 的结构体。
///
/// 该函数会检查普通调用，例如：
///
/// ```move
/// // 这里 `Event` 必须定义在同一模块中。
/// 0x1::event::emit<Event>();
/// ```
///
/// 也会检查闭包中的调用：
///
/// ```move
/// // 只有 `Event` 定义在同一模块中时，下面两个调用才允许。
/// let f = || 0x1::event::emit<Event>();
/// let g = {
///    // ... 其他 Move 代码 ...
///    0x1::event::emit<Event>();
/// }
/// ```
pub(crate) fn validate_emit_calls(
    event_structs: &HashSet<String>,
    module: &CompiledModule,
) -> VMResult<()> {
    for fun in module.function_defs() {
        if let Some(code_unit) = &fun.code {
            for bc in &code_unit.code {
                use Bytecode::*;
                match bc {
                    CallGeneric(index) | PackClosureGeneric(index, ..) => {
                        let func_instantiation = &module.function_instantiation_at(*index);
                        let func_handle = module.function_handle_at(func_instantiation.handle);

                        if !is_event_emit_call(BinaryIndexedView::Module(module), func_handle) {
                            continue;
                        }

                        let param = module
                            .signature_at(func_instantiation.type_parameters)
                            .0
                            .first()
                            .ok_or_else(|| {
                                metadata_validation_error(
                                    "Missing parameter for 0x1::event::emit function",
                                )
                            })?;
                        match param {
                            StructInstantiation(index, _) | Struct(index) => {
                                let struct_handle = &module.struct_handle_at(*index);
                                let struct_name = module.identifier_at(struct_handle.name);
                                if struct_handle.module != module.self_handle_idx() {
                                    metadata_validation_err(format!("{} passed to 0x1::event::emit function is not defined in the same module", struct_name).as_str())
                                } else if !event_structs.contains(struct_name.as_str()) {
                                    metadata_validation_err(format!("Missing #[event] attribute on {}. The #[event] attribute is required for all structs passed into 0x1::event::emit.", struct_name).as_str())
                                } else {
                                    Ok(())
                                }
                            },
                            _ => metadata_validation_err(
                                "Passed in a non-struct parameter into 0x1::event::emit.",
                            ),
                        }?;
                    },
                    // 注意：被 pack 的 closure 本身不可能是 `0x1::event::emit`，但提升后的
                    // lambda body 可能包含 emit 函数，因此会匹配上面的分支。
                    // 其他指令无需校验。这里显式完整匹配，是为了新增 bytecode 时让编译器提醒
                    // 重新审视该校验 pass。
                    PackClosure(_, _)
                    | VecPack(_, _)
                    | VecLen(_)
                    | VecImmBorrow(_)
                    | VecMutBorrow(_)
                    | VecPushBack(_)
                    | VecPopBack(_)
                    | VecUnpack(_, _)
                    | VecSwap(_)
                    | CallClosure(_)
                    | Pop
                    | Ret
                    | BrTrue(_)
                    | BrFalse(_)
                    | Branch(_)
                    | LdU8(_)
                    | LdU16(_)
                    | LdU32(_)
                    | LdU64(_)
                    | LdU128(_)
                    | LdU256(_)
                    | LdI8(_)
                    | LdI16(_)
                    | LdI32(_)
                    | LdI64(_)
                    | LdI128(_)
                    | LdI256(_)
                    | CastU8
                    | CastU16
                    | CastU32
                    | CastU64
                    | CastU128
                    | CastU256
                    | CastI8
                    | CastI16
                    | CastI32
                    | CastI64
                    | CastI128
                    | CastI256
                    | LdConst(_)
                    | LdTrue
                    | LdFalse
                    | CopyLoc(_)
                    | MoveLoc(_)
                    | StLoc(_)
                    | MutBorrowLoc(_)
                    | ImmBorrowLoc(_)
                    | MutBorrowField(_)
                    | ImmBorrowField(_)
                    | MutBorrowFieldGeneric(_)
                    | ImmBorrowFieldGeneric(_)
                    | Call(_)
                    | Pack(_)
                    | PackGeneric(_)
                    | Unpack(_)
                    | UnpackGeneric(_)
                    | Exists(_)
                    | ExistsGeneric(_)
                    | MutBorrowGlobal(_)
                    | ImmBorrowGlobal(_)
                    | MutBorrowGlobalGeneric(_)
                    | ImmBorrowGlobalGeneric(_)
                    | MoveFrom(_)
                    | MoveFromGeneric(_)
                    | MoveTo(_)
                    | MoveToGeneric(_)
                    | FreezeRef
                    | ReadRef
                    | WriteRef
                    | Add
                    | Sub
                    | Mul
                    | Mod
                    | Div
                    | Negate
                    | BitOr
                    | BitAnd
                    | Xor
                    | Shl
                    | Shr
                    | Or
                    | And
                    | Not
                    | Eq
                    | Neq
                    | Lt
                    | Gt
                    | Le
                    | Ge
                    | Abort
                    | AbortMsg
                    | Nop
                    | ImmBorrowVariantField(_)
                    | ImmBorrowVariantFieldGeneric(_)
                    | MutBorrowVariantField(_)
                    | MutBorrowVariantFieldGeneric(_)
                    | PackVariant(_)
                    | PackVariantGeneric(_)
                    | UnpackVariant(_)
                    | UnpackVariantGeneric(_)
                    | TestVariant(_)
                    | TestVariantGeneric(_) => (),
                }
            }
        }
    }
    Ok(())
}

/// 从模块 metadata 中提取所有 event metadata。
pub(crate) fn extract_event_metadata(
    metadata: &RuntimeModuleMetadataV1,
) -> VMResult<HashSet<String>> {
    let mut event_structs = HashSet::new();
    for (struct_, attrs) in &metadata.struct_attributes {
        for attr in attrs {
            if attr.is_event() && !event_structs.insert(struct_.clone()) {
                metadata_validation_err("Found duplicate event attribute")?;
            }
        }
    }
    Ok(event_structs)
}

/// 如果 script 使用 `0x1::event::emit`，则返回错误。
///
/// 直接调用和闭包调用都会被拒绝。该限制并不过度：即使只是传入一个会发出 event 的 callback
/// 也不允许，例如下面脚本应失败：
///
/// ```move
/// script {
///   fun main() {
///     let f = |e| {
///       // ... 执行其他逻辑 ...
///       0x1::event::emit(e);
///     }
///
///     // 该调用创建 event 并对它调用 `f`。
///     0x123::some_module::some_function(f);
///   }
/// }
/// ```
///
/// event emission 应由定义 event 的模块完成，因此在这里拒绝 script 直接或间接 emit 是合理的。
pub(crate) fn verify_no_event_emission_in_compiled_script(script: &CompiledScript) -> VMResult<()> {
    for func_handle in &script.function_handles {
        if is_event_emit_call(BinaryIndexedView::Script(script), func_handle) {
            debug_assert!(func_handle.type_parameters.len() == 1);
            return Err(PartialVMError::new(StatusCode::INVALID_OPERATION_IN_SCRIPT)
                .finish(Location::Script));
        }
    }
    Ok(())
}

/// 若函数句柄对应 `0x1::event::emit` 调用，则返回 true。
fn is_event_emit_call(view: BinaryIndexedView, func_handle: &FunctionHandle) -> bool {
    let module_handle = view.module_handle_at(func_handle.module);
    let module_addr = view.address_identifier_at(module_handle.address);
    let module_name = view.identifier_at(module_handle.name);
    let func_name = view.identifier_at(func_handle.name);

    module_addr == &AccountAddress::ONE
        && module_name.as_str() == EVENT_MODULE_NAME
        && func_name.as_str() == EVENT_EMIT_FUNCTION_NAME
}
