// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 交易参数校验模块。
//!
//! TODO：未来不应只校验类型，还应校验实际值，例如字符串是否只包含合法字符。

use crate::{
    aptos_vm::SerializedSigners,
    move_vm_ext::{AptosMoveResolver, SessionExt},
    VMStatus,
};
use move_binary_format::{
    errors::{Location, PartialVMError, VMResult},
    file_format::FunctionDefinitionIndex,
    file_format_common::read_uleb128_as_u64,
};
use move_core_types::{
    account_address::AccountAddress,
    ident_str,
    identifier::{IdentStr, Identifier},
    language_storage::{ModuleId, PACK, PUBLIC_STRUCT_DELIMITER},
    vm_status::StatusCode,
};
use move_vm_metrics::{Timer, VM_TIMER};
use move_vm_runtime::{
    execution_tracing::NoOpTraceRecorder, module_traversal::TraversalContext, Function,
    LoadedFunction, LoadedFunctionOwner, Loader, Module,
};
use move_vm_types::{
    gas::GasMeter,
    loaded_data::runtime_types::{StructLayout, Type, TypeParamMap},
};
use once_cell::sync::Lazy;
use std::{
    collections::BTreeMap,
    io::{Cursor, Read},
    sync::Arc,
};

/// struct/enum 参数构造期间允许调用 pack 函数的最大次数。
///
/// 当只允许白名单 struct（例如 `String`、`Object`）时，该上限用于防止过深或过复杂的参数构造
/// 造成 DoS。
const MAX_PACK_INVOCATIONS: u64 = 10;

/// `PUBLIC_STRUCT_ENUM_ARGS` feature 开启时允许的 pack 函数最大调用次数。
///
/// 该 feature 允许任意 public copy struct/enum 作为参数，因此需要更高上限以容纳更复杂结构，
/// 同时仍限制最坏情况下的构造成本。
const MAX_PACK_INVOCATIONS_WITH_PUBLIC_STRUCT_ARGS: u64 = 32;

pub(crate) struct FunctionId {
    module_id: ModuleId,
    func_name: &'static IdentStr,
}

type ConstructorMap = Lazy<BTreeMap<String, FunctionId>>;
static OLD_ALLOWED_STRUCTS: ConstructorMap = Lazy::new(|| {
    [("0x1::string::String", FunctionId {
        module_id: ModuleId::new(AccountAddress::ONE, Identifier::from(ident_str!("string"))),
        func_name: ident_str!("utf8"),
    })]
    .into_iter()
    .map(|(s, validator)| (s.to_string(), validator))
    .collect()
});

static NEW_ALLOWED_STRUCTS: ConstructorMap = Lazy::new(|| {
    [
        ("0x1::string::String", FunctionId {
            module_id: ModuleId::new(AccountAddress::ONE, Identifier::from(ident_str!("string"))),
            func_name: ident_str!("utf8"),
        }),
        ("0x1::object::Object", FunctionId {
            module_id: ModuleId::new(AccountAddress::ONE, Identifier::from(ident_str!("object"))),
            func_name: ident_str!("address_to_object"),
        }),
        ("0x1::option::Option", FunctionId {
            module_id: ModuleId::new(AccountAddress::ONE, Identifier::from(ident_str!("option"))),
            func_name: ident_str!("from_vec"),
        }),
        ("0x1::fixed_point32::FixedPoint32", FunctionId {
            module_id: ModuleId::new(
                AccountAddress::ONE,
                Identifier::from(ident_str!("fixed_point32")),
            ),
            func_name: ident_str!("create_from_raw_value"),
        }),
        ("0x1::fixed_point64::FixedPoint64", FunctionId {
            module_id: ModuleId::new(
                AccountAddress::ONE,
                Identifier::from(ident_str!("fixed_point64")),
            ),
            func_name: ident_str!("create_from_raw_value"),
        }),
    ]
    .into_iter()
    .map(|(s, validator)| (s.to_string(), validator))
    .collect()
});

pub(crate) fn get_allowed_structs(
    are_struct_constructors_enabled: bool,
) -> &'static ConstructorMap {
    if are_struct_constructors_enabled {
        &NEW_ALLOWED_STRUCTS
    } else {
        &OLD_ALLOWED_STRUCTS
    }
}

/// 已加载 pack 函数的缓存，避免重复加载和重复计 gas。
///
/// 映射关系为 `"module_id::function_name" -> (Arc<Module>, Arc<Function>)`。
type PackFunctionCache = ahash::AHashMap<String, (Arc<Module>, Arc<Function>)>;

/// 为 pack 函数创建缓存 key。
fn make_pack_fn_cache_key(module_id: &ModuleId, function_name: &str) -> String {
    format!("{}::{}", module_id.short_str_lossless(), function_name)
}

/// 构造 struct 的 pack 函数名：`pack$<struct_name>`。
fn make_struct_pack_fn_name(struct_name: &Identifier) -> String {
    format!("{}{}{}", PACK, PUBLIC_STRUCT_DELIMITER, struct_name)
}

/// 构造 enum variant 的 pack 函数名：`pack$<enum_name>$<variant_name>`。
fn make_variant_pack_fn_name(enum_name: &Identifier, variant_name: &Identifier) -> String {
    format!(
        "{}{}{}{}{}",
        PACK, PUBLIC_STRUCT_DELIMITER, enum_name, PUBLIC_STRUCT_DELIMITER, variant_name
    )
}

/// 校验并生成 entry function 参数。
///
/// 校验内容包括：返回类型为空、signer 数量与 sender 数量一致、signer 之后的参数类型可作为交易参数。
/// 校验通过后，把 sender signer 参数与非 signer 参数拼接成最终传给 Move VM 的参数列表。
pub(crate) fn validate_combine_signer_and_txn_args(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    serialized_signers: &SerializedSigners,
    args: Vec<Vec<u8>>,
    func: &LoadedFunction,
    are_struct_constructors_enabled: bool,
) -> Result<Vec<Vec<u8>>, VMStatus> {
    let _timer = VM_TIMER.timer_with_label("AptosVM::validate_combine_signer_and_txn_args");

    // entry function 不应有返回值。
    if !func.return_tys().is_empty() {
        return Err(VMStatus::error(
            StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE,
            None,
        ));
    }
    let mut signer_param_cnt = 0;
    // 统计参数开头连续的 signer 参数。
    for ty in func.param_tys() {
        if ty.is_signer_or_signer_ref() {
            signer_param_cnt += 1;
        }
    }

    let allowed_structs = get_allowed_structs(are_struct_constructors_enabled);

    // 创建校验和构造阶段共享的 pack function cache。
    let mut pack_fn_cache = PackFunctionCache::new();

    // 为 replay 保留历史正确错误码，必须在这里做 legacy 检查。
    // 非开头位置的 signer（例如 `(signer, u64, signer)`）会落入下面的切片并在
    // `legacy_is_valid_txn_arg` 失败，从而保持历史 `INVALID_MAIN_FUNCTION_SIGNATURE`。
    let ty_builder = &loader.runtime_environment().vm_config().ty_builder;
    for ty in &func.param_tys()[signer_param_cnt..] {
        let ty = ty_builder
            .create_ty_with_subst(ty, func.ty_args())
            .map_err(|e| e.finish(Location::Undefined).into_vm_status())?;
        if !legacy_is_valid_txn_arg(loader, &ty, allowed_structs) {
            return Err(VMStatus::error(
                StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE,
                None,
            ));
        }
    }

    if (signer_param_cnt + args.len()) != func.param_tys().len() {
        return Err(VMStatus::error(
            StatusCode::NUMBER_OF_ARGUMENTS_MISMATCH,
            None,
        ));
    }

    // 若被调用函数需要 signer，先检查实际传入 signer 数量，保持向后兼容；
    // 交易 sender 数量必须与 signer 参数数量一致。
    let sender_signers = serialized_signers.senders();
    if signer_param_cnt > 0 && sender_signers.len() != signer_param_cnt {
        return Err(VMStatus::error(
            StatusCode::NUMBER_OF_SIGNER_ARGUMENTS_MISMATCH,
            None,
        ));
    }

    // 构造参数的同时完成有效性校验。struct 参数必须被允许且成功构造；
    // 构造失败会返回 `FAILED_TO_DESERIALIZE_ARGUMENT`。构造期间复用 pack function cache，
    // 不重复加载或计 gas。
    let args = construct_args(
        session,
        loader,
        gas_meter,
        traversal_context,
        &func.param_tys()[signer_param_cnt..],
        args,
        func.ty_args(),
        allowed_structs,
        false,
        &mut pack_fn_cache,
    )?;

    // 拼接 signer 参数和非 signer 参数。
    let combined_args = if signer_param_cnt == 0 {
        args
    } else {
        sender_signers.into_iter().chain(args).collect()
    };
    Ok(combined_args)
}

/// 判断类型是否可作为交易参数。
///
/// 有效类型包括 primitive、有效类型的 vector、白名单 struct（`String`、`Object`、`Option` 等），
/// 以及带 struct API 的 public copy struct/enum。这里不加载 pack 函数或字段类型；
/// 它们会在构造阶段惰性校验。
///
/// 该函数仅用于 legacy/replay。`validate_combine_signer_and_txn_args` 调用它，是为了在
/// entry-function replay 路径保留历史 `INVALID_MAIN_FUNCTION_SIGNATURE` 错误码。
/// 新代码应依赖 `construct_args` 做参数校验。
pub(crate) fn legacy_is_valid_txn_arg<L: Loader>(
    loader: &L,
    ty: &Type,
    allowed_structs: &ConstructorMap,
) -> bool {
    use move_vm_types::loaded_data::runtime_types::Type::*;

    match ty {
        Bool | U8 | U16 | U32 | U64 | U128 | U256 | I8 | I16 | I32 | I64 | I128 | I256
        | Address => true,
        Vector(inner) => legacy_is_valid_txn_arg(loader, inner, allowed_structs),
        Struct { .. } | StructInstantiation { .. } => {
            is_allowed_struct(loader, ty, allowed_structs)
                || is_struct_without_key_ability(loader, ty)
        },
        Signer | Reference(_) | MutableReference(_) | TyParam(_) | Function { .. } => false,
    }
}

/// 检查 struct 是否位于允许列表中，例如 `String`、`Object`、`Option` 等白名单 struct。
///
/// 这里有意不校验 type argument。例如 `Option<PrivateStruct>` 可以通过，因为 `None` 是合法值；
/// 调用方真正能构造出的值，其内部类型仍必须可构造，这一点在构造阶段强制执行。
fn is_allowed_struct<L: Loader>(loader: &L, ty: &Type, allowed_structs: &ConstructorMap) -> bool {
    loader
        .runtime_environment()
        .get_struct_name(ty)
        .ok()
        .flatten()
        .is_some_and(|(module_id, identifier)| {
            allowed_structs.contains_key(&format!(
                "{}::{}",
                module_id.short_str_lossless(),
                identifier
            ))
        })
}

/// 判断 `ty` 是否为 public-struct-args feature 允许尝试构造的 struct/enum。
///
/// 这里只排除 resource。visibility 不在这里检查，而是在构造阶段通过查找 pack 函数处理。
/// copy ability 也不在此阶段检查，否则会在类型层面错误拒绝 `Container<NoCopyData>` 这类泛型，
/// 即使实际值（例如 `Empty` variant）可以安全构造。
///
/// 最终 copy 检查延后到 `construct_public_copy_struct`，并使用 struct 定义声明的 copy ability
///（不是实例化类型的 ability）。这保证：
/// - `Container<NoCopyData>::Empty` 成功，因为 Container 声明 copy 且没有内部值需要检查。
/// - `Container<NoCopyData>::Value` 失败，因为 NoCopyData 字段没有声明 copy。
fn is_struct_without_key_ability<L: Loader>(loader: &L, ty: &Type) -> bool {
    if !loader
        .runtime_environment()
        .vm_config()
        .enable_public_struct_args
    {
        return false;
    }
    // 拒绝带 `key` ability 的 struct/enum。key 类型不能拥有 public、package 或 friend 可见性：
    // resource 操作（move_to、move_from、borrow_global 等）只允许在定义模块内进行。
    // 若公开 key 类型，会让其他模块构造或析构该值并绕过预期资源所有权模型。
    ty.abilities().is_ok_and(|a| !a.has_key())
}

/// 通过 pack 函数构造 public copy struct 或 enum。
///
/// struct 调用 `pack$<struct_name>`；enum 先从 BCS 读取 variant index，再调用
/// `pack$<enum_name>$<variant_name>`。pack 函数按需加载并缓存，同一交易内每个唯一函数只计费一次。
fn construct_public_copy_struct(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    expected_type: &Type,
    module_id: &ModuleId,
    struct_name: &Identifier,
    allowed_structs: &ConstructorMap,
    cursor: &mut Cursor<&[u8]>,
    initial_cursor_len: usize,
    invocations_remaining: &mut u64,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<Vec<u8>, VMStatus> {
    *invocations_remaining = invocations_remaining.checked_sub(1).ok_or_else(|| {
        VMStatus::error(
            StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
            Some("exceeded maximum number of struct constructor invocations per transaction argument".to_string()),
        )
    })?;

    // 检查 public struct/enum argument feature 是否开启；未开启时该 struct 不能作为交易参数。
    if !loader
        .runtime_environment()
        .vm_config()
        .enable_public_struct_args
    {
        return Err(invalid_signature());
    }

    // 加载 struct 定义，用于 copy 检查和 layout 判定。
    let struct_idx = match expected_type {
        Type::Struct { idx, .. } | Type::StructInstantiation { idx, .. } => *idx,
        _ => return Err(invalid_signature()),
    };

    let struct_type = loader
        .load_struct_definition(gas_meter, traversal_context, &struct_idx)
        .map_err(|e| {
            VMStatus::error(
                StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                Some(format!("Failed to load struct definition: {:?}", e)),
            )
        })?;

    // 使用 struct 声明的 ability 要求 copy，而不是实例化类型的 ability。
    // 这是有意设计：`Container<T>` 即使在 T 缺少 copy 时也声明 copy，因此
    // `Container<NoCopyData>::Empty` 可接受；构造 Value variant 时会递归检查 NoCopyData 字段。
    // 定义本身缺少 copy 的 struct（如 NoCopyData）始终在这里被拒绝。带 key ability 的 resource
    // 也会被拒绝。
    if !struct_type.abilities.has_copy() || struct_type.abilities.has_key() {
        return Err(invalid_signature());
    }

    // 根据 struct/enum layout 决定 pack 函数名。
    let pack_fn_name = match &struct_type.layout {
        StructLayout::Single(_) => {
            // struct 使用 `pack$<struct_name>`。
            make_struct_pack_fn_name(struct_name)
        },
        StructLayout::Variants(variants) => {
            // enum 先从 BCS 读取 variant index，再使用 `pack$<enum_name>$<variant_name>`。
            let variant_idx_usize = get_len(cursor)?;

            // 校验 variant index 在 u16 范围内。
            if variant_idx_usize > u16::MAX as usize {
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some(format!(
                        "Variant index {} exceeds maximum value {}",
                        variant_idx_usize,
                        u16::MAX
                    )),
                ));
            }

            // 校验 variant index 未越过 variant 数量。
            if variant_idx_usize >= variants.len() {
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some(format!(
                        "Invalid variant index {} for enum {} with {} variants",
                        variant_idx_usize,
                        struct_name,
                        variants.len()
                    )),
                ));
            }

            let variant_name = &variants[variant_idx_usize].0;
            make_variant_pack_fn_name(struct_name, variant_name)
        },
    };

    // 先尝试从 cache 获取 pack 函数（entry function 已预校验）。
    // 若 cache 未命中，则按需加载（view function 可能没有预校验）。
    let cache_key = make_pack_fn_cache_key(module_id, &pack_fn_name);
    let (module, func_arc) = if let Some(cached) = pack_fn_cache.get(&cache_key) {
        // cache 命中：复用已加载 module 和 function，不再次计 gas。
        cached.clone()
    } else {
        // cache 未命中：按需加载函数并计 gas，主要服务 view function 路径。
        let pack_fn_ident = Identifier::new(pack_fn_name).map_err(|_| {
            VMStatus::error(
                StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                Some(format!("Invalid pack function name: {}", cache_key)),
            )
        })?;
        let (module, func) = loader
            .load_function_definition(gas_meter, traversal_context, module_id, &pack_fn_ident)
            .map_err(|_| invalid_signature())?;
        // 只有具备 copy ability 的 public struct 会生成 public pack 函数。
        // 若函数不是 public 或不是 pack 函数，该 struct 不能作为 public struct 参数。
        if !func.is_public() || !func.is_pack_or_pack_variant() {
            return Err(VMStatus::error(
                StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE,
                Some(format!(
                    "Expected a public struct with copy ability, but {} does not have a public pack function",
                    cache_key
                )),
            ));
        }
        pack_fn_cache.insert(cache_key.clone(), (module.clone(), func.clone()));
        (module, func)
    };

    let function = assemble_loaded_function(loader, module, func_arc, expected_type)
        .map_err(|e| e.into_vm_status())?;

    execute_pack_function(
        session,
        loader,
        gas_meter,
        traversal_context,
        function,
        allowed_structs,
        cursor,
        initial_cursor_len,
        invocations_remaining,
        pack_fn_cache,
    )
}

// 构造参数：按签名遍历每个参数，并对需要构造的结构化参数调用对应 constructor。
// TODO：这里需要更完整的设计，并与 VM 更紧密集成。
pub(crate) fn construct_args(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    types: &[Type],
    args: Vec<Vec<u8>>,
    ty_args: &[Type],
    allowed_structs: &ConstructorMap,
    is_view: bool,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<Vec<Vec<u8>>, VMStatus> {
    // 未来这里应补上更完整的 gas metering。
    let mut res_args = vec![];
    if types.len() != args.len() {
        return Err(invalid_signature());
    }

    let ty_builder = &loader.runtime_environment().vm_config().ty_builder;
    for (ty, arg) in types.iter().zip(args) {
        let subst_res = ty_builder.create_ty_with_subst(ty, ty_args);
        let ty = subst_res.map_err(|e| e.finish(Location::Undefined).into_vm_status())?;
        let arg = construct_arg(
            session,
            loader,
            gas_meter,
            traversal_context,
            &ty,
            allowed_structs,
            arg,
            is_view,
            pack_fn_cache,
        )?;
        res_args.push(arg);
    }
    Ok(res_args)
}

fn invalid_signature() -> VMStatus {
    VMStatus::error(StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE, None)
}

fn construct_arg(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    ty: &Type,
    allowed_structs: &ConstructorMap,
    arg: Vec<u8>,
    is_view: bool,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<Vec<u8>, VMStatus> {
    use move_vm_types::loaded_data::runtime_types::Type::*;
    match ty {
        Bool | U8 | U16 | U32 | U64 | U128 | U256 | I8 | I16 | I32 | I64 | I128 | I256
        | Address => Ok(arg),
        Vector(_) | Struct { .. } | StructInstantiation { .. } => {
            let initial_cursor_len = arg.len();
            let mut cursor = Cursor::new(&arg[..]);
            let mut new_arg = vec![];
            // 根据 feature 选择本次参数构造允许的 pack 调用上限。
            let mut invocations_remaining = if loader
                .runtime_environment()
                .vm_config()
                .enable_public_struct_args
            {
                MAX_PACK_INVOCATIONS_WITH_PUBLIC_STRUCT_ARGS
            } else {
                MAX_PACK_INVOCATIONS
            };
            recursively_construct_arg(
                session,
                loader,
                gas_meter,
                traversal_context,
                ty,
                allowed_structs,
                &mut cursor,
                initial_cursor_len,
                &mut invocations_remaining,
                &mut new_arg,
                pack_fn_cache,
            )?;
            // 确认 cursor 已消费完整输入。`is_empty` 只在 nightly 可用，因此用 position 检查。
            if cursor.position() != initial_cursor_len as u64 {
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some(String::from(
                        "The serialized arguments to constructor contained extra data",
                    )),
                ));
            }
            Ok(new_arg)
        },
        Signer => {
            if is_view {
                Ok(arg)
            } else {
                Err(invalid_signature())
            }
        },
        Reference(_) | MutableReference(_) | TyParam(_) | Function { .. } => {
            Err(invalid_signature())
        },
    }
}

// 使用 Cursor 手动递归遍历序列化参数。实际效果是解析 BCS 序列化的隐式 constructor 调用树，
// 同时把已构造类型重新序列化到输出参数中。
pub(crate) fn recursively_construct_arg(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    ty: &Type,
    allowed_structs: &ConstructorMap,
    cursor: &mut Cursor<&[u8]>,
    initial_cursor_len: usize,
    invocations_remaining: &mut u64,
    arg: &mut Vec<u8>,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<(), VMStatus> {
    use move_vm_types::loaded_data::runtime_types::Type::*;

    match ty {
        Vector(inner) => {
            // 读取 vector 长度并逐个构造元素。
            let mut len = get_len(cursor)?;
            serialize_uleb128(len, arg);
            while len > 0 {
                recursively_construct_arg(
                    session,
                    loader,
                    gas_meter,
                    traversal_context,
                    inner,
                    allowed_structs,
                    cursor,
                    initial_cursor_len,
                    invocations_remaining,
                    arg,
                    pack_fn_cache,
                )?;
                len -= 1;
            }
        },
        Struct { .. } | StructInstantiation { .. } => {
            let (module_id, identifier) = loader
                .runtime_environment()
                .get_struct_name(ty)
                .map_err(|_| {
                    // 注意：历史行为会把所有错误映射为 invalid signature；这里暂时保留该兼容性。
                    invalid_signature()
                })?
                .ok_or_else(invalid_signature)?;
            let full_name = format!("{}::{}", module_id.short_str_lossless(), identifier);

            if *invocations_remaining == 0 {
                return Err(VMStatus::error(
                    StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                    Some("exceeded maximum number of struct constructor invocations per transaction argument".to_string()),
                ));
            }

            // 通过把 BCS 追加到输出参数中，构造该参数的正确 BCS 表示。
            let mut bytes = if let Some(constructor) = allowed_structs.get(&full_name) {
                // 白名单 struct 使用 legacy constructor function。
                validate_and_construct(
                    session,
                    loader,
                    gas_meter,
                    traversal_context,
                    ty,
                    constructor,
                    allowed_structs,
                    cursor,
                    initial_cursor_len,
                    invocations_remaining,
                    pack_fn_cache,
                )?
            } else {
                // public copy struct 通过缓存的 pack 函数构造。
                construct_public_copy_struct(
                    session,
                    loader,
                    gas_meter,
                    traversal_context,
                    ty,
                    &module_id,
                    &identifier,
                    allowed_structs,
                    cursor,
                    initial_cursor_len,
                    invocations_remaining,
                    pack_fn_cache,
                )?
            };
            arg.append(&mut bytes);
        },
        Bool | U8 | I8 => read_n_bytes(1, cursor, arg)?,
        U16 | I16 => read_n_bytes(2, cursor, arg)?,
        U32 | I32 => read_n_bytes(4, cursor, arg)?,
        U64 | I64 => read_n_bytes(8, cursor, arg)?,
        U128 | I128 => read_n_bytes(16, cursor, arg)?,
        U256 | I256 | Address => read_n_bytes(32, cursor, arg)?,
        Signer | Reference(_) | MutableReference(_) | TyParam(_) | Function { .. } => {
            return Err(invalid_signature())
        },
    };
    Ok(())
}

/// 校验返回类型是否匹配 `expected_return_ty`，并组装 `LoadedFunction`。
///
/// 该函数通过 `TypeParamMap` 提取类型参数、校验 ability、intern 类型参数。
/// `load_constructor_function` 和 `construct_public_copy_struct` 共享该流程。
fn assemble_loaded_function(
    loader: &impl Loader,
    module: Arc<Module>,
    function: Arc<Function>,
    expected_return_ty: &Type,
) -> VMResult<LoadedFunction> {
    // 预先计算 module location，供下面所有错误复用。
    let module_loc = Location::Module(
        LoadedFunctionOwner::Module(module.clone())
            .module_or_script_id()
            .clone(),
    );

    if function.return_tys().len() != 1 {
        return Err(
            PartialVMError::new(StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE)
                .finish(module_loc.clone()),
        );
    }

    let mut map = TypeParamMap::default();
    if !map.match_ty(&function.return_tys()[0], expected_return_ty) {
        return Err(
            PartialVMError::new(StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE)
                .finish(module_loc.clone()),
        );
    }

    let num_ty_args = function.ty_param_abilities().len();
    let mut ty_args = Vec::with_capacity(num_ty_args);
    for i in 0..num_ty_args {
        ty_args.push(map.get_ty_param(i as u16).ok_or_else(|| {
            PartialVMError::new(StatusCode::INVALID_MAIN_FUNCTION_SIGNATURE)
                .finish(module_loc.clone())
        })?);
    }

    let ty_args_id = loader
        .runtime_environment()
        .ty_pool()
        .intern_ty_args(&ty_args);
    let loaded = LoadedFunction {
        owner: LoadedFunctionOwner::Module(module),
        ty_args,
        ty_args_id,
        function,
    };
    Type::verify_ty_arg_abilities(loaded.function.ty_param_abilities(), &loaded.ty_args)
        .map_err(|e| e.finish(module_loc))?;
    Ok(loaded)
}

/// 执行已组装好的 `LoadedFunction`，并返回 BCS 序列化结果。
///
/// 输入函数可以是白名单 constructor，也可以是 public copy struct/enum 的 pack 函数。
/// 该尾部流程由 `validate_and_construct` 和 `construct_public_copy_struct` 共享。
/// 执行发生在当前 session 内，只生成参数构造结果，不提交交易状态。
fn execute_pack_function(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    function: LoadedFunction,
    allowed_structs: &ConstructorMap,
    cursor: &mut Cursor<&[u8]>,
    initial_cursor_len: usize,
    invocations_remaining: &mut u64,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<Vec<u8>, VMStatus> {
    let mut args = vec![];
    let ty_builder = &loader.runtime_environment().vm_config().ty_builder;
    for param_ty in function.param_tys() {
        let mut arg = vec![];
        let arg_ty = ty_builder
            .create_ty_with_subst(param_ty, function.ty_args())
            .map_err(|e| e.finish(Location::Undefined).into_vm_status())?;
        recursively_construct_arg(
            session,
            loader,
            gas_meter,
            traversal_context,
            &arg_ty,
            allowed_structs,
            cursor,
            initial_cursor_len,
            invocations_remaining,
            &mut arg,
            pack_fn_cache,
        )?;
        args.push(arg);
    }
    let serialized_result = session
        .execute_loaded_function(
            function,
            args,
            gas_meter,
            traversal_context,
            loader,
            &mut NoOpTraceRecorder,
        )
        .map_err(|e| e.into_vm_status())?;
    let mut ret_vals = serialized_result.return_values;
    Ok(ret_vals
        .pop()
        .ok_or_else(|| {
            VMStatus::error(
                StatusCode::INTERNAL_TYPE_ERROR,
                Some("Pack function did not return value".to_string()),
            )
        })?
        .0)
}

// 构造类型的 Move 函数会返回已构造值的 BCS 序列化表示；这正是传给接收该 struct 参数的函数的数据。
// 本函数执行 constructor，构造值并返回其 BCS 序列化表示。
fn validate_and_construct(
    session: &mut SessionExt<impl AptosMoveResolver>,
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    expected_type: &Type,
    constructor: &FunctionId,
    allowed_structs: &ConstructorMap,
    cursor: &mut Cursor<&[u8]>,
    initial_cursor_len: usize,
    invocations_remaining: &mut u64,
    pack_fn_cache: &mut PackFunctionCache,
) -> Result<Vec<u8>, VMStatus> {
    // 临时处理：缓解性能攻击。为兼容 vector<string> 等场景，需要允许不限数量的 string。
    // 因此 string constructor 不计入 max_invocations，而是对 string 特殊快速处理。
    if constructor.func_name.as_str() == "utf8" {
        let constructor_error = || {
            // 小 hack：避免把 feature flag 继续穿透到所有函数。允许的 struct 多于 string 时，
            // 可判断 struct constructor feature 已启用。
            let are_struct_constructors_enabled = allowed_structs.len() > 1;
            if are_struct_constructors_enabled {
                PartialVMError::new(StatusCode::ABORTED)
                    .with_sub_status(1)
                    .at_code_offset(FunctionDefinitionIndex::new(0), 0)
                    .finish(Location::Module(constructor.module_id.clone()))
                    .into_vm_status()
            } else {
                VMStatus::error(StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT, None)
            }
        };
        // utf8 constructor 是特殊情况，走快速路径。
        let len = get_len(cursor)?;
        if cursor
            .position()
            .checked_add(len as u64)
            .is_none_or(|l| l > initial_cursor_len as u64)
        {
            // 确保不会分配超过实际需要的字节。
            return Err(VMStatus::error(
                StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                Some("String argument is too long".to_string()),
            ));
        }

        let mut arg = vec![];
        read_n_bytes(len, cursor, &mut arg)?;
        std::str::from_utf8(&arg).map_err(|_| constructor_error())?;
        return bcs::to_bytes(&arg)
            .map_err(|_| VMStatus::error(StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT, None));
    } else {
        *invocations_remaining = invocations_remaining.checked_sub(1).ok_or_else(|| {
            VMStatus::error(
                StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
                Some("exceeded maximum number of struct constructor invocations per transaction argument".to_string()),
            )
        })?;
    }

    let function = load_constructor_function(
        loader,
        gas_meter,
        traversal_context,
        &constructor.module_id,
        constructor.func_name,
        expected_type,
    )?;
    execute_pack_function(
        session,
        loader,
        gas_meter,
        traversal_context,
        function,
        allowed_structs,
        cursor,
        initial_cursor_len,
        invocations_remaining,
        pack_fn_cache,
    )
}

// String 是 byte vector，因此 string 和 vector 在序列化格式中都会携带长度。
// BCS 中 vector 长度使用 uleb128 压缩编码。
fn get_len(cursor: &mut Cursor<&[u8]>) -> Result<usize, VMStatus> {
    match read_uleb128_as_u64(cursor) {
        Err(_) => Err(VMStatus::error(
            StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
            None,
        )),
        Ok(len) => Ok(len as usize),
    }
}

fn serialize_uleb128(mut x: usize, dest: &mut Vec<u8>) {
    // TODO：如果 `move_binary_format::file_format_common` 暴露公共实现，可复用其中代码。
    while x >= 128 {
        dest.push((x | 128) as u8);
        x >>= 7;
    }
    dest.push(x as u8);
}

fn read_n_bytes(n: usize, src: &mut Cursor<&[u8]>, dest: &mut Vec<u8>) -> Result<(), VMStatus> {
    let deserialization_error = |msg: &str| -> VMStatus {
        VMStatus::error(
            StatusCode::FAILED_TO_DESERIALIZE_ARGUMENT,
            Some(msg.to_string()),
        )
    };
    let len = dest.len();

    // 将读取长度限制在较大但仍合理的范围内更安全。
    const MAX_NUM_BYTES: usize = 1_000_000;
    if len.checked_add(n).is_none_or(|s| s > MAX_NUM_BYTES) {
        return Err(deserialization_error(&format!(
            "Couldn't read bytes: maximum limit of {} bytes exceeded",
            MAX_NUM_BYTES
        )));
    }

    // 确保 resize 前有足够容量。
    dest.try_reserve(len + n)
        .map_err(|e| deserialization_error(&format!("Couldn't read bytes: {}", e)))?;
    dest.resize(len + n, 0);
    src.read_exact(&mut dest[len..])
        .map_err(|_| deserialization_error("Couldn't read bytes"))
}

fn load_constructor_function(
    loader: &impl Loader,
    gas_meter: &mut impl GasMeter,
    traversal_context: &mut TraversalContext,
    module_id: &ModuleId,
    function_name: &IdentStr,
    expected_return_ty: &Type,
) -> VMResult<LoadedFunction> {
    if !module_id.address().is_special() {
        let msg = format!(
            "Constructor function {}::{}::{} has a non-special address!",
            module_id.address(),
            module_id.name(),
            function_name
        );
        let err = PartialVMError::new(StatusCode::UNKNOWN_INVARIANT_VIOLATION_ERROR)
            .with_message(msg)
            .finish(Location::Undefined);
        return Err(err);
    }

    let (module, function) =
        loader.load_function_definition(gas_meter, traversal_context, module_id, function_name)?;

    // 保留白名单 constructor 路径的原始错误码：constructor 返回值数量不等于 1 时按 ABORTED 处理，
    // 与重构前行为一致。
    if function.return_tys().len() != 1 {
        let module_loc = Location::Module(
            LoadedFunctionOwner::Module(module.clone())
                .module_or_script_id()
                .clone(),
        );
        return Err(PartialVMError::new(StatusCode::ABORTED).finish(module_loc));
    }

    assemble_loaded_function(loader, module, function, expected_return_ty)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_case::test_case;

    #[test_case(true)]
    #[test_case(false)]
    fn test_constructor_functions_always_have_special_address(
        are_struct_constructors_enabled: bool,
    ) {
        let constructors = get_allowed_structs(are_struct_constructors_enabled);
        for function_id in constructors.values() {
            assert!(function_id.module_id.address().is_special());
        }
    }
}
