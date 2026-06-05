// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::{
    on_chain_config::{FeatureFlag, Features},
    vm::module_metadata::{
        get_metadata_from_compiled_code, ResourceGroupScope, RuntimeModuleMetadataV1,
    },
};
use move_binary_format::{
    access::ModuleAccess,
    errors::{Location, PartialVMError, VMError, VMResult},
    CompiledModule,
};
use move_core_types::{gas_algebra::NumBytes, language_storage::StructTag, vm_status::StatusCode};
use move_vm_runtime::{module_traversal::TraversalContext, ModuleStorage};
use move_vm_types::gas::{DependencyKind, GasMeter};
use std::collections::{BTreeMap, BTreeSet};

fn metadata_validation_err(msg: &str) -> Result<(), VMError> {
    Err(metadata_validation_error(msg))
}

fn metadata_validation_error(msg: &str) -> VMError {
    PartialVMError::new(StatusCode::CONSTRAINT_NOT_SATISFIED)
        .with_message(format!("metadata and code bundle mismatch: {}", msg))
        .finish(Location::Undefined)
}

/// 对 resource group 执行发布和升级校验。
///
/// 校验会收集相关 metadata，拒绝重复 attribute，确保已有 member 的 membership 不变，
/// 确保已有 group 的 scope 不会变得更严格，并为新增 member 验证其目标 group 合法。
/// 该 verifier 只决定模块发布是否可继续，不构造或提交资源组写集。
pub(crate) fn validate_resource_groups(
    features: &Features,
    module_storage: &impl ModuleStorage,
    traversal_context: &mut TraversalContext,
    gas_meter: &mut impl GasMeter,
    new_modules: &[CompiledModule],
) -> Result<(), VMError> {
    let mut groups = BTreeMap::new();
    let mut members = BTreeMap::new();

    for new_module in new_modules {
        let (new_groups, new_members) = validate_module_and_extract_new_entries(
            module_storage,
            new_module,
            features,
            traversal_context,
        )?;
        groups.insert(new_module.self_id(), new_groups);
        members.insert(new_module.self_id(), new_members);
    }

    for (module_id, inner_members) in members {
        for group_tag in inner_members.values() {
            let group_module_id = group_tag.module_id();
            if !groups.contains_key(&group_module_id) {
                // group member 引用的 group module 必须存在；若该 module 不在本次 bundle 中，
                // lazy loading 路径需要为依赖访问计 gas。
                if features.is_lazy_loading_enabled()
                    && traversal_context.visit_if_not_special_module_id(&group_module_id)
                {
                    let size = module_storage.unmetered_get_existing_module_size(
                        group_module_id.address(),
                        group_module_id.name(),
                    )?;
                    gas_meter
                        .charge_dependency(
                            DependencyKind::Existing,
                            group_module_id.address(),
                            group_module_id.name(),
                            NumBytes::new(size as u64),
                        )
                        .map_err(|err| err.finish(Location::Undefined))?;
                }
                let old_module = module_storage.unmetered_get_existing_deserialized_module(
                    group_module_id.address(),
                    group_module_id.name(),
                )?;

                let (inner_groups, _, _) =
                    extract_resource_group_metadata_from_module(&old_module)?;
                groups.insert(group_tag.module_id(), inner_groups);
            }

            let scope = if let Some(inner_group) = groups.get(&group_module_id) {
                inner_group
                    .get(group_tag.name.as_ident_str().as_str())
                    .ok_or_else(|| metadata_validation_error("Invalid resource_group attribute"))?
            } else {
                return Err(metadata_validation_error("No such resource_group"));
            };

            if !scope.are_equal_module_ids(&module_id, &group_module_id) {
                metadata_validation_err("Scope mismatch")?;
            }
        }
    }

    Ok(())
}

/// 校验单个模块上的 resource group metadata。
///
/// 返回新增 member 供跨模块合法性检查使用，同时返回 group 信息帮助后续 member scope 校验。
/// 对旧 metadata 的不兼容变更会直接返回 verifier 错误。
pub(crate) fn validate_module_and_extract_new_entries(
    module_storage: &impl ModuleStorage,
    new_module: &CompiledModule,
    features: &Features,
    traversal_context: &TraversalContext,
) -> VMResult<(
    BTreeMap<String, ResourceGroupScope>,
    BTreeMap<String, StructTag>,
)> {
    let (new_groups, mut new_members) =
        if let Some(metadata) = get_metadata_from_compiled_code(new_module) {
            extract_resource_group_metadata(&metadata)?
        } else {
            (BTreeMap::new(), BTreeMap::new())
        };

    // 不变量：这里无需为模块访问额外计 gas。下面按新模块名称读取旧版本模块；
    // 旧版本在处理 publish request 时已经完成计费。
    if features.is_lazy_loading_enabled() {
        traversal_context
            .check_is_special_or_visited(new_module.address(), new_module.name())
            .map_err(|err| err.finish(Location::Undefined))?;
    }

    let (original_groups, original_members, mut structs) = module_storage
        .unmetered_get_deserialized_module(new_module.address(), new_module.name())?
        .map_or_else(
            || Ok((BTreeMap::new(), BTreeMap::new(), BTreeSet::new())),
            |old_module| extract_resource_group_metadata_from_module(&old_module),
        )?;

    for (member, group) in original_members {
        // 上面已经提取并基础校验过 `new_members`，这里只需检查旧 member 是否被非法移除或改组。
        if Some(group) != new_members.remove(&member) {
            metadata_validation_err("Invalid removal of resource_group_member attribute")?;
        }

        // 如果这里失败，说明升级规则允许了任意结构变更，是 verifier 不变量错误。
        structs.remove(&member);
    }

    for (group, scope) in original_groups {
        // 保留 group 信息用于后续跨模块 member 依赖校验。
        if let Some(new_scope) = new_groups.get(&group) {
            if scope.is_less_strict(new_scope) {
                metadata_validation_err("Invalid removal of resource_group attribute")?;
            }
        } else {
            metadata_validation_err("Invalid change in resource_group")?;
        }

        // 如果这里失败，说明升级规则允许了任意结构变更，是 verifier 不变量错误。
        structs.remove(&group);
    }

    if !features.is_enabled(FeatureFlag::SAFER_RESOURCE_GROUPS) {
        return Ok((new_groups, new_members));
    }

    // 此时只剩下原本没有 resource group 关系的旧 struct。
    // 这里不额外校验“同时是 member 和 group”的情况，因为前面的规则已经覆盖：
    // resource group 不能有 abilities，而 resource group member 必须有。

    for group in new_groups.keys() {
        if structs.remove(group) {
            metadata_validation_err("Invalid addition of resource_group attribute")?;
        }
    }

    for member in new_members.keys() {
        if structs.remove(member) {
            metadata_validation_err("Invalid addition of resource_group_member attribute")?;
        }
    }

    Ok((new_groups, new_members))
}

/// 从旧模块中提取所有 resource group metadata，并返回旧 struct 名集合。
pub(crate) fn extract_resource_group_metadata_from_module(
    old_module: &CompiledModule,
) -> VMResult<(
    BTreeMap<String, ResourceGroupScope>,
    BTreeMap<String, StructTag>,
    BTreeSet<String>,
)> {
    if let Some(metadata) = get_metadata_from_compiled_code(old_module) {
        let (groups, members) = extract_resource_group_metadata(&metadata)?;
        let structs = old_module
            .struct_defs()
            .iter()
            .map(|struct_def| {
                let struct_handle = old_module.struct_handle_at(struct_def.struct_handle);
                old_module.identifier_at(struct_handle.name).to_string()
            })
            .collect::<BTreeSet<_>>();
        Ok((groups, members, structs))
    } else {
        Ok((BTreeMap::new(), BTreeMap::new(), BTreeSet::new()))
    }
}

/// 从 runtime module metadata 中提取所有 resource group metadata。
pub(crate) fn extract_resource_group_metadata(
    metadata: &RuntimeModuleMetadataV1,
) -> VMResult<(
    BTreeMap<String, ResourceGroupScope>,
    BTreeMap<String, StructTag>,
)> {
    let mut groups = BTreeMap::new();
    let mut members = BTreeMap::new();
    for (struct_, attrs) in &metadata.struct_attributes {
        for attr in attrs {
            if attr.is_resource_group() {
                let group = attr
                    .get_resource_group()
                    .ok_or_else(|| metadata_validation_error("Invalid resource_group attribute"))?;
                let old = groups.insert(struct_.clone(), group);
                if old.is_some() {
                    metadata_validation_err("Found duplicate resource_group attribute")?;
                }
            } else if attr.is_resource_group_member() {
                let member = attr.get_resource_group_member().ok_or_else(|| {
                    metadata_validation_error("Invalid resource_group_member attribute")
                })?;
                let old = members.insert(struct_.clone(), member);
                if old.is_some() {
                    metadata_validation_err("Found duplicate resource_group_member attribute")?;
                }
            }
        }
    }
    Ok((groups, members))
}
