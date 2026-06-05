// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    on_chain_config::{FeatureFlag, Features},
    transaction::{AbortInfo, EntryFunction},
    vm::code::CompiledCodeMetadata,
};
use lru::LruCache;
use move_binary_format::{
    access::ModuleAccess,
    file_format::{
        FunctionDefinition, FunctionHandle, IdentifierIndex, SignatureToken, StructDefinition,
        StructFieldInformation, StructHandle, TableIndex,
    },
    CompiledModule,
};
use move_core_types::{
    ability::{Ability, AbilitySet},
    errmap::ErrorDescription,
    identifier::{IdentStr, Identifier},
    language_storage::{ModuleId, StructTag},
    metadata::Metadata,
};
use move_model::{
    metadata::{CompilationMetadata, COMPILATION_METADATA_KEY},
    model::StructEnv,
};
use serde::{Deserialize, Serialize};
use std::{cell::RefCell, collections::BTreeMap, env, num::NonZeroUsize, str::FromStr, sync::Arc};
use thiserror::Error;

pub mod prelude {
    pub use crate::vm::module_metadata::{
        get_compilation_metadata, get_metadata_from_compiled_code, RuntimeModuleMetadataV1,
    };
}

/// 支持 V1 metadata 的最低文件格式版本。
pub const METADATA_V1_MIN_FILE_FORMAT_VERSION: u32 = 6;

// 用于度量 CompiledModule 在 metadata 校验中的复杂度。
// 该部分衡量类型结构大小。
/// 类型中一个节点的成本。
const NODE_COST: usize = 10;
/// 类型节点引用的 struct 名称中每个字符的成本。
const IDENT_CHAR_COST: usize = 1;
/// 模块复杂度的总预算，通过测试校准。
const COMPLEXITY_BUDGET: usize = 200000000;

/// 用于在模块字节码 metadata section 中识别 metadata 的 key。
///
/// key 的具体文本基本是约定值；边界要求是必须唯一标识 Aptos 专属 metadata，这里使用
/// `aptos::` 前缀区分。
pub static APTOS_METADATA_KEY: &[u8] = "aptos::metadata_v0".as_bytes();
pub static APTOS_METADATA_KEY_V1: &[u8] = "aptos::metadata_v1".as_bytes();

/// 附加在 file_format metadata section 中的 Aptos 专属 metadata。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimeModuleMetadata {
    /// error map，保存从源代码提取的 abort reason 描述。
    ///
    /// 这通常只有少量条目，因此 V0/V1 表示之间没有显著体积差异。
    pub error_map: BTreeMap<u64, ErrorDescription>,
}

/// 附加在 file_format metadata section 中的 Aptos 专属 metadata V1。
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct RuntimeModuleMetadataV1 {
    /// error map，保存从源代码提取的 abort reason 描述。
    ///
    /// 提取 abort info 时会先尝试完整错误码，再按兼容规则回退到 reason。
    pub error_map: BTreeMap<u64, ErrorDescription>,

    /// 附加到 struct 的已知属性。
    pub struct_attributes: BTreeMap<String, Vec<KnownAttribute>>,

    /// 附加到函数的已知属性，按定义名记录。
    pub fun_attributes: BTreeMap<String, Vec<KnownAttribute>>,
}

/// 可能已知的属性，使用原始 kind 编码保留向前兼容空间。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct KnownAttribute {
    kind: u8,
    args: Vec<String>,
}

/// 当前运行时理解的已知属性枚举。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum KnownAttributeKind {
    // 旧编译器曾把 view function 放在 0。该编码已经发布到 Testnet，
    // 因此运行时必须继续识别为 legacy index。
    LegacyViewFunction = 0,
    ViewFunction = 1,
    ResourceGroup = 2,
    ResourceGroupMember = 3,
    Event = 4,
    Randomness = 5,
}

impl KnownAttribute {
    pub fn view_function() -> Self {
        Self {
            kind: KnownAttributeKind::ViewFunction as u8,
            args: vec![],
        }
    }

    pub fn is_view_function(&self) -> bool {
        self.kind == (KnownAttributeKind::LegacyViewFunction as u8)
            || self.kind == (KnownAttributeKind::ViewFunction as u8)
    }

    pub fn resource_group(scope: ResourceGroupScope) -> Self {
        Self {
            kind: KnownAttributeKind::ResourceGroup as u8,
            args: vec![scope.as_str().to_string()],
        }
    }

    pub fn is_resource_group(&self) -> bool {
        self.kind == KnownAttributeKind::ResourceGroup as u8
    }

    pub fn get_resource_group(&self) -> Option<ResourceGroupScope> {
        if self.kind == KnownAttributeKind::ResourceGroup as u8 {
            self.args.first().and_then(|scope| str::parse(scope).ok())
        } else {
            None
        }
    }

    pub fn resource_group_member(container: String) -> Self {
        Self {
            kind: KnownAttributeKind::ResourceGroupMember as u8,
            args: vec![container],
        }
    }

    pub fn get_resource_group_member(&self) -> Option<StructTag> {
        if self.kind == KnownAttributeKind::ResourceGroupMember as u8 {
            self.args.first()?.parse().ok()
        } else {
            None
        }
    }

    pub fn is_resource_group_member(&self) -> bool {
        self.kind == KnownAttributeKind::ResourceGroupMember as u8
    }

    pub fn event() -> Self {
        Self {
            kind: KnownAttributeKind::Event as u8,
            args: vec![],
        }
    }

    pub fn is_event(&self) -> bool {
        self.kind == KnownAttributeKind::Event as u8
    }

    pub fn randomness(claimed_gas: Option<u64>) -> Self {
        Self {
            kind: KnownAttributeKind::Randomness as u8,
            args: if let Some(amount) = claimed_gas {
                vec![amount.to_string()]
            } else {
                vec![]
            },
        }
    }

    pub fn is_randomness(&self) -> bool {
        self.kind == KnownAttributeKind::Randomness as u8
    }

    pub fn try_as_randomness_annotation(&self) -> Option<RandomnessAnnotation> {
        if self.kind == KnownAttributeKind::Randomness as u8 {
            if let Some(arg) = self.args.first() {
                let max_gas = arg.parse::<u64>().ok();
                Some(RandomnessAnnotation::new(max_gas))
            } else {
                Some(RandomnessAnnotation::default())
            }
        } else {
            None
        }
    }
}

const METADATA_CACHE_SIZE: NonZeroUsize = NonZeroUsize::new(1024).unwrap();

thread_local! {
    static V1_METADATA_CACHE: RefCell<LruCache<Vec<u8>, Option<Arc<RuntimeModuleMetadataV1>>>> = RefCell::new(LruCache::new(METADATA_CACHE_SIZE));

    static V0_METADATA_CACHE: RefCell<LruCache<Vec<u8>, Option<Arc<RuntimeModuleMetadataV1>>>> = RefCell::new(LruCache::new(METADATA_CACHE_SIZE));
}

/// 从 VM metadata 中提取 Aptos metadata，并在需要时把 V0 动态升级为 V1 表示。
pub fn get_metadata(md: &[Metadata]) -> Option<Arc<RuntimeModuleMetadataV1>> {
    if let Some(data) = find_metadata(md, APTOS_METADATA_KEY_V1) {
        V1_METADATA_CACHE.with(|ref_cell| {
            let mut cache = ref_cell.borrow_mut();
            if let Some(meta) = cache.get(&data.value) {
                meta.clone()
            } else {
                let meta = bcs::from_bytes::<RuntimeModuleMetadataV1>(&data.value)
                    .ok()
                    .map(Arc::new);
                cache.put(data.value.clone(), meta.clone());
                meta
            }
        })
    } else if let Some(data) = find_metadata(md, APTOS_METADATA_KEY) {
        V0_METADATA_CACHE.with(|ref_cell| {
            let mut cache = ref_cell.borrow_mut();
            if let Some(meta) = cache.get(&data.value) {
                meta.clone()
            } else {
                let meta = bcs::from_bytes::<RuntimeModuleMetadata>(&data.value)
                    .ok()
                    .map(RuntimeModuleMetadata::upgrade)
                    .map(Arc::new);
                cache.put(data.value.clone(), meta.clone());
                meta
            }
        })
    } else {
        None
    }
}

/// 为指定 entry function 查找 metadata 中的 randomness attribute。
///
/// 如果该函数没有标注 randomness，返回 [`None`]；如果存在，则解析可选的 `max_gas` 参数。
pub fn get_randomness_annotation_for_entry_function(
    entry_func: &EntryFunction,
    metadata: &[Metadata],
) -> Option<RandomnessAnnotation> {
    get_metadata(metadata).and_then(|metadata| {
        metadata
            .fun_attributes
            .get(entry_func.function().as_str())
            .map(|attrs| {
                attrs
                    .iter()
                    .filter_map(KnownAttribute::try_as_randomness_annotation)
                    .next()
            })
            .unwrap_or(None)
    })
}

/// 检查 metadata 是否包含未知 key 或数据类型。
fn check_metadata_format(module: &CompiledModule) -> Result<(), MalformedError> {
    let mut exist = false;
    let mut compilation_key_exist = false;
    for data in module.metadata.iter() {
        if data.key == *APTOS_METADATA_KEY || data.key == *APTOS_METADATA_KEY_V1 {
            if exist {
                return Err(MalformedError::DuplicateKey);
            }
            exist = true;

            if data.key == *APTOS_METADATA_KEY {
                bcs::from_bytes::<RuntimeModuleMetadata>(&data.value)
                    .map_err(|e| MalformedError::DeserializedError(data.key.clone(), e))?;
            } else if data.key == *APTOS_METADATA_KEY_V1 {
                bcs::from_bytes::<RuntimeModuleMetadataV1>(&data.value)
                    .map_err(|e| MalformedError::DeserializedError(data.key.clone(), e))?;
            }
        } else if data.key == *COMPILATION_METADATA_KEY {
            if compilation_key_exist {
                return Err(MalformedError::DuplicateKey);
            }
            compilation_key_exist = true;
            bcs::from_bytes::<CompilationMetadata>(&data.value)
                .map_err(|e| MalformedError::DeserializedError(data.key.clone(), e))?;
        } else {
            return Err(MalformedError::UnknownKey(data.key.clone()));
        }
    }

    Ok(())
}

/// 从已编译模块或脚本中提取 metadata，并在需要时把 V0 动态升级为 V1 表示。
pub fn get_metadata_from_compiled_code(
    code: &impl CompiledCodeMetadata,
) -> Option<RuntimeModuleMetadataV1> {
    if let Some(data) = find_metadata(code.metadata(), APTOS_METADATA_KEY_V1) {
        let mut metadata = bcs::from_bytes::<RuntimeModuleMetadataV1>(&data.value).ok();
        // 清除 v5 中的 metadata，因为它本不应存在，也不会被使用。注意，这本应在
        // verify module metadata 阶段被 feature gate 拦住。
        if code.version() == 5 {
            if let Some(metadata) = metadata.as_mut() {
                metadata.struct_attributes.clear();
                metadata.fun_attributes.clear();
            }
        }
        metadata
    } else if let Some(data) = find_metadata(code.metadata(), APTOS_METADATA_KEY) {
        // 发现旧格式时，就地升级为新表示。
        let data_v0 = bcs::from_bytes::<RuntimeModuleMetadata>(&data.value).ok()?;
        Some(data_v0.upgrade())
    } else {
        None
    }
}

/// 从已编译模块或脚本中提取 compilation metadata。
pub fn get_compilation_metadata(code: &impl CompiledCodeMetadata) -> Option<CompilationMetadata> {
    if let Some(data) = find_metadata(code.metadata(), COMPILATION_METADATA_KEY) {
        bcs::from_bytes::<CompilationMetadata>(&data.value).ok()
    } else {
        None
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MetaDataValidationError {
    #[error(transparent)]
    Malformed(MalformedError),
    #[error(transparent)]
    InvalidAttribute(AttributeValidationError),
}

impl From<MalformedError> for MetaDataValidationError {
    fn from(value: MalformedError) -> Self {
        MetaDataValidationError::Malformed(value)
    }
}

impl From<AttributeValidationError> for MetaDataValidationError {
    fn from(value: AttributeValidationError) -> Self {
        MetaDataValidationError::InvalidAttribute(value)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
pub enum MalformedError {
    #[error("Unknown key found: {0:?}")]
    UnknownKey(Vec<u8>),
    #[error("Unable to deserialize value for {0:?}: {1}")]
    DeserializedError(Vec<u8>, bcs::Error),
    #[error("Duplicate key for metadata")]
    DuplicateKey,
    #[error("Module too complex")]
    ModuleTooComplex,
    #[error("Index out of range")]
    IndexOutOfRange,
}

#[derive(Clone, Debug, PartialEq, Eq, Error)]
#[error("Unknown attribute ({}) for key: {}", self.attribute, self.key)]
pub struct AttributeValidationError {
    pub key: String,
    pub attribute: u8,
}

pub fn is_valid_unbiasable_function(
    functions: &BTreeMap<&IdentStr, (&FunctionHandle, &FunctionDefinition)>,
    fun: &str,
) -> Result<(), AttributeValidationError> {
    if let Ok(ident_fun) = Identifier::new(fun) {
        if let Some((_func_handle, func_def)) = functions.get(ident_fun.as_ident_str()) {
            if func_def.is_entry && !func_def.visibility.is_public() {
                return Ok(());
            }
        }
    }

    Err(AttributeValidationError {
        key: fun.to_string(),
        attribute: KnownAttributeKind::Randomness as u8,
    })
}

pub fn is_valid_view_function(
    module: &CompiledModule,
    functions: &BTreeMap<&IdentStr, (&FunctionHandle, &FunctionDefinition)>,
    fun: &str,
) -> Result<(), AttributeValidationError> {
    if let Ok(ident_fun) = Identifier::new(fun) {
        if let Some((func_handle, _func_def)) = functions.get(ident_fun.as_ident_str()) {
            let sig = module.signature_at(func_handle.return_);
            if !sig.0.is_empty() {
                return Ok(());
            }
        }
    }

    Err(AttributeValidationError {
        key: fun.to_string(),
        attribute: KnownAttributeKind::ViewFunction as u8,
    })
}

pub fn is_valid_resource_group(
    structs: &BTreeMap<&IdentStr, (&StructHandle, &StructDefinition)>,
    struct_: &str,
) -> Result<(), AttributeValidationError> {
    if let Ok(ident_struct) = Identifier::new(struct_) {
        if let Some((struct_handle, struct_def)) = structs.get(ident_struct.as_ident_str()) {
            let num_fields = match &struct_def.field_information {
                StructFieldInformation::Native | StructFieldInformation::DeclaredVariants(_) => 0,
                StructFieldInformation::Declared(fields) => fields.len(),
            };
            if struct_handle.abilities == AbilitySet::EMPTY
                && struct_handle.type_parameters.is_empty()
                && num_fields == 1
            {
                return Ok(());
            }
        }
    }

    Err(AttributeValidationError {
        key: struct_.to_string(),
        attribute: KnownAttributeKind::ViewFunction as u8,
    })
}

pub fn is_valid_resource_group_member(
    structs: &BTreeMap<&IdentStr, (&StructHandle, &StructDefinition)>,
    struct_: &str,
) -> Result<(), AttributeValidationError> {
    if let Ok(ident_struct) = Identifier::new(struct_) {
        if let Some((struct_handle, _struct_def)) = structs.get(ident_struct.as_ident_str()) {
            if struct_handle.abilities.has_ability(Ability::Key) {
                return Ok(());
            }
        }
    }

    Err(AttributeValidationError {
        key: struct_.to_string(),
        attribute: KnownAttributeKind::ViewFunction as u8,
    })
}

pub fn verify_module_metadata_for_module_publishing(
    module: &CompiledModule,
    features: &Features,
) -> Result<(), MetaDataValidationError> {
    if features.is_enabled(FeatureFlag::SAFER_METADATA) {
        check_module_complexity(module)?;
    }

    if features.are_resource_groups_enabled() {
        check_metadata_format(module)?;
    }
    let metadata = if let Some(metadata) = get_metadata_from_compiled_code(module) {
        metadata
    } else {
        return Ok(());
    };

    let functions = module
        .function_defs
        .iter()
        .map(|func_def| {
            let func_handle = module.function_handle_at(func_def.function);
            let name = module.identifier_at(func_handle.name);
            (name, (func_handle, func_def))
        })
        .collect::<BTreeMap<_, _>>();

    for (fun, attrs) in &metadata.fun_attributes {
        for attr in attrs {
            if attr.is_view_function() {
                is_valid_view_function(module, &functions, fun)?;
            } else if attr.is_randomness() {
                is_valid_unbiasable_function(&functions, fun)?;
            } else {
                return Err(AttributeValidationError {
                    key: fun.clone(),
                    attribute: attr.kind,
                }
                .into());
            }
        }
    }

    let structs = module
        .struct_defs
        .iter()
        .map(|struct_def| {
            let struct_handle = module.struct_handle_at(struct_def.struct_handle);
            let name = module.identifier_at(struct_handle.name);
            (name, (struct_handle, struct_def))
        })
        .collect::<BTreeMap<_, _>>();

    for (struct_, attrs) in &metadata.struct_attributes {
        for attr in attrs {
            if features.are_resource_groups_enabled() {
                if attr.is_resource_group() && attr.get_resource_group().is_some() {
                    is_valid_resource_group(&structs, struct_)?;
                    continue;
                } else if attr.is_resource_group_member()
                    && attr.get_resource_group_member().is_some()
                {
                    is_valid_resource_group_member(&structs, struct_)?;
                    continue;
                }
            }
            if features.is_module_event_enabled() && attr.is_event() {
                continue;
            }
            return Err(AttributeValidationError {
                key: struct_.clone(),
                attribute: attr.kind,
            }
            .into());
        }
    }
    Ok(())
}

fn find_metadata<'a>(metadata: &'a [Metadata], key: &[u8]) -> Option<&'a Metadata> {
    metadata.iter().find(|md| md.key == key)
}

impl RuntimeModuleMetadata {
    pub fn upgrade(self) -> RuntimeModuleMetadataV1 {
        RuntimeModuleMetadataV1 {
            error_map: self.error_map,
            ..RuntimeModuleMetadataV1::default()
        }
    }
}

impl RuntimeModuleMetadataV1 {
    pub fn downgrade(self) -> RuntimeModuleMetadata {
        RuntimeModuleMetadata {
            error_map: self.error_map,
        }
    }
}

impl RuntimeModuleMetadataV1 {
    pub fn is_empty(&self) -> bool {
        self.error_map.is_empty()
            && self.fun_attributes.is_empty()
            && self.struct_attributes.is_empty()
    }

    pub fn extract_abort_info_legacy(&self, code: u64) -> Option<AbortInfo> {
        self.error_map
            .get(&(code & 0xFFF))
            .or_else(|| self.error_map.get(&code))
            .map(|descr| AbortInfo {
                reason_name: descr.code_name.clone(),
                description: descr.code_description.clone(),
            })
    }

    /// 返回给定 abort code 对应的 abort info（如果存在）。
    ///
    /// 查找时先尝试完整错误码；若高 5 字节为 0，再回退到低 2 字节的 reason。
    /// 这会跳过 `UNSPECIFIED_ABORT_CODE` 等编译器生成的错误码，因为它们高 5 字节非 0，
    /// 且不对应用户定义错误。
    pub fn extract_abort_info(&self, code: u64) -> Option<AbortInfo> {
        self.error_map
            .get(&code)
            .or_else(|| {
                // 仅对 canonical std::error code（高 5 字节为 0）提取 reason。
                if code >> 24 == 0 {
                    let reason = code & 0xFFFF;
                    self.error_map.get(&reason)
                } else {
                    None
                }
            })
            .map(|descr| AbortInfo {
                reason_name: descr.code_name.clone(),
                description: descr.code_description.clone(),
            })
    }
}

/// 检查模块复杂度是否仍在 metadata 校验预算内。
fn check_module_complexity(module: &CompiledModule) -> Result<(), MetaDataValidationError> {
    let mut meter: usize = 0;
    for sig in module.signatures() {
        for tok in &sig.0 {
            check_sigtok_complexity(module, &mut meter, tok)?
        }
    }
    for handle in module.function_handles() {
        check_ident_complexity(module, &mut meter, handle.name)?;
        for tok in &safe_get_table(module.signatures(), handle.parameters.0)?.0 {
            check_sigtok_complexity(module, &mut meter, tok)?
        }
        for tok in &safe_get_table(module.signatures(), handle.return_.0)?.0 {
            check_sigtok_complexity(module, &mut meter, tok)?
        }
    }
    for handle in module.struct_handles() {
        check_ident_complexity(module, &mut meter, handle.name)?;
    }
    for def in module.struct_defs() {
        match &def.field_information {
            StructFieldInformation::Native => {},
            StructFieldInformation::Declared(fields) => {
                for field in fields {
                    check_ident_complexity(module, &mut meter, field.name)?;
                    check_sigtok_complexity(module, &mut meter, &field.signature.0)?
                }
            },
            StructFieldInformation::DeclaredVariants(variants) => {
                for variant in variants {
                    check_ident_complexity(module, &mut meter, variant.name)?;
                    for field in &variant.fields {
                        check_ident_complexity(module, &mut meter, field.name)?;
                        check_sigtok_complexity(module, &mut meter, &field.signature.0)?
                    }
                }
            },
        }
    }
    for def in module.function_defs() {
        if let Some(unit) = &def.code {
            for tok in &safe_get_table(module.signatures(), unit.locals.0)?.0 {
                check_sigtok_complexity(module, &mut meter, tok)?
            }
        }
    }
    Ok(())
}

// 以非递归方式遍历 signature token 的节点；所有子节点都交由 iterator 展开处理。
fn check_sigtok_complexity(
    module: &CompiledModule,
    meter: &mut usize,
    tok: &SignatureToken,
) -> Result<(), MetaDataValidationError> {
    for node in tok.preorder_traversal() {
        // 统计当前节点成本。
        *meter = meter.saturating_add(NODE_COST);
        match node {
            SignatureToken::Struct(idx) | SignatureToken::StructInstantiation(idx, _) => {
                let shandle = safe_get_table(module.struct_handles(), idx.0)?;
                let mhandle = safe_get_table(module.module_handles(), shandle.module.0)?;
                // 统计相关标识符大小。
                check_ident_complexity(module, meter, shandle.name)?;
                check_ident_complexity(module, meter, mhandle.name)?
            },
            _ => {},
        }
        check_budget(*meter)?
    }
    Ok(())
}

fn check_ident_complexity(
    module: &CompiledModule,
    meter: &mut usize,
    idx: IdentifierIndex,
) -> Result<(), MetaDataValidationError> {
    *meter = meter.saturating_add(
        safe_get_table(module.identifiers(), idx.0)?
            .len()
            .saturating_mul(IDENT_CHAR_COST),
    );
    check_budget(*meter)
}

fn safe_get_table<A>(table: &[A], idx: TableIndex) -> Result<&A, MetaDataValidationError> {
    let idx = idx as usize;
    if idx < table.len() {
        Ok(&table[idx])
    } else {
        Err(MetaDataValidationError::Malformed(
            MalformedError::IndexOutOfRange,
        ))
    }
}

fn check_budget(meter: usize) -> Result<(), MetaDataValidationError> {
    let mut budget = COMPLEXITY_BUDGET;
    if cfg!(feature = "testing") {
        if let Ok(b) = env::var("METADATA_BUDGET_CAL") {
            budget = b.parse::<usize>().unwrap()
        }
    }
    if meter > budget {
        Err(MetaDataValidationError::Malformed(
            MalformedError::ModuleTooComplex,
        ))
    } else {
        Ok(())
    }
}

/// 开发者为 entry function 指定的 randomness 消耗选项。
///
/// 示例：`#[randomness(max_gas = 99999)]`、`#[randomness]`。
#[derive(Default)]
pub struct RandomnessAnnotation {
    pub max_gas: Option<u64>,
}

impl RandomnessAnnotation {
    pub fn new(max_gas: Option<u64>) -> Self {
        Self { max_gas }
    }
}

#[derive(Debug, Eq, PartialEq)]
pub enum ResourceGroupScope {
    Global,
    Address,
    Module,
}

impl ResourceGroupScope {
    pub fn is_less_strict(&self, other: &ResourceGroupScope) -> bool {
        match self {
            ResourceGroupScope::Global => other != self,
            ResourceGroupScope::Address => other == &ResourceGroupScope::Module,
            ResourceGroupScope::Module => false,
        }
    }

    pub fn are_equal_envs(&self, resource: &StructEnv, group: &StructEnv) -> bool {
        match self {
            ResourceGroupScope::Global => true,
            ResourceGroupScope::Address => {
                resource.module_env.get_name().addr() == group.module_env.get_name().addr()
            },
            ResourceGroupScope::Module => {
                resource.module_env.get_name() == group.module_env.get_name()
            },
        }
    }

    pub fn are_equal_module_ids(&self, resource: &ModuleId, group: &ModuleId) -> bool {
        match self {
            ResourceGroupScope::Global => true,
            ResourceGroupScope::Address => resource.address() == group.address(),
            ResourceGroupScope::Module => resource == group,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            ResourceGroupScope::Global => "global",
            ResourceGroupScope::Address => "address",
            ResourceGroupScope::Module => "module_",
        }
    }
}

impl FromStr for ResourceGroupScope {
    type Err = ResourceGroupScopeError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "global" => Ok(ResourceGroupScope::Global),
            "address" => Ok(ResourceGroupScope::Address),
            "module_" => Ok(ResourceGroupScope::Module),
            _ => Err(ResourceGroupScopeError(s.to_string())),
        }
    }
}

#[derive(Debug, Error)]
#[error("Invalid resource group scope: {0}")]
pub struct ResourceGroupScopeError(String);

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_is_less_strict() {
        let less_strict = [
            (ResourceGroupScope::Global, ResourceGroupScope::Address),
            (ResourceGroupScope::Global, ResourceGroupScope::Module),
            (ResourceGroupScope::Address, ResourceGroupScope::Module),
        ];
        for (scope, other_scope) in less_strict {
            assert!(scope.is_less_strict(&other_scope));
        }

        let more_or_as_strict = [
            (ResourceGroupScope::Global, ResourceGroupScope::Global),
            (ResourceGroupScope::Address, ResourceGroupScope::Global),
            (ResourceGroupScope::Address, ResourceGroupScope::Address),
            (ResourceGroupScope::Module, ResourceGroupScope::Global),
            (ResourceGroupScope::Module, ResourceGroupScope::Address),
            (ResourceGroupScope::Module, ResourceGroupScope::Module),
        ];
        for (scope, other_scope) in more_or_as_strict {
            assert!(!scope.is_less_strict(&other_scope));
        }
    }

    #[test]
    fn test_are_equal_module_ids() {
        let id = |s: &str| -> ModuleId { ModuleId::from_str(s).unwrap() };

        let global_scope = ResourceGroupScope::Global;
        assert!(global_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::foo")));
        assert!(global_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::bar")));
        assert!(global_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::foo")));
        assert!(global_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::bar")));

        let address_scope = ResourceGroupScope::Address;
        assert!(address_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::foo")));
        assert!(address_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::bar")));
        assert!(!address_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::foo")));
        assert!(!address_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::bar")));

        let module_scope = ResourceGroupScope::Module;
        assert!(module_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::foo")));
        assert!(!module_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x1::bar")));
        assert!(!module_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::foo")));
        assert!(!module_scope.are_equal_module_ids(&id("0x1::foo"), &id("0x2::bar")));
    }
}
