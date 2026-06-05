// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::entry_point_trait::PreBuiltPackages;
use aptos_framework::{
    chunked_publish::{
        chunk_package_and_create_payloads, default_large_packages_module_address, PublishType,
        CHUNK_SIZE_IN_BYTES,
    },
    natives::code::PackageMetadata,
};
use aptos_sdk::{
    bcs,
    move_types::{identifier::Identifier, language_storage::ModuleId},
    transaction_builder::aptos_stdlib,
    types::{
        account_address::AccountAddress,
        chain_id::ChainId,
        transaction::{Script, TransactionPayload},
        vm::module_metadata::{
            get_metadata_from_compiled_code, KnownAttribute, APTOS_METADATA_KEY,
            APTOS_METADATA_KEY_V1,
        },
    },
};
use move_binary_format::{
    access::ModuleAccess,
    file_format::{CompiledScript, FunctionHandleIndex, IdentifierIndex, SignatureToken},
    CompiledModule,
};
use move_core_types::language_storage::pseudo_script_module_id;
use rand::{rngs::StdRng, Rng};

// 跟踪单个 publisher 的信息，用于区分该 publisher 已发布 package 的版本和随机化函数数量。
#[derive(Clone, Debug)]
struct PublisherInfo {
    publisher: AccountAddress,
    #[allow(dead_code)]
    suffix: u64,
    fn_count: usize,
}

// 针对一个 package 跟踪所有 publisher，用于决定后续是升级已有 package 还是创建新后缀。
#[derive(Clone, Debug)]
struct PackageTracker {
    publishers: Vec<PublisherInfo>,
    suffix: u64,
    package: Package,
}

impl PackageTracker {
    fn find_info(&self, publisher: &AccountAddress) -> Option<usize> {
        self.publishers
            .iter()
            .position(|info| &info.publisher == publisher)
    }
}

// 保存当前 workload 可用的 package，并按 publisher 选择应发布的具体 package 实例。
#[derive(Clone, Debug)]
pub struct PackageHandler {
    packages: Vec<PackageTracker>,
    is_simple: bool,
}

impl PackageHandler {
    pub fn new(pre_built: &'static dyn PreBuiltPackages, name: &str) -> Self {
        let packages = vec![PackageTracker {
            publishers: vec![],
            suffix: 0,
            package: Package::by_name(pre_built, name),
        }];
        PackageHandler {
            packages,
            is_simple: name == "simple",
        }
    }

    // 返回下一次要发布的 `Package`。package 按 publisher 跟踪：同一 `LocalAccount`
    // 再次发布会视为升级已有 package；新的 publisher 会生成带新 suffix 的 package。
    pub fn pick_package(&mut self, rng: &mut StdRng, publisher_address: AccountAddress) -> Package {
        let idx = rng.gen_range(0usize, self.packages.len());
        let tracker = self
            .packages
            .get_mut(idx)
            .expect("PackageTracker must exisit");
        let (idx, version) = match tracker.find_info(&publisher_address) {
            Some(idx) => (idx, true),
            None => {
                let fn_count = rng.gen_range(0usize, 30usize);
                tracker.publishers.push(PublisherInfo {
                    publisher: publisher_address,
                    suffix: tracker.suffix,
                    fn_count,
                });
                tracker.suffix += 1;
                (tracker.publishers.len() - 1, false)
            },
        };
        let mut package = tracker.package.update(tracker.publishers[idx].publisher);
        if self.is_simple {
            if version {
                update_simple_move_version(package.get_mut_module("simple"));
            }
            scramble_simple_move(
                package.get_mut_module("simple"),
                tracker.publishers[idx].fn_count,
                rng,
            );
        }
        package
    }
}

// publisher 代码认识的 package 枚举；当前压测路径只需要 Simple。
#[derive(Clone, Debug)]
pub enum Package {
    Simple {
        /// `(module_name, compiled_module, binary_format_version)`。
        modules: Vec<(String, CompiledModule, u32)>,
        metadata: PackageMetadata,
        script: Option<CompiledScript>,
    },
}

impl Package {
    pub fn by_name(pre_built: &'static dyn PreBuiltPackages, name: &str) -> Self {
        let modules = pre_built.package_modules(name);
        let metadata = pre_built.package_metadata(name);
        let script = pre_built.package_script(name);
        Self::Simple {
            modules,
            metadata,
            script,
        }
    }

    pub fn script(&self, publisher: AccountAddress) -> TransactionPayload {
        match self {
            Self::Simple {
                script: script_opt, ..
            } => {
                let mut script = script_opt
                    .clone()
                    .expect("Script not defined for wanted package");
                assert_ne!(publisher, *pseudo_script_module_id().address());

                // 确保 script 依赖指向本次发布的 module。Compiler V2 会加入
                // `pseudo_script_module_id()`，该地址不应被替换。
                assert_eq!(script.address_identifiers.len(), 2);
                for address in &mut script.address_identifiers {
                    if address != pseudo_script_module_id().address() {
                        *address = publisher;
                    }
                }

                let mut code = vec![];
                script.serialize(&mut code).expect("Script must serialize");
                TransactionPayload::Script(Script::new(code, vec![], vec![]))
            },
        }
    }

    // 基于原始 package 生成面向指定 publisher 的副本，并替换模块地址/metadata 依赖。
    pub fn update(&self, publisher: AccountAddress) -> Self {
        match self {
            Self::Simple {
                modules,
                metadata,
                script,
            } => {
                let (new_modules, metadata) = update(modules, metadata, publisher);
                Self::Simple {
                    modules: new_modules,
                    metadata,
                    script: script.clone(),
                }
            },
        }
    }

    pub fn get_publish_args(&self) -> (Vec<u8>, Vec<Vec<u8>>) {
        match self {
            Self::Simple {
                modules, metadata, ..
            } => {
                let metadata_serialized =
                    bcs::to_bytes(metadata).expect("PackageMetadata must serialize");
                let mut code: Vec<Vec<u8>> = vec![];
                for (_, module, binary_format_version) in modules {
                    let mut module_code: Vec<u8> = vec![];
                    module
                        .serialize_for_version(Some(*binary_format_version), &mut module_code)
                        .expect("Module must serialize");
                    code.push(module_code);
                }
                (metadata_serialized, code)
            },
        }
    }

    // 返回发布当前 package 所需的 transaction payload；过大时使用 chunked publish。
    pub fn publish_transaction_payload(&self, chain_id: &ChainId) -> Vec<TransactionPayload> {
        let (metadata_serialized, code) = self.get_publish_args();

        if metadata_serialized.len() + code.iter().map(|v| v.len()).sum::<usize>()
            > CHUNK_SIZE_IN_BYTES
        {
            chunk_package_and_create_payloads(
                metadata_serialized,
                code,
                PublishType::AccountDeploy,
                None,
                AccountAddress::from_str_strict(default_large_packages_module_address(chain_id))
                    .unwrap(),
                CHUNK_SIZE_IN_BYTES,
            )
        } else {
            vec![aptos_stdlib::code_publish_package_txn(
                metadata_serialized,
                code,
            )]
        }
    }

    pub fn get_module_id(&self, module_name: &str) -> ModuleId {
        match self {
            Self::Simple { modules, .. } => {
                for (name, module, _) in modules {
                    if name == module_name {
                        return module.self_id();
                    }
                }
                panic!("Module for {} not found", module_name);
            },
        }
    }

    pub fn get_mut_module(&mut self, module_name: &str) -> &mut CompiledModule {
        match self {
            Self::Simple { modules, .. } => {
                for (name, module, _) in modules {
                    if name == module_name {
                        return module;
                    }
                }
                panic!("Module for {} not found", module_name);
            },
        }
    }
}

fn update(
    modules: &[(String, CompiledModule, u32)],
    metadata: &PackageMetadata,
    publisher: AccountAddress,
) -> (Vec<(String, CompiledModule, u32)>, PackageMetadata) {
    let mut new_modules = Vec::new();
    let original_address = get_module_address(&modules[0].1);
    for (original_name, module, binary_format_version) in modules {
        assert_eq!(original_address, get_module_address(module));

        let mut new_module = module.clone();

        for i in 0..new_module.address_identifiers.len() {
            if new_module.address_identifiers[i] == original_address {
                let _ = std::mem::replace(&mut new_module.address_identifiers[i], publisher);
            }
        }

        for constant in new_module.constant_pool.iter_mut() {
            if constant.type_ == SignatureToken::Address
                && original_address == AccountAddress::from_bytes(constant.data.clone()).unwrap()
            {
                constant.data.swap_with_slice(&mut publisher.to_vec());
            }
        }

        if let Some(mut metadata) = get_metadata_from_compiled_code(&new_module) {
            metadata
                .struct_attributes
                .iter_mut()
                .for_each(|(_, attrs)| {
                    attrs.iter_mut().for_each(|attr| {
                        if let Some(member) = attr.get_resource_group_member() {
                            if member.module_id().address() == &original_address {
                                let new_full_name = format!(
                                    "{}::{}::{}",
                                    publisher.to_standard_string(),
                                    member.module,
                                    member.name
                                );
                                let _ = std::mem::replace(
                                    attr,
                                    KnownAttribute::resource_group_member(new_full_name),
                                );
                            }
                        }
                    });
                });
            let mut count = 0;
            new_module.metadata.iter_mut().for_each(|metadata_holder| {
                if metadata_holder.key == APTOS_METADATA_KEY_V1
                    || metadata_holder.key == APTOS_METADATA_KEY
                {
                    metadata_holder.value =
                        bcs::to_bytes(&metadata).expect("Metadata must serialize");
                    count += 1;
                }
            });
            assert!(count == 1, "{:?}", new_module.metadata);
        }

        new_modules.push((original_name.clone(), new_module, *binary_format_version));
    }
    let mut metadata = metadata.clone();
    for dep in &mut metadata.deps {
        if dep.account == original_address {
            dep.account = publisher;
        }
    }
    (new_modules, metadata)
}

fn get_module_address(module: &CompiledModule) -> AccountAddress {
    let module_handle = module
        .module_handles
        .get(module.self_handle_idx().0 as usize)
        .expect("ModuleId for self must exists");
    let original_address_idx = module_handle.address.0;
    module.address_identifiers[original_address_idx as usize]
}

//
// 加载并扰动原始 package 的 helper。
//

fn update_simple_move_version(module: &mut CompiledModule) {
    // 修改 Simple.move 中的 `const COUNTER_STEP`；常量池里唯一的 u64 就是该值。
    for constant in &mut module.constant_pool {
        if constant.type_ == SignatureToken::U64 {
            let mut v: u64 = bcs::from_bytes(&constant.data).expect("U64 must deserialize");
            v += 1;
            constant.data = bcs::to_bytes(&v).expect("U64 must serialize");
            break;
        }
    }
}

fn scramble_simple_move(module: &mut CompiledModule, fn_count: usize, rng: &mut StdRng) {
    // 修改 Simple.move 中的 `const RANDOM`；常量池里唯一的 vector<u64> 就是该值。
    let const_len = rng.gen_range(0usize, 5000usize);
    let mut v = Vec::<u64>::with_capacity(const_len);
    for i in 0..const_len {
        v.push(i as u64);
    }
    // 遍历 module.constant_pool 并替换随机数组常量。
    for constant in &mut module.constant_pool {
        if constant.type_ == SignatureToken::Vector(Box::new(SignatureToken::U64)) {
            constant.data = bcs::to_bytes(&v).expect("U64 vector must serialize");
            break;
        }
    }

    // 找到 Simple.move 中的 copy_pasta* 函数，并按 fn_count 复制出多个变体。
    let mut def = None;
    let mut handle = None;
    let mut func_name = String::new();
    for func_def in &module.function_defs {
        let func_handle = &module.function_handles[func_def.function.0 as usize];
        let name = module.identifiers[func_handle.name.0 as usize].as_str();
        if name.starts_with("copy_pasta") {
            def = Some(func_def.clone());
            handle = Some(func_handle.clone());
            func_name = String::from(name);
            break;
        }
    }
    if let Some(fd) = def {
        for suffix in 0..fn_count {
            let mut func_handle = handle.clone().expect("Handle must be defined");
            let mut func_def = fd.clone();
            let mut name = func_name.clone();
            name.push_str(suffix.to_string().as_str());
            module
                .identifiers
                .push(Identifier::new(name.as_str()).expect("Identifier name must be valid"));
            func_handle.name = IdentifierIndex((module.identifiers.len() - 1) as u16);
            module.function_handles.push(func_handle);
            func_def.function = FunctionHandleIndex((module.function_handles.len() - 1) as u16);
            module.function_defs.push(func_def);
        }
    }
}
