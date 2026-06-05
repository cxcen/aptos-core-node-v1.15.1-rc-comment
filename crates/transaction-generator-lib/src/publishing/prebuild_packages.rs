// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{anyhow, bail};
use aptos_framework::{natives::code::PackageMetadata, BuildOptions, BuiltPackage};
use aptos_sdk::bcs;
use move_package::source_package::std_lib::StdVersion;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    path::{Path, PathBuf},
};

/// 根据当前源码文件位置推导本地 Aptos framework 路径。
///
/// 如果该文件被移动，路径层级假设需要同步更新。
fn get_local_framework_path() -> String {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .map(|p| p.join("aptos-move").join("framework"))
        .expect("framework path")
        .to_string_lossy()
        .to_string()
}

/// 预构建 package，保存 package metadata、compiled module 字节和可选 script 字节。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrebuiltPackage {
    pub metadata: PackageMetadata,
    pub modules: BTreeMap<String, Vec<u8>>,
    pub scripts: Vec<Vec<u8>>,
}

/// 多个预构建 package 的集合，用于压测 workload 运行时按名称查找。
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PrebuiltPackagesBundle {
    pub packages: BTreeMap<String, PrebuiltPackage>,
}

impl PrebuiltPackagesBundle {
    /// 返回指定名称的 package；名称不存在时 panic，因为 workload 配置应在生成阶段保证有效。
    pub fn get_package(&self, package_name: &str) -> &PrebuiltPackage {
        self.packages
            .get(package_name)
            .unwrap_or_else(|| panic!("Package {package_name} does not exist"))
    }
}

/// 构建预置 package 时使用的配置。
#[derive(Debug, Clone)]
pub struct PrebuiltPackageConfig {
    /// 为 true 时使用最新（可能不稳定）的 Move language 版本编译。
    pub latest_language: bool,
    /// 为 true 时使用本地 Aptos framework，而不是默认 std 版本。
    pub use_local_std: bool,
    /// 传给 compiler 的实验性优化开关。
    pub experiments: Vec<String>,
}

impl PrebuiltPackageConfig {
    pub fn new(latest_language: bool, use_local_std: bool, experiments: Vec<String>) -> Self {
        Self {
            latest_language,
            use_local_std,
            experiments,
        }
    }

    /// 将预置 package 配置转换为 `BuiltPackage` 的构建选项。
    pub fn build_options(&self) -> BuildOptions {
        let mut build_options = BuildOptions::move_2();
        build_options.dev = true;
        if self.latest_language {
            build_options = build_options.set_latest_language();
        }
        if self.use_local_std {
            build_options.override_std = Some(StdVersion::Local(get_local_framework_path()));
        }
        for exp in &self.experiments {
            build_options = build_options.with_experiment(exp);
        }
        build_options
    }
}

/// 从给定 package 列表创建 `PrebuiltPackagesBundle`。
///
/// 该函数会将 bundle 序列化到 `base_dir/prebuilt.mpb`，并生成同 crate 内访问这些预构建
/// 数据的 Rust 文件。它只用于构建 benchmark workload 资产，不在运行时重新编译 Move 包。
pub fn create_prebuilt_packages_bundle(
    base_dir: impl AsRef<Path>,
    packages_to_build: Vec<(PathBuf, PrebuiltPackageConfig)>,
    output_rust_file: impl AsRef<Path>,
) -> anyhow::Result<()> {
    // 第一步：构建 package 并保存序列化后的预构建数据。
    let mut packages = BTreeMap::new();

    for (package_path, config) in packages_to_build {
        let package = BuiltPackage::build(package_path, config.build_options())
            .map_err(|err| anyhow!("Failed to build a package: {err:?}"))?;

        let metadata = package.extract_metadata()?;
        let modules = package.module_code_iter().collect();
        let scripts = package.extract_script_code();
        if scripts.len() > 1 {
            bail!("For benchmarks, define 1 script per package to make name resolution easier")
        }

        packages.insert(package.name().to_owned(), PrebuiltPackage {
            metadata,
            modules,
            scripts,
        });
    }

    let bundle = PrebuiltPackagesBundle { packages };
    let bundle_bytes = bcs::to_bytes(&bundle)
        .map_err(|err| anyhow!("Failed to serialize prebuilt packages: {err:?}"))?;
    fs::write(base_dir.as_ref().join("prebuilt.mpb"), bundle_bytes)
        .map_err(|err| anyhow!("Failed to save serialized packages: {err:?}"))?;

    // 第二步：生成访问预构建 package 的 Rust 实现。
    let code = r#"
// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// This file was generated. Do not modify!
//
// To update this code, run `testsuite/benchmark-workloads/generate.py`.

use aptos_sdk::bcs;
use aptos_transaction_generator_lib::{
    entry_point_trait::PreBuiltPackages, publishing::prebuild_packages::PrebuiltPackagesBundle,
};
use once_cell::sync::Lazy;

/// Bytes of all pre-build packages.
#[rustfmt::skip]
const PREBUILT_BUNDLE_BYTES: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/prebuilt.mpb"));

/// Pre-built deserialized data: for each package, stores package metadata, compiled modules and
/// scripts.
#[rustfmt::skip]
static PREBUILT_BUNDLE: Lazy<PrebuiltPackagesBundle> = Lazy::new(|| {
    bcs::from_bytes::<PrebuiltPackagesBundle>(PREBUILT_BUNDLE_BYTES)
        .expect("prebuilt.mpb can be deserialized")
});

#[rustfmt::skip]
#[derive(Debug)]
pub struct PreBuiltPackagesImpl;

#[rustfmt::skip]
impl PreBuiltPackages for PreBuiltPackagesImpl {
    fn package_bundle(&self) -> &PrebuiltPackagesBundle {
        &PREBUILT_BUNDLE
    }
}
"#;

    let mut file = fs::File::create(output_rust_file)
        .map_err(|err| anyhow!("Failed to create output file: {err:?}"))?;
    write!(file, "{}", code.trim_start())?;

    Ok(())
}
