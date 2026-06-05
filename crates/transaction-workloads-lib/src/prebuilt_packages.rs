// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 本文件由脚本生成，请勿手动修改逻辑。
//
// 需要更新时运行 `testsuite/benchmark-workloads/generate.py`。

use aptos_sdk::bcs;
use aptos_transaction_generator_lib::{
    entry_point_trait::PreBuiltPackages, publishing::prebuild_packages::PrebuiltPackagesBundle,
};
use once_cell::sync::Lazy;

/// 所有预构建 package 的序列化字节。
#[rustfmt::skip]
const PREBUILT_BUNDLE_BYTES: &[u8] =
    include_bytes!(concat!(env!("CARGO_MANIFEST_DIR"), "/prebuilt.mpb"));

/// 反序列化后的预构建数据；每个 package 存储 package metadata、compiled module 和 script。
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
