// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use shadow_rs::{is_release, shadow};
use std::collections::BTreeMap;

/// 构建信息 map 使用的 key。
pub const BUILD_BRANCH: &str = "build_branch";
pub const BUILD_CARGO_VERSION: &str = "build_cargo_version";
pub const BUILD_CLEAN_CHECKOUT: &str = "build_clean_checkout";
pub const BUILD_COMMIT_HASH: &str = "build_commit_hash";
pub const BUILD_TAG: &str = "build_tag";
pub const BUILD_TIME: &str = "build_time";
pub const BUILD_OS: &str = "build_os";
pub const BUILD_PKG_VERSION: &str = "build_pkg_version";
pub const BUILD_RUST_CHANNEL: &str = "build_rust_channel";
pub const BUILD_RUST_VERSION: &str = "build_rust_version";
pub const BUILD_IS_RELEASE_BUILD: &str = "build_is_release_build";
pub const BUILD_PROFILE_NAME: &str = "build_profile_name";
pub const BUILD_USING_TOKIO_UNSTABLE: &str = "build_using_tokio_unstable";

/// 返回构建期可见的 build information。
/// 推荐优先使用该宏，而不是 `get_build_information` 函数，
/// 因为该宏会把调用方 crate 的 package version 纳入返回的 map。
#[macro_export]
macro_rules! build_information {
    () => {{
        let mut build_information = aptos_build_info::get_build_information();

        build_information.insert(
            aptos_build_info::BUILD_PKG_VERSION.into(),
            env!("CARGO_PKG_VERSION").into(),
        );

        build_information
    }};
}

/// 已知获取 build profile name 的方式是查看 `OUT_DIR` 环境变量中的路径：
/// 链接：https://stackoverflow.com/a/73603419/3846032。
/// 该环境变量在编译期设置，因此这里使用 `std::env!`。
///
/// 警告：对 `dev`、`test` 和 `bench` profile，该方法不会返回预期值。
/// 更多细节见上面的 SO 链接。
fn get_build_profile_name() -> String {
    // 路径倒数第 3 段（按 1 开始计数）总是 profile name。
    // 例如 /code/core/target/debug/build/aptos-build-info-9f91ba6f99d7a061/out
    std::env!("OUT_DIR")
        .split(std::path::MAIN_SEPARATOR)
        .nth_back(3)
        .unwrap_or("unknown")
        .to_string()
}

/// 返回构建期可见的 build information。
/// 注意：推荐使用 `build_information` 宏，因为该方法不会返回调用方的 build package version。
pub fn get_build_information() -> BTreeMap<String, String> {
    shadow!(build);

    let mut build_information = BTreeMap::new();

    // 从 shadow_rs crate 获取 Git metadata。
    // 适用于 cargo 可访问 .git 目录的 native build。
    build_information.insert(BUILD_BRANCH.into(), build::BRANCH.into());
    build_information.insert(BUILD_CARGO_VERSION.into(), build::CARGO_VERSION.into());
    build_information.insert(BUILD_CLEAN_CHECKOUT.into(), build::GIT_CLEAN.to_string());
    build_information.insert(BUILD_COMMIT_HASH.into(), build::COMMIT_HASH.into());
    build_information.insert(BUILD_TAG.into(), build::TAG.into());
    build_information.insert(BUILD_TIME.into(), build::BUILD_TIME.into());
    build_information.insert(BUILD_OS.into(), build::BUILD_OS.into());
    build_information.insert(BUILD_RUST_CHANNEL.into(), build::RUST_CHANNEL.into());
    build_information.insert(BUILD_RUST_VERSION.into(), build::RUST_VERSION.into());

    // 编译信息。
    build_information.insert(BUILD_IS_RELEASE_BUILD.into(), is_release().to_string());
    build_information.insert(BUILD_PROFILE_NAME.into(), get_build_profile_name());
    build_information.insert(
        BUILD_USING_TOKIO_UNSTABLE.into(),
        std::env!("USING_TOKIO_UNSTABLE").to_string(),
    );

    // 从构建期设置的环境变量获取 Git metadata。
    // 适用于 cargo 无法访问 .git 目录的 docker build，或用于覆盖 shadow_rs 提供的信息。
    if let Ok(git_sha) = std::env::var("GIT_SHA") {
        build_information.insert(BUILD_COMMIT_HASH.into(), git_sha);
    }

    if let Ok(git_branch) = std::env::var("GIT_BRANCH") {
        build_information.insert(BUILD_BRANCH.into(), git_branch);
    }

    if let Ok(git_tag) = std::env::var("GIT_TAG") {
        build_information.insert(BUILD_TAG.into(), git_tag);
    }

    if let Ok(build_date) = std::env::var("BUILD_DATE") {
        build_information.insert(BUILD_TIME.into(), build_date);
    }

    build_information
}

pub fn get_git_hash() -> String {
    // 由于 Docker build 没有 git 目录，因此需要通过该变量提供。
    // 否则 shadow 会给出正确的 commit hash。
    if let Ok(git_sha) = std::env::var("GIT_SHA") {
        git_sha
    } else {
        shadow!(build);
        build::COMMIT_HASH.into()
    }
}

#[cfg(test)]
mod tests {
    use crate::*;

    #[test]
    fn test_get_build_information_env_override() {
        let commit_hash = String::from("COMMIT-HASH-1");
        let build_branch = String::from("branch-1");
        let build_tag = String::from("release-1");

        // TODO: 审计环境变量访问是否只发生在单线程代码中。
        unsafe {
            std::env::set_var("GIT_SHA", commit_hash.clone());
            std::env::set_var("GIT_BRANCH", build_branch.clone());
            std::env::set_var("GIT_TAG", build_tag.clone());
        }

        let info = get_build_information();

        assert!(info.contains_key(BUILD_COMMIT_HASH));
        assert_eq!(info.get(BUILD_COMMIT_HASH), Some(&commit_hash));

        assert!(info.contains_key(BUILD_BRANCH));
        assert_eq!(info.get(BUILD_BRANCH), Some(&build_branch));

        assert!(info.contains_key(BUILD_TAG));
        assert_eq!(info.get(BUILD_TAG), Some(&build_tag));
    }
}
