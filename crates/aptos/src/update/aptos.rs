// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 这里的 self_update crate 默认假设 release 按 crate name、version 和 target triple
// 组成的特定格式命名。我们的 release 不采用这种格式，其中还包含 CLI 之外的内容，
// 且不会为所有主要 target triple 构建。因此需要先自行判断最新 CLI 版本，
// 并根据当前 OS 决定下载哪个 binary，然后再交给该 library 处理其余更新流程。

use super::{update_binary, BinaryUpdater, UpdateRequiredInfo};
use crate::common::{
    types::{CliCommand, CliTypedResult, PromptOptions},
    utils::cli_build_information,
};
use anyhow::{anyhow, Context, Result};
use aptos_build_info::BUILD_OS;
use async_trait::async_trait;
use clap::Parser;
use self_update::{
    backends::github::{ReleaseList, Update},
    cargo_crate_version,
    update::ReleaseUpdate,
};

/// 更新 CLI 本身
///
/// 这可用于将 CLI 更新到最新版本。若 CLI 是通过安装脚本安装，
/// 或通过直接下载 binary 安装，此命令会很有用。
#[derive(Debug, Parser)]
pub struct AptosUpdateTool {
    /// 下载 binary 所用 repo 的 owner。
    #[clap(long, default_value = "aptos-labs")]
    repo_owner: String,

    /// 下载 binary 所用 repo 的名称。
    #[clap(long, default_value = "aptos-core")]
    repo_name: String,

    /// 如果设置，则只检查该工具是否有更新，不实际更新
    #[clap(long, default_value_t = false)]
    check: bool,

    #[clap(flatten)]
    pub prompt_options: PromptOptions,
}

impl BinaryUpdater for AptosUpdateTool {
    fn check(&self) -> bool {
        self.check
    }

    fn pretty_name(&self) -> String {
        "Aptos CLI".to_string()
    }

    /// 返回是否需要更新的信息。
    fn get_update_info(&self) -> Result<UpdateRequiredInfo> {
        // 构建用于确定最新 release 的配置。
        let config = ReleaseList::configure()
            .repo_owner(&self.repo_owner)
            .repo_name(&self.repo_name)
            .build()
            .map_err(|e| anyhow!("Failed to build configuration to fetch releases: {:#}", e))?;

        // 获取最近的 release。
        let releases = config
            .fetch()
            .map_err(|e| anyhow!("Failed to fetch releases: {:#}", e))?;

        // 查找最新 CLI release，这里会按 CLI tag 过滤。
        // 如果该 release 不在最近 30 项（默认 API page size）中，
        // 这里会失败。参见 https://github.com/aptos-labs/aptos-core/issues/6411。
        let mut releases = releases.into_iter();
        let latest_release = loop {
            let release = match releases.next() {
                Some(release) => release,
                None => return Err(anyhow!("Failed to find latest CLI release")),
            };
            if release.version.starts_with("aptos-cli-") {
                break release;
            }
        };
        let target_version = latest_release.version.split("-v").last().unwrap();

        // 如果已经是最新版本则提前返回。
        let current_version = cargo_crate_version!();

        Ok(UpdateRequiredInfo {
            current_version: Some(current_version.to_string()),
            target_version: target_version.to_string(),
        })
    }

    fn build_updater(&self, info: &UpdateRequiredInfo) -> Result<Box<dyn ReleaseUpdate>> {
        let installation_method =
            InstallationMethod::from_env().context("Failed to determine installation method")?;
        match installation_method {
            InstallationMethod::Source => {
                return Err(anyhow!(
                    "Detected this CLI was built from source, refusing to update"
                ));
            },
            InstallationMethod::Homebrew => {
                return Err(anyhow!(
                    "Detected this CLI comes from homebrew, use `brew upgrade aptos` instead"
                ));
            },
            InstallationMethod::PackageManager => {
                return Err(anyhow!(
                    "Detected this CLI comes from a package manager, use your package manager to update instead"
                ));
            },
            InstallationMethod::Other => {},
        }

        // 确定应下载的 target。由于 binary release 没有按 target triple 命名，
        // 且也不会专门为所有主要 triple 构建，因此需要归并到实际构建出的某个 binary。
        // 这里根据 CLI 构建时所在的系统判断。
        let build_info = cli_build_information();
        let target = match build_info.get(BUILD_OS).context("Failed to determine build info of current CLI")?.as_str() {
            "linux-x86_64" => "Linux-x86_64",
            "linux-aarch64" => "Linux-aarch64",
            "macos-x86_64" => "macOS-x86_64",
            "macos-aarch64" => "macOS-arm64",
            "windows-x86_64" => "Windows-x86_64",
            wildcard => return Err(anyhow!("Self-updating is not supported on your OS ({}) right now, please download the binary manually", wildcard)),
        };

        let current_version = match &info.current_version {
            Some(version) => version,
            None => unreachable!("current_version should always be Some at this point"),
        };

        // 构建新配置，指示 library 下载上面确定的 target version tag 和 target 对应 binary。
        Update::configure()
            .repo_owner(&self.repo_owner)
            .repo_name(&self.repo_name)
            .bin_name("aptos")
            .current_version(current_version)
            .target_version_tag(&format!("aptos-cli-v{}", info.target_version))
            .target(target)
            .no_confirm(self.prompt_options.assume_yes)
            .build()
            .map_err(|e| anyhow!("Failed to build self-update configuration: {:#}", e))
    }
}

pub enum InstallationMethod {
    Source,
    Homebrew,
    PackageManager,
    Other,
}

impl InstallationMethod {
    pub fn from_env() -> Result<Self> {
        // 根据检测到的安装方式确定更新指引。
        let exe_path = std::env::current_exe()?;
        let installation_method = if exe_path.to_string_lossy().contains("brew") {
            InstallationMethod::Homebrew
        } else if exe_path.to_string_lossy().contains("target") {
            InstallationMethod::Source
        } else if exe_path.to_string_lossy().contains("/usr/bin") {
            InstallationMethod::PackageManager
        } else {
            InstallationMethod::Other
        };
        Ok(installation_method)
    }
}

#[async_trait]
impl CliCommand<String> for AptosUpdateTool {
    fn command_name(&self) -> &'static str {
        "UpdateAptos"
    }

    async fn execute(self) -> CliTypedResult<String> {
        update_binary(self).await
    }
}
