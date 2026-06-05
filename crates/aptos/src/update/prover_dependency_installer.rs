// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{BinaryUpdater, UpdateRequiredInfo};
use crate::update::{
    prover_dependencies::{REPO_NAME, REPO_OWNER},
    update_helper::{build_updater, get_path},
};
use anyhow::{Context, Result};
use self_update::update::ReleaseUpdate;
use std::path::PathBuf;

/// 更新 Prover dependency。
#[derive(Debug)]
pub struct DependencyInstaller {
    /// 该 binary 名称，例如 `boogie` 或 `z3`
    pub binary_name: String,

    /// 实际 executable 名称，例如 Windows 上的 `boogie.exe`
    pub exe_name: String,

    /// 要更新的环境变量
    pub env_var: String,

    /// 工具在版本号前输出的字符串
    pub version_match_string: String,

    /// 传给命令的 option 字符串，例如 "/" 或 "--"
    pub version_option_string: String,

    /// 要安装的版本
    pub target_version: String,

    /// 安装 binary 的目录
    pub install_dir: Option<PathBuf>,

    /// 是否检查是否有新版本可用
    pub check: bool,

    /// 对所有 yes/no 提示假设为 yes
    pub assume_yes: bool,
}

impl DependencyInstaller {
    fn extract_version(&self, input: &str) -> String {
        use regex::Regex;
        let version_format = format!(r"{}{}", self.version_match_string, r"\d+\.\d+\.\d+");
        let re = Regex::new(&version_format).unwrap();
        if let Some(caps) = re.captures(input) {
            let version = caps.get(0).unwrap().as_str().to_string();
            return version
                .trim_start_matches(&self.version_match_string)
                .to_string();
        }
        String::new()
    }

    pub fn get_path(&self) -> Result<PathBuf> {
        get_path(
            &self.binary_name,
            &self.env_var,
            &self.binary_name,
            &self.exe_name,
            false,
        )
    }
}

impl BinaryUpdater for DependencyInstaller {
    fn check(&self) -> bool {
        self.check
    }

    fn pretty_name(&self) -> String {
        self.binary_name.clone()
    }

    /// 返回是否需要更新的信息。
    fn get_update_info(&self) -> Result<UpdateRequiredInfo> {
        // 获取当前版本（如果存在）。
        let dependency_path = self.get_path();
        let current_version = match dependency_path {
            Ok(path) if path.exists() => {
                let output = std::process::Command::new(path)
                    .arg(format!("{}version", self.version_option_string))
                    .output()
                    .context("Failed to get current version")?;
                let stdout = String::from_utf8(output.stdout)
                    .context("Failed to parse current version as UTF-8")?;
                let version = self.extract_version(&stdout);
                if !version.is_empty() {
                    Some(version)
                } else {
                    None
                }
            },
            _ => None,
        };

        Ok(UpdateRequiredInfo {
            current_version,
            target_version: self.target_version.trim_start_matches('v').to_string(),
        })
    }

    fn build_updater(&self, info: &UpdateRequiredInfo) -> Result<Box<dyn ReleaseUpdate>> {
        build_updater(
            info,
            self.install_dir.clone(),
            REPO_OWNER.to_string(),
            REPO_NAME.to_string(),
            &self.binary_name,
            "unknown-linux-gnu",
            "apple-darwin",
            "windows",
            self.assume_yes,
        )
    }
}
