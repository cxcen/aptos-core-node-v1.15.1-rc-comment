// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use super::{update_binary, BinaryUpdater, UpdateRequiredInfo};
use crate::{
    common::types::{CliCommand, CliTypedResult, PromptOptions},
    update::update_helper::{build_updater, get_path},
};
use anyhow::{Context, Result};
use async_trait::async_trait;
use clap::Parser;
use self_update::update::ReleaseUpdate;
use std::path::PathBuf;

const FORMATTER_BINARY_NAME: &str = "movefmt";
const TARGET_FORMATTER_VERSION: &str = "1.5.1";

const FORMATTER_EXE_ENV: &str = "FORMATTER_EXE";
#[cfg(target_os = "windows")]
const FORMATTER_EXE: &str = "movefmt.exe";
#[cfg(not(target_os = "windows"))]
const FORMATTER_EXE: &str = "movefmt";

/// 更新 Movefmt，即用于格式化 Move 代码的工具。
#[derive(Debug, Parser)]
pub struct FormatterUpdateTool {
    /// 下载 binary 所用 repo 的 owner。
    #[clap(long, default_value = "movebit")]
    repo_owner: String,

    /// 下载 binary 所用 repo 的名称。
    #[clap(long, default_value = "movefmt")]
    repo_name: String,

    /// 要安装的版本，例如 1.0.1。请谨慎使用；默认值是已测试为兼容当前
    /// 当前 CLI 版本的版本。
    #[clap(long, default_value = TARGET_FORMATTER_VERSION)]
    target_version: String,

    /// 该 binary 的安装位置。请确保该目录位于 PATH 中。
    /// 若未提供，则放入当前 OS 的标准位置，供 CLI 后续需要该工具时使用。
    #[clap(long)]
    install_dir: Option<PathBuf>,

    /// 如果设置，则只检查该工具是否有更新，不实际更新
    #[clap(long, default_value_t = false)]
    check: bool,

    #[clap(flatten)]
    pub prompt_options: PromptOptions,
}

fn extract_movefmt_version(input: &str) -> String {
    use regex::Regex;
    let re = Regex::new(r"movefmt v\d+\.\d+\.\d+").unwrap();
    if let Some(caps) = re.captures(input) {
        let version = caps.get(0).unwrap().as_str().to_string();
        return version.trim_start_matches("movefmt v").to_string();
    }
    String::new()
}

impl BinaryUpdater for FormatterUpdateTool {
    fn check(&self) -> bool {
        self.check
    }

    fn pretty_name(&self) -> String {
        "movefmt".to_string()
    }

    /// 返回是否需要更新的信息。
    fn get_update_info(&self) -> Result<UpdateRequiredInfo> {
        // 获取当前版本（如果存在）。
        let fmt_path = get_movefmt_path();
        let current_version = match fmt_path {
            Ok(path) => {
                let output = std::process::Command::new(path)
                    .arg("--version")
                    .output()
                    .context("Failed to get current version of movefmt")?;
                let stdout = String::from_utf8(output.stdout)
                    .context("Failed to parse current version of movefmt as UTF-8")?;
                let version = extract_movefmt_version(&stdout);
                if !version.is_empty() {
                    Some(version)
                } else {
                    None
                }
            },
            Err(_) => None,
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
            self.repo_owner.clone(),
            self.repo_name.clone(),
            FORMATTER_BINARY_NAME,
            "unknown-linux-gnu",
            "apple-darwin",
            "windows",
            self.prompt_options.assume_yes,
        )
    }
}

#[async_trait]
impl CliCommand<String> for FormatterUpdateTool {
    fn command_name(&self) -> &'static str {
        "UpdateMovefmt"
    }

    async fn execute(self) -> CliTypedResult<String> {
        update_binary(self).await
    }
}

pub fn get_movefmt_path() -> Result<PathBuf> {
    get_path(
        FORMATTER_BINARY_NAME,
        FORMATTER_EXE_ENV,
        FORMATTER_BINARY_NAME,
        FORMATTER_EXE,
        true,
    )
}
