// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

// 注意：这里使用 self_update crate 安装或更新额外 binary。

mod aptos;
mod helpers;
mod move_mutation_test;
mod movefmt;
mod prover_dependencies;
mod prover_dependency_installer;
mod tool;
mod update_helper;

use crate::common::types::CliTypedResult;
use anyhow::{anyhow, Context, Result};
pub use helpers::get_additional_binaries_dir;
pub use movefmt::get_movefmt_path;
use self_update::{update::ReleaseUpdate, version::bump_is_greater, Status};
pub use tool::UpdateTool;

/// 实现该 trait 的类型可以更新 binary。
trait BinaryUpdater {
    /// 用于只检查版本而不更新
    fn check(&self) -> bool;

    /// 仅用于打印给用户的消息。
    fn pretty_name(&self) -> String;

    /// 返回是否需要更新的信息。
    fn get_update_info(&self) -> Result<UpdateRequiredInfo>;

    /// 从 self_update crate 构建 updater。
    fn build_updater(&self, info: &UpdateRequiredInfo) -> Result<Box<dyn ReleaseUpdate>>;

    /// 更新 binary；对额外 binary 来说，如果不存在则安装。
    fn update(&self) -> CliTypedResult<String> {
        // 确认是否需要更新。
        let info = self
            .get_update_info()
            .context("Failed to check if we need to update")?;
        if !info.update_required()? {
            return Ok(format!("Already up to date (v{})", info.target_version));
        }

        // 构建 updater。
        let updater = self.build_updater(&info)?;

        // 更新 binary。
        let result = updater
            .update()
            .map_err(|e| anyhow!("Failed to update {}: {:#}", self.pretty_name(), e))?;

        let message = match result {
            Status::UpToDate(_) => unreachable!("We should have caught this already"),
            Status::Updated(_) => match info.current_version {
                Some(current_version) => format!(
                    "Successfully updated {} from v{} to v{}",
                    self.pretty_name(),
                    current_version,
                    info.target_version
                ),
                None => {
                    format!(
                        "Successfully installed {} v{}",
                        self.pretty_name(),
                        info.target_version
                    )
                },
            },
        };

        Ok(message)
    }
}

/// 用于判断是否需要更新的信息。提供给该 struct 的版本不应带任何前缀，
/// 应仅为版本号，例如 2.5.0，而不是 aptos-cli-v2.5.0。
#[derive(Debug)]
pub struct UpdateRequiredInfo {
    pub current_version: Option<String>,
    pub target_version: String,
}

impl UpdateRequiredInfo {
    pub fn update_required(&self) -> Result<bool> {
        match self.current_version {
            Some(ref current_version) => {
                // 版本比较时忽略 ".beta" 或 ".rc"，
                // 因为 bump_is_greater 只支持比较 `x.y.z`
                // 结果是 `1.0.0.rc1` 无法更新到 `1.0.0.rc2`
                let target_version = if self.target_version.ends_with(".beta") {
                    &self.target_version[0..self.target_version.len() - 5]
                } else if self.target_version.ends_with(".rc") {
                    &self.target_version[0..self.target_version.len() - 3]
                } else {
                    &self.target_version
                };
                bump_is_greater(current_version, target_version).context(
                    "Failed to compare current and latest CLI versions, please update manually",
                )
            },
            None => Ok(true),
        }
    }
}

async fn update_binary<Updater: BinaryUpdater + Sync + Send + 'static>(
    updater: Updater,
) -> CliTypedResult<String> {
    let name = updater.pretty_name();
    if updater.check() {
        let info = tokio::task::spawn_blocking(move || updater.get_update_info())
            .await
            .context(format!("Failed to check {} version", name))??;
        if info.current_version.unwrap_or_default() != info.target_version {
            return Ok(format!("Update is available ({})", info.target_version));
        }

        return Ok(format!("Already up to date ({})", info.target_version));
    }

    tokio::task::spawn_blocking(move || updater.update())
        .await
        .context(format!("Failed to install or update {}", name))?
}
