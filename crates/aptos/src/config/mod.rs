// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    common::{
        types::{
            CliCommand, CliConfig, CliError, CliResult, CliTypedResult, ConfigSearchMode,
            ProfileSummary, APTOS_FOLDER_GIT_IGNORE, CONFIG_FOLDER, GIT_IGNORE,
        },
        utils::{create_dir_if_not_exist, current_dir, read_from_file, write_to_user_only_file},
    },
    genesis::git::{from_yaml, to_yaml},
    Tool,
};
use aptos_cli_common::generate_cli_completions;
use aptos_crypto::ValidCryptoMaterialStringExt;
use async_trait::async_trait;
use clap::{Parser, ValueEnum};
use clap_complete::Shell;
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fmt::Formatter, path::PathBuf, str::FromStr};

/// 与 Aptos CLI 配置交互的命令集合。
///
/// 这些命令只读写本地 CLI 配置，包括 global config、workspace profile 和 shell completion；
/// 除非另有子命令，否则不会访问 REST 或提交交易。
#[derive(Parser)]
pub enum ConfigTool {
    GenerateShellCompletions(GenerateShellCompletions),
    ShowGlobalConfig(ShowGlobalConfig),
    SetGlobalConfig(SetGlobalConfig),
    ShowProfiles(ShowProfiles),
    ShowPrivateKey(ShowPrivateKey),
    RenameProfile(RenameProfile),
    DeleteProfile(DeleteProfile),
}

impl ConfigTool {
    pub async fn execute(self) -> CliResult {
        match self {
            ConfigTool::DeleteProfile(tool) => tool.execute_serialized().await,
            ConfigTool::GenerateShellCompletions(tool) => tool.execute_serialized_success().await,
            ConfigTool::RenameProfile(tool) => tool.execute_serialized().await,
            ConfigTool::SetGlobalConfig(tool) => tool.execute_serialized().await,
            ConfigTool::ShowGlobalConfig(tool) => tool.execute_serialized().await,
            ConfigTool::ShowPrivateKey(tool) => tool.execute_serialized().await,
            ConfigTool::ShowProfiles(tool) => tool.execute_serialized().await,
        }
    }
}

/// 生成 shell completion 文件。
///
/// 该命令只写出 completion 文件；安装方式由具体 shell 决定。
#[derive(Parser)]
pub struct GenerateShellCompletions {
    /// 要生成 completions 的 shell。
    #[clap(long, value_enum, ignore_case = true)]
    shell: Shell,

    /// shell completions 输出文件。
    #[clap(long, value_parser)]
    output_file: PathBuf,
}

#[async_trait]
impl CliCommand<()> for GenerateShellCompletions {
    fn command_name(&self) -> &'static str {
        "GenerateShellCompletions"
    }

    async fn execute(self) -> CliTypedResult<()> {
        generate_cli_completions::<Tool>("aptos", self.shell, self.output_file.as_path())
            .map_err(|err| CliError::IO(self.output_file.display().to_string(), err))
    }
}

/// 设置 global configuration。
///
/// 未提供的配置项不会被修改。
#[derive(Parser, Debug)]
pub struct SetGlobalConfig {
    /// 配置文件的放置和读取位置。
    ///
    /// `Workspace` 会把 `.aptos/` 放在当前目录；`Global` 会把 `.aptos/` 放在用户 home 目录。
    #[clap(long)]
    config_type: Option<ConfigType>,
    /// prompt 的默认响应策略。
    ///
    /// 可选值为 ["yes", "no", "prompt"]；"yes" 等价于带 `--assume-yes` 运行，
    /// "no" 等价于带 `--assume-no` 运行，默认值为 "prompt"。
    #[clap(long)]
    default_prompt_response: Option<PromptResponseType>,
}

#[async_trait]
impl CliCommand<GlobalConfig> for SetGlobalConfig {
    fn command_name(&self) -> &'static str {
        "SetGlobalConfig"
    }

    async fn execute(self) -> CliTypedResult<GlobalConfig> {
        // 先加载已有 global config，再只更新用户显式提供的字段。
        let mut config = GlobalConfig::load()?;

        // 只覆盖命令行中实际列出的配置项。
        if let Some(config_type) = self.config_type {
            config.config_type = Some(config_type);
        }

        if let Some(default_prompt_response) = self.default_prompt_response {
            config.default_prompt_response = default_prompt_response;
        }

        config.save()?;
        config.display()
    }
}

/// 展示指定 profile 的私钥。
#[derive(Parser, Debug)]
pub struct ShowPrivateKey {
    /// 要展示私钥的 profile。
    #[clap(long)]
    profile: String,
}

#[async_trait]
impl CliCommand<String> for ShowPrivateKey {
    fn command_name(&self) -> &'static str {
        "ShowPrivateKey"
    }

    async fn execute(self) -> CliTypedResult<String> {
        let config = CliConfig::load(ConfigSearchMode::CurrentDir)?;

        if let Some(profiles) = &config.profiles {
            if let Some(profile) = profiles.get(&self.profile.clone()) {
                if let Some(private_key) = &profile.private_key {
                    Ok(private_key.to_aip_80_string()?)
                } else {
                    Err(CliError::CommandArgumentError(format!(
                        "Profile {} does not have a private key",
                        self.profile
                    )))
                }
            } else {
                Err(CliError::CommandArgumentError(format!(
                    "Profile {} does not exist",
                    self.profile
                )))
            }
        } else {
            Err(CliError::CommandArgumentError(
                "Config has no profiles".to_string(),
            ))
        }
    }
}

/// 展示当前可用的 profiles。
///
/// 该命令只展示公开信息，不会输出私钥。
#[derive(Parser, Debug)]
pub struct ShowProfiles {
    /// 要展示的 profile。
    ///
    /// 设置后只展示该 profile。
    #[clap(long)]
    profile: Option<String>,
}

#[async_trait]
impl CliCommand<BTreeMap<String, ProfileSummary>> for ShowProfiles {
    fn command_name(&self) -> &'static str {
        "ShowProfiles"
    }

    async fn execute(self) -> CliTypedResult<BTreeMap<String, ProfileSummary>> {
        // 从当前目录模式加载 profile config。
        let config = CliConfig::load(ConfigSearchMode::CurrentDir)?;
        Ok(config
            .profiles
            .unwrap_or_default()
            .into_iter()
            .filter(|(key, _)| {
                if let Some(ref profile) = self.profile {
                    profile == key
                } else {
                    true
                }
            })
            .map(|(key, profile)| (key, ProfileSummary::from(&profile)))
            .collect())
    }
}

/// 删除指定 profile。
#[derive(Parser, Debug)]
pub struct DeleteProfile {
    /// 要删除的 profile。
    #[clap(long)]
    profile: String,
}

#[async_trait]
impl CliCommand<String> for DeleteProfile {
    fn command_name(&self) -> &'static str {
        "DeleteProfile"
    }

    async fn execute(self) -> CliTypedResult<String> {
        let mut config = CliConfig::load(ConfigSearchMode::CurrentDir)?;

        if let Some(profiles) = &mut config.profiles {
            if profiles.remove(&self.profile).is_none() {
                Err(CliError::CommandArgumentError(format!(
                    "Profile {} does not exist",
                    self.profile
                )))
            } else {
                config.save().map_err(|err| {
                    CliError::UnexpectedError(format!(
                        "Unable to save config after deleting profile: {}",
                        err,
                    ))
                })?;
                Ok(format!("Deleted profile {}", self.profile))
            }
        } else {
            Err(CliError::CommandArgumentError(
                "Config has no profiles".to_string(),
            ))
        }
    }
}

/// 重命名指定 profile。
#[derive(Parser, Debug)]
pub struct RenameProfile {
    /// 要重命名的 profile。
    #[clap(long)]
    profile: String,

    /// 新 profile 名称。
    #[clap(long)]
    new_profile_name: String,
}

#[async_trait]
impl CliCommand<String> for RenameProfile {
    fn command_name(&self) -> &'static str {
        "RenameProfile"
    }

    async fn execute(self) -> CliTypedResult<String> {
        let mut config = CliConfig::load(ConfigSearchMode::CurrentDir)?;

        if let Some(profiles) = &mut config.profiles {
            if profiles.contains_key(&self.new_profile_name.clone()) {
                Err(CliError::CommandArgumentError(format!(
                    "Profile {} already exists",
                    self.new_profile_name
                )))
            } else if let Some(profile_config) = profiles.remove(&self.profile) {
                profiles.insert(self.new_profile_name.clone(), profile_config);
                config.save().map_err(|err| {
                    CliError::UnexpectedError(format!(
                        "Unable to save config after renaming profile: {}",
                        err,
                    ))
                })?;
                Ok(format!(
                    "Renamed profile {} to {}",
                    self.profile, self.new_profile_name
                ))
            } else {
                Err(CliError::CommandArgumentError(format!(
                    "Profile {} does not exist",
                    self.profile
                )))
            }
        } else {
            Err(CliError::CommandArgumentError(
                "Config has no profiles".to_string(),
            ))
        }
    }
}

/// 展示 global config 中的属性。
#[derive(Parser, Debug)]
pub struct ShowGlobalConfig {}

#[async_trait]
impl CliCommand<GlobalConfig> for ShowGlobalConfig {
    fn command_name(&self) -> &'static str {
        "ShowGlobalConfig"
    }

    async fn execute(self) -> CliTypedResult<GlobalConfig> {
        // 加载 global config，并为缺省字段填入展示用默认值。
        let config = GlobalConfig::load()?;

        config.display()
    }
}

const GLOBAL_CONFIG_FILE: &str = "global_config.yaml";

/// 面向当前系统用户的全局 CLI 设置。
#[derive(Serialize, Deserialize, Debug, Default)]
pub struct GlobalConfig {
    /// 使用 Global 还是 Workspace 配置模式。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub config_type: Option<ConfigType>,
    /// 默认 prompt 响应模式。
    #[serde(default)]
    pub default_prompt_response: PromptResponseType,
}

impl GlobalConfig {
    /// 为 CLI 展示填充默认值，不改变磁盘上的配置。
    pub fn display(mut self) -> CliTypedResult<Self> {
        if self.config_type.is_none() {
            self.config_type = Some(ConfigType::default());
        }

        Ok(self)
    }

    pub fn load() -> CliTypedResult<Self> {
        let path = global_folder()?.join(GLOBAL_CONFIG_FILE);
        if path.exists() {
            from_yaml(&String::from_utf8(read_from_file(path.as_path())?)?)
        } else {
            // 没有全局配置时创建默认配置文件，后续命令可直接读取。
            let config = GlobalConfig::default();
            config.save()?;
            Ok(config)
        }
    }

    /// 根据 Global / Workspace 模式返回配置目录。
    pub fn get_config_location(&self, mode: ConfigSearchMode) -> CliTypedResult<PathBuf> {
        match self.config_type.unwrap_or_default() {
            ConfigType::Global => global_folder(),
            ConfigType::Workspace => find_workspace_config(current_dir()?, mode),
        }
    }

    /// 将全局 prompt 配置转换为命令执行时的默认回答。
    pub fn get_default_prompt_response(&self) -> Option<bool> {
        match self.default_prompt_response {
            PromptResponseType::Prompt => None,    // 继续交互式 prompt
            PromptResponseType::Yes => Some(true), // 等价于 assume_yes
            PromptResponseType::No => Some(false), // 等价于 assume_no
        }
    }

    fn save(&self) -> CliTypedResult<()> {
        let global_folder = global_folder()?;
        create_dir_if_not_exist(global_folder.as_path())?;

        write_to_user_only_file(
            global_folder.join(GLOBAL_CONFIG_FILE).as_path(),
            "Global Config",
            &to_yaml(&self)?.into_bytes(),
        )?;
        // 同步写入 .gitignore，避免全局配置目录中的敏感信息被误提交。
        write_to_user_only_file(
            global_folder.join(GIT_IGNORE).as_path(),
            ".gitignore",
            APTOS_FOLDER_GIT_IGNORE.as_bytes(),
        )
    }
}

fn global_folder() -> CliTypedResult<PathBuf> {
    if let Some(dir) = dirs::home_dir() {
        Ok(dir.join(CONFIG_FOLDER))
    } else {
        Err(CliError::UnexpectedError(
            "Unable to retrieve home directory".to_string(),
        ))
    }
}

fn find_workspace_config(
    starting_path: PathBuf,
    mode: ConfigSearchMode,
) -> CliTypedResult<PathBuf> {
    match mode {
        ConfigSearchMode::CurrentDir => Ok(starting_path.join(CONFIG_FOLDER)),
        ConfigSearchMode::CurrentDirAndParents => {
            let mut current_path = starting_path.clone();
            loop {
                current_path.push(CONFIG_FOLDER);
                if current_path.is_dir() {
                    break Ok(current_path);
                } else if !(current_path.pop() && current_path.pop()) {
                    // 找不到现有 workspace 配置时，在起始目录下创建新的 `.aptos`。
                    break Ok(starting_path.join(CONFIG_FOLDER));
                }
            }
        },
    }
}

const GLOBAL: &str = "global";
const WORKSPACE: &str = "workspace";

/// 决定 CLI 配置应放置并读取自哪个目录层级。
///
/// Workspace 模式允许不同目录使用不同配置；Global 模式则为同一系统用户共享一份配置。
#[derive(Debug, Copy, Clone, Default, Serialize, Deserialize, ValueEnum)]
pub enum ConfigType {
    /// 每个系统用户一份配置，位于 `<HOME>/.aptos`。
    Global,
    /// 每个工作目录一份配置，位于 `<CURRENT_DIR>/.aptos`。
    // TODO: 升级版本时可以考虑把默认值改为 global。
    #[default]
    Workspace,
}

impl std::fmt::Display for ConfigType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ConfigType::Global => GLOBAL,
            ConfigType::Workspace => WORKSPACE,
        })
    }
}

impl FromStr for ConfigType {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            GLOBAL => Ok(Self::Global),
            WORKSPACE => Ok(Self::Workspace),
            _ => Err(CliError::CommandArgumentError(
                "Invalid config type, must be one of [global, workspace]".to_string(),
            )),
        }
    }
}

const PROMPT: &str = "prompt";
const ASSUME_YES: &str = "yes";
const ASSUME_NO: &str = "no";

/// 配置 CLI prompt 的默认回答方式。
///
/// 可选值为 ["yes", "no", "prompt"]；"yes" 等价于带 `--assume-yes` 运行，
/// "no" 等价于带 `--assume-no` 运行，默认值为 "prompt"。
#[derive(Debug, Copy, Clone, Default, Serialize, Deserialize, ValueEnum)]
pub enum PromptResponseType {
    /// 保持普通交互式 prompt。
    #[default]
    Prompt,
    /// `--assume-yes`
    Yes,
    /// `--assume-no`
    No,
}

impl std::fmt::Display for PromptResponseType {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            PromptResponseType::Prompt => PROMPT,
            PromptResponseType::Yes => ASSUME_YES,
            PromptResponseType::No => ASSUME_NO,
        })
    }
}

impl FromStr for PromptResponseType {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.to_lowercase().trim() {
            PROMPT => Ok(Self::Prompt),
            ASSUME_YES => Ok(Self::Yes),
            ASSUME_NO => Ok(Self::No),
            _ => Err(CliError::CommandArgumentError(
                "Invalid prompt response type, must be one of [yes, no, prompt]".to_string(),
            )),
        }
    }
}
