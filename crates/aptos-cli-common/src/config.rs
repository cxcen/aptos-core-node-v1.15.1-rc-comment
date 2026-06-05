// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! CLI 配置管理：profile、网络选择以及持久化设置。
//!
//! 本模块负责读取和保存 `.aptos/config.yaml` 中的 `CliConfig` profile，
//! 包含 network、REST endpoint、faucet endpoint、密钥和账号地址等字段。
//! 它只管理本地配置文件，不会访问 REST，也不会验证链上账号状态。

use crate::{
    create_dir_if_not_exist, current_dir, read_from_file,
    types::{APTOS_FOLDER_GIT_IGNORE, CONFIG_FOLDER, DEFAULT_PROFILE, GIT_IGNORE},
    utils::{
        deserialize_address_str, deserialize_material_with_prefix, serialize_material_with_prefix,
    },
    write_to_user_only_file, CliError, CliTypedResult,
};
use aptos_crypto::ed25519::{Ed25519PrivateKey, Ed25519PublicKey};
use aptos_types::account_address::AccountAddress;
use clap::ValueEnum;
use serde::{Deserialize as DeserializeTrait, Serialize};
use std::{
    collections::BTreeMap,
    fmt::{Display, Formatter},
    path::PathBuf,
    str::FromStr,
};

// ── Network ──

/// CLI 支持的简化网络列表。
///
/// 这些枚举值主要用于 `aptos init` 和 profile 展示，让命令能从 profile 推断
/// REST URL、faucet URL 或 explorer 网络。
#[derive(Copy, Clone, Debug, Default, Serialize, DeserializeTrait, Eq, PartialEq)]
pub enum Network {
    Mainnet,
    Testnet,
    #[default]
    Devnet,
    Local,
    Custom,
}

impl Display for Network {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", match self {
            Network::Mainnet => "mainnet",
            Network::Testnet => "testnet",
            Network::Devnet => "devnet",
            Network::Local => "local",
            Network::Custom => "custom",
        })
    }
}

impl FromStr for Network {
    type Err = CliError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().trim() {
            "mainnet" => Self::Mainnet,
            "testnet" => Self::Testnet,
            "devnet" => Self::Devnet,
            "local" => Self::Local,
            "custom" => Self::Custom,
            str => {
                return Err(CliError::CommandArgumentError(format!(
                    "Invalid network {}.  Must be one of [devnet, testnet, mainnet, local, custom]",
                    str
                )));
            },
        })
    }
}

// ── ProfileConfig ──

/// 单个 CLI profile。
#[derive(Debug, Default, Serialize, DeserializeTrait)]
pub struct ProfileConfig {
    /// 由 `aptos init` 写入的网络名称。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    /// 命令使用的私钥。
    #[serde(
        skip_serializing_if = "Option::is_none",
        default,
        serialize_with = "serialize_material_with_prefix",
        deserialize_with = "deserialize_material_with_prefix"
    )]
    pub private_key: Option<Ed25519PrivateKey>,
    /// 命令使用的公钥。
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_material_with_prefix",
        deserialize_with = "deserialize_material_with_prefix"
    )]
    pub public_key: Option<Ed25519PublicKey>,
    /// 命令默认使用的账号地址。
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_address_str"
    )]
    pub account: Option<AccountAddress>,
    /// Aptos REST endpoint URL。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rest_url: Option<String>,
    /// Faucet endpoint URL（适用网络才会设置）。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub faucet_url: Option<String>,
    /// Ledger 硬件钱包账号的派生路径。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub derivation_path: Option<String>,
}

// ── ProfileSummary ──

/// 去除私钥等敏感字段后的 `ProfileConfig` 摘要。
#[derive(Debug, Serialize)]
pub struct ProfileSummary {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network: Option<Network>,
    pub has_private_key: bool,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_material_with_prefix",
        deserialize_with = "deserialize_material_with_prefix"
    )]
    pub public_key: Option<Ed25519PublicKey>,
    #[serde(
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_address_str"
    )]
    pub account: Option<AccountAddress>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rest_url: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub faucet_url: Option<String>,
}

impl From<&ProfileConfig> for ProfileSummary {
    fn from(config: &ProfileConfig) -> Self {
        ProfileSummary {
            network: config.network,
            has_private_key: config.private_key.is_some(),
            public_key: config.public_key.clone(),
            account: config.account,
            rest_url: config.rest_url.clone(),
            faucet_url: config.faucet_url.clone(),
        }
    }
}

// ── ConfigSearchMode ──

#[derive(Clone, Copy, PartialEq, Eq, Ord, PartialOrd)]
pub enum ConfigSearchMode {
    CurrentDir,
    CurrentDirAndParents,
}

// ── CliConfig ──

const CONFIG_FILE: &str = "config.yaml";
const LEGACY_CONFIG_FILE: &str = "config.yml";

/// 保存到 `.aptos/config.yaml` 的 CLI 配置。
#[derive(Debug, Serialize, DeserializeTrait)]
pub struct CliConfig {
    /// profile 名称到 profile 配置的映射。
    #[serde(skip_serializing_if = "Option::is_none")]
    pub profiles: Option<BTreeMap<String, ProfileConfig>>,
}

impl Default for CliConfig {
    fn default() -> Self {
        CliConfig {
            profiles: Some(BTreeMap::new()),
        }
    }
}

impl CliConfig {
    /// 检查当前配置模式下是否存在 `config.yaml` 或旧版 `config.yml`。
    pub fn config_exists(mode: ConfigSearchMode) -> bool {
        if let Ok(folder) = Self::aptos_folder(mode) {
            let config_file = folder.join(CONFIG_FILE);
            let old_config_file = folder.join(LEGACY_CONFIG_FILE);
            config_file.exists() || old_config_file.exists()
        } else {
            false
        }
    }

    /// 从当前目录或父目录加载配置，具体搜索范围由 `ConfigSearchMode` 决定。
    pub fn load(mode: ConfigSearchMode) -> CliTypedResult<Self> {
        let folder = Self::aptos_folder(mode)?;

        let config_file = folder.join(CONFIG_FILE);
        let old_config_file = folder.join(LEGACY_CONFIG_FILE);
        if config_file.exists() {
            serde_yaml::from_str(
                &String::from_utf8(read_from_file(config_file.as_path())?)
                    .map_err(CliError::from)?,
            )
            .map_err(|e| CliError::UnexpectedError(e.to_string()))
        } else if old_config_file.exists() {
            serde_yaml::from_str(
                &String::from_utf8(read_from_file(old_config_file.as_path())?)
                    .map_err(CliError::from)?,
            )
            .map_err(|e| CliError::UnexpectedError(e.to_string()))
        } else {
            Err(CliError::ConfigNotFoundError(format!(
                "{}",
                config_file.display()
            )))
        }
    }

    pub fn load_profile(
        profile: Option<&str>,
        mode: ConfigSearchMode,
    ) -> CliTypedResult<Option<ProfileConfig>> {
        let mut config = Self::load(mode)?;

        // 未显式指定 profile 时使用 `default`。
        if let Some(profile) = profile {
            if let Some(account_profile) = config.remove_profile(profile) {
                Ok(Some(account_profile))
            } else {
                Err(CliError::CommandArgumentError(format!(
                    "Profile {} not found",
                    profile
                )))
            }
        } else {
            Ok(config.remove_profile(DEFAULT_PROFILE))
        }
    }

    pub fn remove_profile(&mut self, profile: &str) -> Option<ProfileConfig> {
        if let Some(ref mut profiles) = self.profiles {
            profiles.remove(&profile.to_string())
        } else {
            None
        }
    }

    /// 将配置保存到当前模式对应的 `.aptos/config.yaml`。
    pub fn save(&self) -> CliTypedResult<()> {
        let aptos_folder = Self::aptos_folder(ConfigSearchMode::CurrentDir)?;

        // 目录不存在时先创建。
        let no_dir = !aptos_folder.exists();
        create_dir_if_not_exist(aptos_folder.as_path())?;

        // 首次创建 `.aptos/` 时写入 .gitignore，避免把本地凭据提交到仓库。
        if no_dir {
            write_to_user_only_file(
                aptos_folder.join(GIT_IGNORE).as_path(),
                GIT_IGNORE,
                APTOS_FOLDER_GIT_IGNORE.as_bytes(),
            )?;
        }

        // 覆盖写入当前 `config.yaml`。
        let config_file = aptos_folder.join(CONFIG_FILE);
        let config_bytes = serde_yaml::to_string(&self).map_err(|err| {
            CliError::UnexpectedError(format!("Failed to serialize config {}", err))
        })?;
        write_to_user_only_file(&config_file, CONFIG_FILE, config_bytes.as_bytes())?;

        // 清理旧版 `config.yml`，避免同一目录下出现两套配置来源。
        let legacy_config_file = aptos_folder.join(LEGACY_CONFIG_FILE);
        if legacy_config_file.exists() {
            eprintln!("Removing legacy config file {}", LEGACY_CONFIG_FILE);
            let _ = std::fs::remove_file(legacy_config_file);
        }
        Ok(())
    }

    /// 根据全局配置找到当前应使用的 `.aptos` 配置目录。
    fn aptos_folder(mode: ConfigSearchMode) -> CliTypedResult<PathBuf> {
        let global_config = GlobalConfig::load()?;
        global_config.get_config_location(mode)
    }
}

// ── GlobalConfig ──

const GLOBAL_CONFIG_FILE: &str = "global_config.yaml";

/// 面向当前系统用户的全局 CLI 设置。
#[derive(Serialize, DeserializeTrait, Debug, Default)]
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
            serde_yaml::from_str(&String::from_utf8(read_from_file(path.as_path())?)?)
                .map_err(|e| CliError::UnexpectedError(e.to_string()))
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

    pub fn save(&self) -> CliTypedResult<()> {
        let global_folder = global_folder()?;
        create_dir_if_not_exist(global_folder.as_path())?;

        let yaml =
            serde_yaml::to_string(&self).map_err(|e| CliError::UnexpectedError(e.to_string()))?;
        write_to_user_only_file(
            global_folder.join(GLOBAL_CONFIG_FILE).as_path(),
            "Global Config",
            yaml.as_bytes(),
        )?;
        // 同步写入 .gitignore，避免全局配置目录中的敏感信息被误提交。
        write_to_user_only_file(
            global_folder.join(GIT_IGNORE).as_path(),
            ".gitignore",
            APTOS_FOLDER_GIT_IGNORE.as_bytes(),
        )
    }
}

// ── Helper functions ──

pub fn global_folder() -> CliTypedResult<PathBuf> {
    if let Some(dir) = dirs::home_dir() {
        Ok(dir.join(CONFIG_FOLDER))
    } else {
        Err(CliError::UnexpectedError(
            "Unable to retrieve home directory".to_string(),
        ))
    }
}

pub fn find_workspace_config(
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

// ── ConfigType ──

const GLOBAL: &str = "global";
const WORKSPACE: &str = "workspace";

/// 决定 CLI 配置应放置并读取自哪个目录层级。
///
/// Workspace 模式允许不同目录使用不同配置；Global 模式则为同一系统用户共享一份配置。
#[derive(Debug, Copy, Clone, Default, Serialize, DeserializeTrait, ValueEnum)]
pub enum ConfigType {
    /// 每个系统用户一份配置，位于 `<HOME>/.aptos`。
    Global,
    /// 每个工作目录一份配置，位于 `<CURRENT_DIR>/.aptos`。
    #[default]
    Workspace,
}

impl Display for ConfigType {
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

// ── PromptResponseType ──

const PROMPT: &str = "prompt";
const ASSUME_YES: &str = "yes";
const ASSUME_NO: &str = "no";

/// 配置 CLI prompt 的默认回答方式。
///
/// 可选值为 ["yes", "no", "prompt"]；"yes" 等价于带 `--assume-yes` 运行，
/// "no" 等价于带 `--assume-no` 运行，默认值为 "prompt"。
#[derive(Debug, Copy, Clone, Default, Serialize, DeserializeTrait, ValueEnum)]
pub enum PromptResponseType {
    /// 保持普通交互式 prompt。
    #[default]
    Prompt,
    /// `--assume-yes`
    Yes,
    /// `--assume-no`
    No,
}

impl Display for PromptResponseType {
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
