// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::Result;
use serde::{Deserialize, Serialize};
use url::Url;

// TODO: 为配置文件增加版本号，方便未来迁移旧 session 目录。

/// session 可选的基础状态来源。
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub enum BaseState {
    /// 没有外部基础状态；session 完全基于本地 genesis/delta，常用于集成测试或合成模拟。
    Empty,
    /// session 从远端网络版本读取基础状态，再在本地 delta 中叠加修改。
    Remote {
        node_url: Url,
        network_version: u64,
        api_key: Option<String>,
    },
}

/// 持久化在 session 目录中的配置。
///
/// `base` 决定缺失状态从哪里读取，`ops` 只用于给每次操作的输出目录编号；它不代表链上版本。
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct Config {
    /// session 的基础状态来源。
    pub base: BaseState,

    /// session 已执行的操作数量，用于输出目录命名和恢复后继续编号。
    pub ops: u64,
}

impl Config {
    /// 创建基于本地空基础状态的配置。
    pub fn new() -> Self {
        Self {
            base: BaseState::Empty,
            ops: 0,
        }
    }

    /// 创建从远端节点版本 fork 状态的配置。
    pub fn with_remote(node_url: Url, network_version: u64, api_key: Option<String>) -> Self {
        Self {
            base: BaseState::Remote {
                node_url,
                network_version,
                api_key,
            },
            ops: 0,
        }
    }

    /// 将配置写入 JSON 文件，供后续 `Session::load` 恢复。
    pub fn save_to_file(&self, path: &std::path::Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(path, json)?;
        Ok(())
    }

    /// 从 JSON 文件加载配置。
    pub fn load_from_file(path: &std::path::Path) -> Result<Self> {
        let json = std::fs::read_to_string(path)?;
        let config = serde_json::from_str(&json)?;
        Ok(config)
    }
}

impl Default for Config {
    fn default() -> Self {
        Self::new()
    }
}

#[test]
fn test_config_roundtrip_empty_base() -> Result<()> {
    let config = Config::new();
    let temp_file = tempfile::NamedTempFile::new()?;

    config.save_to_file(temp_file.path())?;
    let config_loaded = Config::load_from_file(temp_file.path())?;

    assert_eq!(config, config_loaded);

    Ok(())
}

#[test]
fn test_config_roundtrip_remote_base() -> Result<()> {
    let config = Config::with_remote(
        Url::parse("https://fullnode.testnet.aptoslabs.com")?,
        1,
        Some("some_api_key".to_string()),
    );
    let temp_file = tempfile::NamedTempFile::new()?;

    config.save_to_file(temp_file.path())?;
    let config_loaded = Config::load_from_file(temp_file.path())?;

    assert_eq!(config, config_loaded);

    Ok(())
}
