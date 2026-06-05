// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::{collections::HashSet, fs::File, io::BufRead, path::PathBuf};

/// 通用字符串列表管理器，从文件逐行加载 auth token、Referer 等列表，并提供
/// 成员查询。空行、`#` 和 `//` 开头的行会被忽略。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ListManagerConfig {
    /// 列表文件路径，每行一个条目。
    pub file: PathBuf,
}

pub struct ListManager {
    items: HashSet<String>,
}

impl ListManager {
    pub fn new(config: ListManagerConfig) -> Result<Self> {
        let file = File::open(&config.file)
            .with_context(|| format!("Failed to open {}", config.file.to_string_lossy()))?;
        let mut items = HashSet::new();
        for line in std::io::BufReader::new(file).lines() {
            let line = line?;
            if line.starts_with('#') || line.starts_with("//") || line.is_empty() {
                continue;
            }
            items.insert(line);
        }
        Ok(Self { items })
    }

    pub fn contains(&self, item: &str) -> bool {
        self.items.contains(item)
    }

    pub fn num_items(&self) -> usize {
        self.items.len()
    }
}
