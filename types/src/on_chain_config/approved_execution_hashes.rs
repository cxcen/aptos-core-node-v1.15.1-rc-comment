// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 经治理批准的执行 hash 列表。
//!
//! 该链上资源用于把特定版本的 execution hash 纳入允许集合。它是升级/回放相关
//! 的安全输入，调用方应按版本精确匹配，而不是把任意未知 hash 视为可接受。

use crate::on_chain_config::OnChainConfig;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// 版本号到已批准 execution hash 字节的映射列表。
///
/// 使用 `Vec` 保持 Move/BCS 布局，读取方可转换成有序 map 便于查找。
#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
pub struct ApprovedExecutionHashes {
    pub entries: Vec<(u64, Vec<u8>)>,
}

impl ApprovedExecutionHashes {
    pub fn to_btree_map(self) -> BTreeMap<u64, Vec<u8>> {
        self.entries.into_iter().collect()
    }
}

impl OnChainConfig for ApprovedExecutionHashes {
    const MODULE_IDENTIFIER: &'static str = "aptos_governance";
    const TYPE_IDENTIFIER: &'static str = "ApprovedExecutionHashes";
}
