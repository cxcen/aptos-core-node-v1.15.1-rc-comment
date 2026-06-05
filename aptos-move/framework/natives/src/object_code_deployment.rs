// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! object code deployment 的序列化辅助类型。
//!
//! 这里没有 native 执行逻辑，只定义和 Move 资源布局对应的 Rust 结构，供对象代码发布
//! 路径解析 managing refs。字段名和 serde rename 必须保持和链上 Move 表示一致。

use move_core_types::account_address::AccountAddress;
use serde::{Deserialize, Serialize};

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct ExtendRef {
    #[serde(rename = "self")]
    pub address: AccountAddress,
}

#[derive(Debug, Serialize, Deserialize, Eq, PartialEq)]
pub struct ManagingRefs {
    pub extend_ref: ExtendRef,
}

impl ManagingRefs {
    pub fn new(address: AccountAddress) -> Self {
        ManagingRefs {
            extend_ref: ExtendRef { address },
        }
    }
}
