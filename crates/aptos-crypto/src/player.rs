// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 定义协议中的参与方（player）结构。

use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};
use serde::{Deserialize, Serialize};

/// PVSS 协议中 n 个 player 的标识符，取值范围为 0 到 n-1。
#[derive(
    CanonicalSerialize,
    CanonicalDeserialize,
    Copy,
    Debug,
    PartialEq,
    Eq,
    Clone,
    Serialize,
    Deserialize,
)]
pub struct Player {
    /// 取值范围为 0 到 n-1 的数字。
    pub id: usize,
}

/// `Player` 的目的在于提供类型安全：确保不会创建越界的 player ID。
/// 因此这里没有 `new()` 方法；只有 SecretSharingConfig trait 被允许创建它们。
// TODO: 据我所知，真正强制这一点的方式只有把两个 trait 放进同一个模块（或使用 unsafe Rust）。
impl Player {
    /// 返回 player 的数字 ID。
    pub fn get_id(&self) -> usize {
        self.id
    }
}
