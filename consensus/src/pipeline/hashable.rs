// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_crypto::HashValue;

/// Buffer 索引用的稳定 hash。
///
/// pipeline 中通常是 block id；它只用于定位 BufferItem，不能替代阶段状态检查或 commit proof 验证。
pub trait Hashable {
    fn hash(&self) -> HashValue;
}
