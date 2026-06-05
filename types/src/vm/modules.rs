// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state_value::{StateValue, StateValueMetadata};
use bytes::Bytes;
use move_vm_types::{
    code::{WithBytes, WithHash},
    sha3_256,
};

/// 与已反序列化或已验证模块一同保存的 Aptos 扩展数据。
///
/// 这些字段补齐 VM 模块缓存需要的原始字节、哈希以及从存储读写时携带的
/// [`StateValueMetadata`]，不改变模块字节码本身。
pub struct AptosModuleExtension {
    /// 模块的序列化表示。
    bytes: Bytes,
    /// 模块哈希。
    hash: [u8; 32],
    /// 从存储读取或写入存储时，与模块关联的 state value metadata。
    state_value_metadata: StateValueMetadata,
}

impl AptosModuleExtension {
    /// 基于 [`StateValue`] 创建新的扩展数据。
    pub fn new(state_value: StateValue) -> Self {
        let (state_value_metadata, bytes) = state_value.unpack();
        let hash = sha3_256(&bytes);
        Self {
            bytes,
            hash,
            state_value_metadata,
        }
    }

    /// 返回扩展数据中保存的 state value metadata。
    pub fn state_value_metadata(&self) -> &StateValueMetadata {
        &self.state_value_metadata
    }
}

impl WithBytes for AptosModuleExtension {
    fn bytes(&self) -> &Bytes {
        &self.bytes
    }
}

impl WithHash for AptosModuleExtension {
    fn hash(&self) -> &[u8; 32] {
        &self.hash
    }
}
