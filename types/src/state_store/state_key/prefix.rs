// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::state_key::{inner::StateKeyTag, StateKey};
use move_core_types::account_address::AccountAddress;

/// state key 前缀定义，可用于查找所有具有特定 key 前缀的值。
///
/// 前缀字节必须与 `StateKey::encoded()` 的物理存储编码一致；这保证前缀扫描与底层 KV
/// 排序/分片使用同一套字节边界。
#[derive(Clone, Debug)]
pub struct StateKeyPrefix {
    tag: StateKeyTag,
    bytes: Vec<u8>,
}

impl StateKeyPrefix {
    pub fn new(tag: StateKeyTag, bytes: Vec<u8>) -> Self {
        Self { tag, bytes }
    }

    /// 序列化为物理存储使用的字节。
    pub fn encode(&self) -> anyhow::Result<Vec<u8>> {
        let mut out = vec![self.tag.clone() as u8];
        out.extend(self.bytes.clone());
        Ok(out)
    }

    /// 检查当前前缀是否为某个 state_key 的有效前缀。
    pub fn is_prefix(&self, state_key: &StateKey) -> anyhow::Result<bool> {
        let encoded_key = state_key.encoded();
        let encoded_prefix = self.encode()?;
        // 检查前缀字节是否为 encoded key 的前缀切片。
        if encoded_prefix.len() > encoded_key.len() {
            return Ok(false);
        }
        Ok(encoded_prefix == encoded_key[..encoded_prefix.len()])
    }
}

impl From<AccountAddress> for StateKeyPrefix {
    fn from(address: AccountAddress) -> Self {
        Self::new(StateKeyTag::AccessPath, address.to_vec())
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        account_config::{AccountResource, CoinStoreResource},
        state_store::state_key::{inner::StateKeyTag, prefix::StateKeyPrefix, StateKey},
        AptosCoinType,
    };
    use move_core_types::account_address::AccountAddress;

    #[test]
    fn test_state_key_prefix() {
        let address1 = AccountAddress::new([12u8; AccountAddress::LENGTH]);
        let address2 = AccountAddress::new([22u8; AccountAddress::LENGTH]);
        let key1 = StateKey::resource_typed::<AccountResource>(&address1).unwrap();
        let key2 = StateKey::resource_typed::<CoinStoreResource<AptosCoinType>>(&address2).unwrap();

        let account1_key_prefx = StateKeyPrefix::new(StateKeyTag::AccessPath, address1.to_vec());
        let account2_key_prefx = StateKeyPrefix::new(StateKeyTag::AccessPath, address2.to_vec());

        assert!(account1_key_prefx.is_prefix(&key1).unwrap());
        assert!(account2_key_prefx.is_prefix(&key2).unwrap());

        assert!(!account1_key_prefx.is_prefix(&key2).unwrap());
        assert!(!account2_key_prefx.is_prefix(&key1).unwrap());
    }
}
