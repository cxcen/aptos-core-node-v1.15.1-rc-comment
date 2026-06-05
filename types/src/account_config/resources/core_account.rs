// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    account_address::AccountAddress,
    event::{EventHandle, EventKey},
};
use move_core_types::{
    ident_str,
    identifier::IdentStr,
    move_resource::{MoveResource, MoveStructType},
};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};

/// 表示 Account Move 资源的 Rust 映射。
///
/// 这不是 VM 内部表示 Account 的方式，而是便于 API、测试和状态读取使用的兼容表示。
#[derive(Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct AccountResource {
    authentication_key: Vec<u8>,
    pub sequence_number: u64,
    guid_creation_num: u64,
    coin_register_events: EventHandle,
    key_rotation_events: EventHandle,
    rotation_capability_offer: Option<AccountAddress>,
    signer_capability_offer: Option<AccountAddress>,
}

impl AccountResource {
    /// 构造 Account 资源。
    pub fn new(
        sequence_number: u64,
        authentication_key: Vec<u8>,
        coin_register_events: EventHandle,
        key_rotation_events: EventHandle,
    ) -> Self {
        AccountResource {
            authentication_key,
            sequence_number,
            guid_creation_num: 0,
            coin_register_events,
            key_rotation_events,
            rotation_capability_offer: None,
            signer_capability_offer: None,
        }
    }

    pub fn new_stateless(address: AccountAddress) -> Self {
        AccountResource {
            authentication_key: bcs::to_bytes(&address).unwrap(),
            sequence_number: 0,
            guid_creation_num: 2,
            coin_register_events: EventHandle::new(EventKey::new(0, address), 0),
            key_rotation_events: EventHandle::new(EventKey::new(1, address), 0),
            rotation_capability_offer: None,
            signer_capability_offer: None,
        }
    }

    /// 返回给定 AccountResource 的 sequence_number 字段。
    pub fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    /// 返回给定 AccountResource 的 authentication_key 字段。
    pub fn authentication_key(&self) -> &[u8] {
        &self.authentication_key
    }

    pub fn coin_register_events(&self) -> &EventHandle {
        &self.coin_register_events
    }

    pub fn key_rotation_events(&self) -> &EventHandle {
        &self.key_rotation_events
    }

    pub fn guid_creation_num(&self) -> u64 {
        self.guid_creation_num
    }

    pub fn rotation_capability_offer(&self) -> Option<AccountAddress> {
        self.rotation_capability_offer
    }

    pub fn signer_capability_offer(&self) -> Option<AccountAddress> {
        self.signer_capability_offer
    }
}

impl MoveStructType for AccountResource {
    const MODULE_NAME: &'static IdentStr = ident_str!("account");
    const STRUCT_NAME: &'static IdentStr = ident_str!("Account");
}

impl MoveResource for AccountResource {}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_account_resource_has_special_address() {
        // 注意：模块加载 gas 收费逻辑依赖这一假设。它不应变化；如果地址发生变化，测试应捕获到。
        assert!(AccountResource::struct_tag().address.is_special());
    }
}
