// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use move_core_types::{
    account_address::{AccountAddress, AccountAddressParseError},
    language_storage::TypeTag,
};
use serde::{Deserialize, Serialize};
use std::str::FromStr;

#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
/// Move table handle 的 Rust 表示。
///
/// 底层仍是 `AccountAddress`，以保持与 Move table extension、BCS 编码和 API/indexer 展示一致。
pub struct TableHandle(pub AccountAddress);

impl TableHandle {
    pub fn size(&self) -> usize {
        std::mem::size_of_val(&self.0)
    }
}

impl FromStr for TableHandle {
    type Err = AccountAddressParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let handle = AccountAddress::from_str(s)?;
        Ok(Self(handle))
    }
}

impl From<move_table_extension::TableHandle> for TableHandle {
    fn from(hdl: move_table_extension::TableHandle) -> Self {
        Self(hdl.0)
    }
}

impl From<&move_table_extension::TableHandle> for TableHandle {
    fn from(hdl: &move_table_extension::TableHandle) -> Self {
        Self(hdl.0)
    }
}

#[derive(Clone, Debug, Deserialize, PartialEq, Eq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
/// Move table 的键和值类型信息。
pub struct TableInfo {
    pub key_type: TypeTag,
    pub value_type: TypeTag,
}
