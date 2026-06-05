// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use aptos_types::account_address::AccountAddress;
use serde::{de::Error as _, Deserialize, Deserializer, Serialize, Serializer};
use std::{fmt, str::FromStr};

/// 账户地址的 API 表示。
///
/// 在 REST JSON 中序列化为带 `0x` 前缀的十六进制字符串。普通地址可表示为 64 个十六进制字符；
/// 特殊地址可能通过省略前导 0 以短格式展示。
#[derive(Copy, Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub struct Address(AccountAddress);

impl Address {
    pub fn inner(&self) -> &AccountAddress {
        &self.0
    }

    /// 按 v1 address 标准表示账户地址。该标准定义在 AIP-40 中，详情见：
    /// <https://github.com/aptos-foundation/AIPs/blob/main/aips/aip-40.md>
    ///
    /// 简言之，所有 special address MUST 使用 SHORT form，例如：
    ///
    /// 0x1
    ///
    /// 其它地址 MUST 使用 LONG form，例如：
    ///
    /// 0x002098630cfad4734812fa37dc18d9b8d59242feabe49259e26318d468a99584
    ///
    /// 关于 special address 的判定规则，见 `is_special`。
    ///
    /// 地址的所有字符串表示 MUST 带有 `0x` 前缀。
    pub fn to_standard_string(&self) -> String {
        self.0.to_standard_string()
    }
}

impl fmt::Display for Address {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        // 内部类型 AccountAddress 已有 Display 实现，但 API 不能直接使用它。AIP-40
        // 迁移时 AccountAddress 的 Display 改为符合 AIP-40；如果 API 也跟随改变，
        // 会造成破坏性变更。因此这里保留显式 Display 实现，维持既有地址格式。
        write!(f, "{}", self.0.to_hex_literal())
    }
}

impl FromStr for Address {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self, anyhow::Error> {
        Ok(Self(AccountAddress::from_str(s).map_err(|e| {
            anyhow::format_err!("Invalid account address: {:#}", e)
        })?))
    }
}

impl From<AccountAddress> for Address {
    fn from(address: AccountAddress) -> Self {
        Self(address)
    }
}

impl From<Address> for AccountAddress {
    fn from(address: Address) -> Self {
        address.0
    }
}

impl From<&Address> for AccountAddress {
    fn from(address: &Address) -> Self {
        address.0
    }
}

impl From<Address> for move_core_types::value::MoveValue {
    fn from(d: Address) -> Self {
        move_core_types::value::MoveValue::Address(d.0)
    }
}

impl Serialize for Address {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.to_string().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for Address {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let address = <String>::deserialize(deserializer)?;
        address.parse().map_err(D::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use crate::address::Address;
    use aptos_types::account_address::AccountAddress;
    use serde_json::{json, Value};

    #[test]
    fn test_from_and_to_string() {
        let valid_addresses = vec!["0x1", "0x001", "0x00000000000000000000000000000001"];
        for address in valid_addresses {
            assert_eq!(address.parse::<Address>().unwrap().to_string(), "0x1");
        }

        let invalid_addresses = vec!["invalid", "00x1", "x1"];
        for address in invalid_addresses {
            assert!(address
                .parse::<Address>()
                .unwrap_err()
                .to_string()
                .starts_with(
                    "Invalid account address: Hex characters are invalid: Invalid character",
                ));
        }
    }

    #[test]
    fn test_from_and_to_json() {
        let address: Address = serde_json::from_value(json!("0x1")).unwrap();
        assert_eq!(address, "0x1".parse().unwrap());

        let val: Value = serde_json::to_value(address).unwrap();
        assert_eq!(val, json!("0x1"));
    }

    #[test]
    fn test_from_and_to_account_address() {
        let address: Address = serde_json::from_value(json!("0x1")).unwrap();

        let account_address: AccountAddress = address.into();
        assert_eq!(account_address, AccountAddress::ONE);

        let new_address: Address = account_address.into();
        assert_eq!(new_address, address);
    }

    #[test]
    fn test_from_and_to_account_address_reference() {
        let address: Address = serde_json::from_value(json!("0x1")).unwrap();

        let account_address: AccountAddress = (&address).into();
        assert_eq!(account_address, AccountAddress::ONE);

        let new_address: Address = account_address.into();
        assert_eq!(new_address, address);
    }
}
