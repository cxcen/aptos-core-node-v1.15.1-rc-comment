// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE
use anyhow::{ensure, format_err, Error, Result};
use serde::{de::Visitor, Deserialize, Deserializer, Serialize};
use std::{convert::TryFrom, fmt, str::FromStr};

/// 具名 chain ID 的注册表。
///
/// 主要用于提升配置文件和 CLI 中保留 chain ID 的可读性；交易签名和链上编码仍使用数值
/// chain ID，例如 MAINNET 的数值 chain ID 为 1，TESTNET 为 2。
#[repr(u8)]
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum NamedChain {
    /// 用户可能意外把 ChainId 字段初始化为 0，因此保留 ChainId 0 表示误初始化。
    /// MAINNET 是 Aptos mainnet 生产链，固定保留为 1。
    MAINNET = 1,
    // 虽然这些 CHAIN ID 不对应 MAINNET，也应避免修改；许多组织的测试环境依赖这些值。
    TESTNET = 2,
    DEVNET = 3,
    TESTING = 4,
    PREMAINNET = 5,
}

const MAINNET: &str = "mainnet";
const TESTNET: &str = "testnet";
const DEVNET: &str = "devnet";
const TESTING: &str = "testing";
const PREMAINNET: &str = "premainnet";

impl NamedChain {
    fn str_to_chain_id(string: &str) -> Result<ChainId> {
        let named_chain = NamedChain::from_str(string)?;
        Ok(ChainId::new(named_chain.id()))
    }

    pub fn id(&self) -> u8 {
        *self as u8
    }

    pub fn from_chain_id(chain_id: &ChainId) -> Result<NamedChain, String> {
        let chain_id = chain_id.id();
        match chain_id {
            1 => Ok(NamedChain::MAINNET),
            2 => Ok(NamedChain::TESTNET),
            3 => Ok(NamedChain::DEVNET), // TODO: 这并不准确，后续应移除。devnet chain ID 会变化。
            4 => Ok(NamedChain::TESTING),
            5 => Ok(NamedChain::PREMAINNET),
            _ => Err(format!("Not a named chain. Given ID: {:?}", chain_id)),
        }
    }
}

impl FromStr for NamedChain {
    type Err = Error;

    fn from_str(string: &str) -> Result<Self> {
        let named_chain = match string.to_lowercase().as_str() {
            MAINNET => NamedChain::MAINNET,
            TESTNET => NamedChain::TESTNET,
            DEVNET => NamedChain::DEVNET,
            TESTING => NamedChain::TESTING,
            PREMAINNET => NamedChain::PREMAINNET,
            _ => {
                return Err(format_err!("Not a reserved chain name: {:?}", string));
            },
        };
        Ok(named_chain)
    }
}

/// 注意：放在 u8 中的 u7 与 uleb 编码兼容；任何使用方都应假定该字段未来可能升级为
/// uleb64，以免破坏编码兼容性。
#[derive(Clone, Copy, Deserialize, Eq, Hash, PartialEq, Serialize)]
pub struct ChainId(u8);

impl ChainId {
    /// 当且仅当 chain ID 匹配 testnet 时返回 true。
    pub fn is_testnet(&self) -> bool {
        self.matches_named_chain(NamedChain::TESTNET)
    }

    /// 当且仅当 chain ID 匹配 mainnet 时返回 true。
    pub fn is_mainnet(&self) -> bool {
        self.matches_named_chain(NamedChain::MAINNET)
    }

    /// 当且仅当 chain ID 匹配给定具名链时返回 true。
    fn matches_named_chain(&self, expected_chain: NamedChain) -> bool {
        if let Ok(named_chain) = NamedChain::from_chain_id(self) {
            named_chain == expected_chain
        } else {
            false
        }
    }
}

pub fn deserialize_config_chain_id<'de, D>(
    deserializer: D,
) -> std::result::Result<ChainId, D::Error>
where
    D: Deserializer<'de>,
{
    struct ChainIdVisitor;

    impl Visitor<'_> for ChainIdVisitor {
        type Value = ChainId;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("ChainId as string or u8")
        }

        fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            ChainId::from_str(value).map_err(serde::de::Error::custom)
        }

        fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(ChainId::new(
                u8::try_from(value).map_err(serde::de::Error::custom)?,
            ))
        }
    }

    deserializer.deserialize_any(ChainIdVisitor)
}

impl fmt::Debug for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self)
    }
}

impl fmt::Display for ChainId {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(
            f,
            "{}",
            NamedChain::from_chain_id(self)
                .map_or_else(|_| self.0.to_string(), |chain| chain.to_string())
        )
    }
}

impl fmt::Display for NamedChain {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", match self {
            NamedChain::DEVNET => DEVNET,
            NamedChain::TESTNET => TESTNET,
            NamedChain::MAINNET => MAINNET,
            NamedChain::TESTING => TESTING,
            NamedChain::PREMAINNET => PREMAINNET,
        })
    }
}

impl Default for ChainId {
    fn default() -> Self {
        Self::test()
    }
}

impl FromStr for ChainId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self> {
        ensure!(!s.is_empty(), "Cannot create chain ID from empty string");
        NamedChain::str_to_chain_id(s).or_else(|_err| {
            let value = s.parse::<u8>()?;
            ensure!(value > 0, "cannot have chain ID with 0");
            Ok(ChainId::new(value))
        })
    }
}

impl ChainId {
    pub fn new(id: u8) -> Self {
        assert!(id > 0, "cannot have chain ID with 0");
        Self(id)
    }

    pub fn id(&self) -> u8 {
        self.0
    }

    pub fn test() -> Self {
        ChainId::new(NamedChain::TESTING.id())
    }

    pub fn testnet() -> Self {
        ChainId::new(NamedChain::TESTNET.id())
    }

    pub fn mainnet() -> Self {
        ChainId::new(NamedChain::MAINNET.id())
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_chain_id_from_str() {
        assert!(ChainId::from_str("").is_err());
        assert!(ChainId::from_str("0").is_err());
        assert!(ChainId::from_str("256").is_err());
        assert!(ChainId::from_str("255255").is_err());
        assert_eq!(ChainId::from_str("TESTING").unwrap(), ChainId::test());
        assert_eq!(ChainId::from_str("255").unwrap(), ChainId::new(255));
    }
}
