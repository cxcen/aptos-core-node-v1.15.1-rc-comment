// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 本文件定义 endpoint handler 使用的包装类型，主要用于把内部类型安全地暴露为路径参数
//! 或查询参数。
//!
//! 对 Poem 而言，仅给路径参数类型实现 `FromStr` 不足以描述 OpenAPI 输入形状。这些包装层把
//! 输入声明为字符串，并通过 `impl_poem_type` 与 `impl_poem_parameter` 接入 schema，
//! 再使用 `FromStr` 解析回内部类型。它们只是 API 边界类型，不改变底层 Move/Aptos 类型语义。

use crate::{Address, VerifyInput, U64};
use anyhow::{bail, Context};
use aptos_types::{event::EventKey, state_store::state_key::StateKey};
use move_core_types::identifier::{IdentStr, Identifier};
use poem_openapi::Object;
use serde::{Deserialize, Serialize};
use std::{convert::From, fmt, ops::Deref, str::FromStr};

/// Move identifier 的 API 参数包装。
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct IdentifierWrapper(pub Identifier);

impl VerifyInput for IdentifierWrapper {
    fn verify(&self) -> anyhow::Result<()> {
        if Identifier::is_valid(self.as_str()) {
            Ok(())
        } else {
            bail!("Identifier is invalid {}", self)
        }
    }
}

impl FromStr for IdentifierWrapper {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self, anyhow::Error> {
        Ok(IdentifierWrapper(Identifier::from_str(s)?))
    }
}

impl From<IdentifierWrapper> for Identifier {
    fn from(value: IdentifierWrapper) -> Identifier {
        value.0
    }
}

impl From<&IdentifierWrapper> for Identifier {
    fn from(value: &IdentifierWrapper) -> Identifier {
        value.0.clone()
    }
}

impl From<Identifier> for IdentifierWrapper {
    fn from(value: Identifier) -> IdentifierWrapper {
        Self(value)
    }
}

impl From<&Identifier> for IdentifierWrapper {
    fn from(value: &Identifier) -> IdentifierWrapper {
        Self(value.clone())
    }
}

impl From<&IdentStr> for IdentifierWrapper {
    fn from(ident_str: &IdentStr) -> Self {
        Self(Identifier::from(ident_str))
    }
}

impl AsRef<IdentStr> for IdentifierWrapper {
    fn as_ref(&self) -> &IdentStr {
        self.0.as_ref()
    }
}

impl Deref for IdentifierWrapper {
    type Target = IdentStr;

    fn deref(&self) -> &IdentStr {
        self.0.deref()
    }
}

impl fmt::Display for IdentifierWrapper {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        Identifier::fmt(&self.0, f)
    }
}

// 与 IdentifierWrapper 不同，此结构体不作为路径参数或查询参数使用。这里定义包装层有两个原因：
// 1. 避免在 API crate 之外的类型上实现 Poem derives。
// 2. 使用 API 已支持的类型表达 EventKey，例如使用 Address 和 U64，而不是 AccountAddress 和 u64。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Object, PartialEq, Serialize)]
pub struct EventGuid {
    pub creation_number: U64,
    pub account_address: Address,
}

impl From<EventKey> for EventGuid {
    fn from(event_key: EventKey) -> Self {
        Self {
            creation_number: U64(event_key.get_creation_number()),
            account_address: Address::from(event_key.get_creator_address()),
        }
    }
}

impl From<EventGuid> for EventKey {
    fn from(event_key_wrapper: EventGuid) -> EventKey {
        EventKey::new(
            event_key_wrapper.creation_number.0,
            event_key_wrapper.account_address.into(),
        )
    }
}

/// `StateKey` 的 API 包装，序列化为十六进制编码字节。
#[derive(Debug, Serialize, Deserialize)]
pub struct StateKeyWrapper(pub StateKey);

impl fmt::Display for StateKeyWrapper {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let hex_string = hex::encode(self.0.encoded());
        write!(f, "{}", hex_string)
    }
}

impl FromStr for StateKeyWrapper {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> anyhow::Result<Self, anyhow::Error> {
        let state_key_prefix: StateKey =
            StateKey::decode(&hex::decode(s).context("Failed to decode StateKey as hex string")?)
                .context("Failed to decode StateKey from hex string")?;
        Ok(StateKeyWrapper(state_key_prefix))
    }
}

impl From<StateKey> for StateKeyWrapper {
    fn from(value: StateKey) -> StateKeyWrapper {
        Self(value)
    }
}

impl From<StateKeyWrapper> for StateKey {
    fn from(value: StateKeyWrapper) -> StateKey {
        value.0
    }
}
