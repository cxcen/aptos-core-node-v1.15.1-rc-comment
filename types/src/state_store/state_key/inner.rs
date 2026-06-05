// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{access_path::AccessPath, state_store::table::TableHandle};
use aptos_crypto_derive::CryptoHasher;
use bytes::{BufMut, Bytes, BytesMut};
use num_derive::{FromPrimitive, ToPrimitive};
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    fmt::{Debug, Formatter},
    io::Write,
};
use thiserror::Error;

/// 物理存储编码中的首字节 tag。
///
/// tag 决定后续字节如何解释：access path、table item 或测试/兼容用 raw key。
#[repr(u8)]
#[derive(Clone, Debug, FromPrimitive, ToPrimitive)]
pub enum StateKeyTag {
    AccessPath,
    TableItem,
    Raw = 255,
}

/// [`StateKey::decode`] 从物理存储字节反序列化失败时返回的错误。
#[derive(Debug, Error)]
pub enum StateKeyDecodeErr {
    /// 输入为空，无法读取 tag。
    #[error("Missing tag due to empty input")]
    EmptyInput,

    /// 输入首字节不是已知 `StateKeyTag`。
    #[error("lead tag byte is unknown: {}", unknown_tag)]
    UnknownTag { unknown_tag: u8 },

    /// tag 已知，但后续字节不足以解析对应变体。
    #[error("Not enough bytes: tag: {}, num bytes: {}", tag, num_bytes)]
    NotEnoughBytes { tag: u8, num_bytes: usize },

    #[error(transparent)]
    BcsError(#[from] bcs::Error),

    #[error(transparent)]
    AnyHow(#[from] anyhow::Error),
}

/// `StateKey` 的逻辑内部表示。
///
/// 该 enum 是 serde 视角下的结构化键；真正写入物理存储前，还会由 `encode` 加上
/// `StateKeyTag` 并按变体编码。
#[derive(Clone, CryptoHasher, Eq, PartialEq, Serialize, Deserialize, Ord, PartialOrd, Hash)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
#[serde(rename = "StateKey")]
pub enum StateKeyInner {
    AccessPath(AccessPath),
    TableItem {
        handle: TableHandle,
        #[serde(with = "serde_bytes")]
        key: Vec<u8>,
    },
    // 仅用于测试、fuzzing 或兼容无法解析的输入。
    #[serde(with = "serde_bytes")]
    Raw(Vec<u8>),
}

impl StateKeyInner {
    /// 序列化为物理存储使用的字节。
    ///
    /// 输出首字节是 `StateKeyTag`，后续字节为对应变体的 BCS 或原始 key 字节。
    pub(crate) fn encode(&self) -> anyhow::Result<Bytes> {
        let mut writer = BytesMut::new().writer();

        match self {
            StateKeyInner::AccessPath(access_path) => {
                writer.write_all(&[StateKeyTag::AccessPath as u8])?;
                bcs::serialize_into(&mut writer, access_path)?;
            },
            StateKeyInner::TableItem { handle, key } => {
                writer.write_all(&[StateKeyTag::TableItem as u8])?;
                bcs::serialize_into(&mut writer, &handle)?;
                writer.write_all(key)?;
            },
            StateKeyInner::Raw(raw_bytes) => {
                writer.write_all(&[StateKeyTag::Raw as u8])?;
                writer.write_all(raw_bytes)?;
            },
        };

        Ok(writer.into_inner().into())
    }
}

impl Debug for StateKeyInner {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            StateKeyInner::AccessPath(ap) => {
                write!(f, "StateKey::{:?}", ap)
            },
            StateKeyInner::TableItem { handle, key } => {
                write!(
                    f,
                    "StateKey::TableItem {{ handle: {:x}, key: {} }}",
                    handle.0,
                    hex::encode(key),
                )
            },
            StateKeyInner::Raw(bytes) => {
                write!(f, "StateKey::Raw({})", hex::encode(bytes),)
            },
        }
    }
}
