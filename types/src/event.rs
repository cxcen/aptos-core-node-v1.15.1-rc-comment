// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::account_address::AccountAddress;
#[cfg(any(test, feature = "fuzzing"))]
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::fmt;

/// 表示用户可监听的 Event stream 的全局唯一 ID。
///
/// 按设计，`EventKey` 的低位部分与账户地址相同。它只适用于 V1 event stream；
/// V2 module event 没有 `EventKey`。
#[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct EventKey {
    creation_number: u64,
    account_address: AccountAddress,
}

impl EventKey {
    pub fn new(creation_number: u64, account_address: AccountAddress) -> Self {
        Self {
            creation_number,
            account_address,
        }
    }

    /// 将 event key 转换为字节数组。
    pub fn to_bytes(&self) -> Vec<u8> {
        bcs::to_bytes(&self).unwrap()
    }

    /// 获取该 event key 中的账户地址部分。
    pub fn get_creator_address(&self) -> AccountAddress {
        self.account_address
    }

    /// 如果这是 `get_creator_address()` 创建的第 `i` 个 `EventKey`，返回 `i`。
    pub fn get_creation_number(&self) -> u64 {
        self.creation_number
    }

    #[cfg(any(test, feature = "fuzzing"))]
    /// 创建用于测试的随机 event key。
    pub fn random() -> Self {
        let mut rng = OsRng;
        let salt = rng.next_u64();
        EventKey::new(salt, AccountAddress::random())
    }

    pub fn size(&self) -> usize {
        8 /* u64 */ + 32 /* address */
    }
}

impl fmt::LowerHex for EventKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if f.alternate() {
            write!(f, "0x")?;
        }

        for byte in self.to_bytes() {
            write!(f, "{:02x}", byte)?;
        }

        Ok(())
    }
}

impl fmt::Display for EventKey {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        write!(f, "{:x}", self)
    }
}

#[derive(Clone, Copy, Debug)]
/// EventKey 字节解析失败。
pub struct EventKeyParseError;

impl fmt::Display for EventKeyParseError {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        write!(f, "unable to parse EventKey")
    }
}

impl std::error::Error for EventKeyParseError {}

/// Event Handle 资源的 Rust 表示。
///
/// 该资源保存 V1 event stream 的计数器和 key；module event V2 不依赖该资源。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventHandle {
    /// event stream 中的事件数量。
    count: u64,
    /// 关联的全局唯一 key，用作 EventStore 的键。
    key: EventKey,
}

impl EventHandle {
    /// 构造新的 Event Handle。
    pub fn new(key: EventKey, count: u64) -> Self {
        EventHandle { count, key }
    }

    /// 返回该事件在 EventStore 中的存储 key。
    pub fn key(&self) -> &EventKey {
        &self.key
    }

    /// 返回该 handle 的计数器。
    pub fn count(&self) -> u64 {
        self.count
    }

    #[cfg(any(test, feature = "fuzzing"))]
    /// 创建用于测试的随机 Event Handle。
    pub fn random(count: u64) -> Self {
        Self {
            key: EventKey::random(),
            count,
        }
    }

    pub fn count_mut(&mut self) -> &mut u64 {
        &mut self.count
    }
}
