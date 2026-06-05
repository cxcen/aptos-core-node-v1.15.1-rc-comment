// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{HexEncodedBytes, MoveType, VerifyInput, VerifyInputWithRecursion};
use poem_openapi::Object;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// `GetTableItem` API 使用的 table item 请求。
///
/// `key_type` / `value_type` 描述 REST JSON 如何按 Move type 解码 table key 和 value；
/// 它们是 API 读取边界的类型提示，不是内部 table 存储格式本身。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct TableItemRequest {
    pub key_type: MoveType,
    pub value_type: MoveType,
    /// table item key 的 JSON 值。
    pub key: Value,
}

impl VerifyInput for TableItemRequest {
    fn verify(&self) -> anyhow::Result<()> {
        self.key_type.verify(0)?;
        self.value_type.verify(0)
    }
}

/// `GetTableItemRaw` API 使用的 table item 请求。
///
/// raw 变体直接使用十六进制编码 key 字节，不要求服务端按 Move type 解码。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct RawTableItemRequest {
    pub key: HexEncodedBytes,
}
