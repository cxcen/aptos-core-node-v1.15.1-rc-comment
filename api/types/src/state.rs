// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::HexEncodedBytes;
use poem_openapi::Object;
use serde::{Deserialize, Serialize};

/// 原始 state value 读取请求。
///
/// `key` 是十六进制编码的 StateKey 字节，API 不在此结构中按 Move type 解码状态值。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct RawStateValueRequest {
    pub key: HexEncodedBytes,
}
