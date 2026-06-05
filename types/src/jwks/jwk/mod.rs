// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 单个 JWK 的 Move/Rust 互转。
//!
//! 链上存储使用 `JWKMoveStruct` 包装 Move `Any` variant；Rust 验证路径通常先转为
//! `JWK` enum，再按 RSA 或 unsupported 类型处理。unsupported JWK 只能保留和传播
//! 原始载荷，不能用于 keyless JWT 签名验证。

#![allow(clippy::match_result_ok)]

use crate::{
    jwks::{rsa::RSA_JWK, unsupported::UnsupportedJWK, KID},
    move_any::{Any as MoveAny, AsMoveAny},
    move_utils::as_move_value::AsMoveValue,
};
use anyhow::anyhow;
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use move_core_types::value::{MoveStruct, MoveValue};
use poem_openapi_derive::Union;
use serde::{Deserialize, Serialize};
use std::{
    cmp::Ordering,
    fmt::{Debug, Formatter},
};

/// Move 类型 `0x1::jwks::JWK` 的 Rust 映射。
///
/// 读取包含 JWK 的链上配置时会得到该类型；从 Rust 调用接收 JWK 的 Move 函数时
/// 也应传入该类型。若只在 Rust 侧处理，建议转换成下面的 `JWK` enum。
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub struct JWKMoveStruct {
    pub variant: MoveAny,
}

impl Debug for JWKMoveStruct {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let jwk = JWK::try_from(self);
        f.debug_struct("JWKMoveStruct")
            .field("variant", &jwk)
            .finish()
    }
}

impl AsMoveValue for JWKMoveStruct {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.variant.as_move_value()]))
    }
}

impl From<RSA_JWK> for JWKMoveStruct {
    fn from(rsa_jwk: RSA_JWK) -> Self {
        JWKMoveStruct::from(JWK::RSA(rsa_jwk))
    }
}

/// 更适合 Rust 侧使用的 JWK enum，可与 `JWKMoveStruct` 互转。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Union)]
pub enum JWK {
    RSA(RSA_JWK),
    Unsupported(UnsupportedJWK),
}

impl JWK {
    pub fn id(&self) -> KID {
        match self {
            JWK::RSA(rsa) => rsa.id(),
            JWK::Unsupported(unsupported) => unsupported.id(),
        }
    }
}

impl PartialOrd for JWK {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for JWK {
    fn cmp(&self, other: &Self) -> Ordering {
        self.id().cmp(&other.id())
    }
}

impl From<serde_json::Value> for JWK {
    fn from(value: serde_json::Value) -> Self {
        match RSA_JWK::try_from(&value) {
            Ok(rsa) => Self::RSA(rsa),
            Err(_) => {
                let unsupported = UnsupportedJWK::from(value);
                Self::Unsupported(unsupported)
            },
        }
    }
}

impl From<JWK> for JWKMoveStruct {
    fn from(jwk: JWK) -> Self {
        let variant = match jwk {
            JWK::RSA(variant) => variant.as_move_any(),
            JWK::Unsupported(variant) => variant.as_move_any(),
        };
        JWKMoveStruct { variant }
    }
}

impl TryFrom<&JWKMoveStruct> for JWK {
    type Error = anyhow::Error;

    fn try_from(value: &JWKMoveStruct) -> Result<Self, Self::Error> {
        match value.variant.type_name.as_str() {
            RSA_JWK::MOVE_TYPE_NAME => {
                let rsa_jwk =
                    MoveAny::unpack(RSA_JWK::MOVE_TYPE_NAME, value.variant.clone()).map_err(|e|anyhow!("converting from jwk move struct to jwk failed with move any to rsa unpacking error: {e}"))?;
                Ok(Self::RSA(rsa_jwk))
            },
            UnsupportedJWK::MOVE_TYPE_NAME => {
                let unsupported_jwk =
                    MoveAny::unpack(UnsupportedJWK::MOVE_TYPE_NAME, value.variant.clone()).map_err(|e|anyhow!("converting from jwk move struct to jwk failed with move any to unsupported unpacking error: {e}"))?;
                Ok(Self::Unsupported(unsupported_jwk))
            },
            _ => Err(anyhow!(
                "converting from jwk move struct to jwk failed with unknown variant"
            )),
        }
    }
}

#[cfg(test)]
mod tests;
