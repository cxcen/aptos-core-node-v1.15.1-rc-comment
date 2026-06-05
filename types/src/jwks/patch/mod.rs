// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! JWK patch 操作的 Move/Rust 表示。
//!
//! patch 类型用于 genesis 或治理路径表达对 provider JWK 集合的 upsert。消费方仍需
//! 把 patch 应用到正确 issuer/version 的集合上，不能把单个 patch 当成完整信任根。

use crate::{
    jwks::jwk::{JWKMoveStruct, JWK},
    move_any::{Any as MoveAny, AsMoveAny},
    move_utils::as_move_value::AsMoveValue,
};
use move_core_types::value::{MoveStruct, MoveValue};
use serde::{Deserialize, Serialize};

/// Move `Any` 包装后的 JWK patch。
pub struct PatchJWKMoveStruct {
    pub variant: MoveAny,
}

impl AsMoveValue for PatchJWKMoveStruct {
    fn as_move_value(&self) -> MoveValue {
        MoveValue::Struct(MoveStruct::Runtime(vec![self.variant.as_move_value()]))
    }
}

impl From<PatchUpsertJWK> for PatchJWKMoveStruct {
    fn from(patch: PatchUpsertJWK) -> Self {
        Self {
            variant: patch.as_move_any(),
        }
    }
}

/// 对某个 issuer upsert 单个 JWK 的 patch。
#[derive(Clone, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchUpsertJWK {
    pub issuer: String,
    pub jwk: JWKMoveStruct,
}

impl AsMoveAny for PatchUpsertJWK {
    const MOVE_TYPE_NAME: &'static str = "0x1::jwks::PatchUpsertJWK";
}

/// genesis layout 中使用的 issuer + JWK 表示。
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct IssuerJWK {
    pub issuer: String,
    pub jwk: JWK,
}
