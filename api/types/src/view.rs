// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{EntryFunctionId, MoveType};
use aptos_types::serde_helper::vec_bytes;
use move_core_types::{
    identifier::Identifier,
    language_storage::{ModuleId, TypeTag},
};
use poem_openapi::Object;
use serde::{Deserialize, Serialize};

/// Move View Function API 的请求体。
///
/// `arguments` 是 REST JSON 表示，后续会按 `function` 的 ABI 和 `type_arguments` 转换为 VM
/// 可执行参数；该 JSON 表示不等同于内部 BCS 参数本身。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Object)]
pub struct ViewRequest {
    pub function: EntryFunctionId,
    /// 函数的 type arguments。
    pub type_arguments: Vec<MoveType>,
    /// 函数的 JSON arguments。
    pub arguments: Vec<serde_json::Value>,
}

#[derive(Clone, Debug, Hash, Eq, PartialEq, Serialize, Deserialize)]
pub struct ViewFunction {
    pub module: ModuleId,
    pub function: Identifier,
    pub ty_args: Vec<TypeTag>,
    #[serde(with = "vec_bytes")]
    pub args: Vec<Vec<u8>>,
}
