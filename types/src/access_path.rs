// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 假设智能合约中有如下数据结构：
//! ```move
//! struct B {
//!   Map<String, String> mymap;
//! }
//!
//! struct A {
//!   B b;
//!   int my_int;
//! }
//!
//! struct C {
//!   List<int> mylist;
//! }
//!
//! A a;
//! C c;
//! ```
//!
//! 且这些数据属于 Alice。那么对 `a.b.mymap` 的访问可以类比为访问键值存储中 key 为
//! `<Alice>/a/b/mymap` 的条目；同理，对 `c.mylist` 的访问可以类比为查询
//! `<Alice>/c/mylist`。
//!
//! 因此，一个账户的数据可以理解为按目录结构组织，例如：
//! ```text
//!   <Alice>/balance:   10
//!   <Alice>/a/b/mymap: {"Bob" => "abcd", "Carol" => "efgh"}
//!   <Alice>/a/myint:   20
//!   <Alice>/c/mylist:  [3, 5, 7, 9]
//! ```
//! 如果需要查询上面的 map 并找出 "Bob" 对应的值，`address` 会设为 Alice，
//! `path` 可以理解为 `/a/b/mymap/Bob`。
//!
//! 另一方面，如果只想查询 `<Alice>/a/*`，`address` 会设为 Alice，`path` 可以理解为
//! `/a`，并通过 statedb 的 `get_prefix()` 方法做前缀查询。
//!
//! 当前 `AccessPath::path` 的稳定边界不是文本目录，而是 BCS 序列化后的 [`Path`]：
//! 资源路径携带 [`StructTag`]，模块路径携带 [`ModuleId`]。构造和解析时必须通过本文件的
//! helper 或 BCS 反序列化保持与存储层兼容，不能把上面的目录示例当作真实编码格式。

use crate::{
    account_address::AccountAddress,
    state_store::state_key::{inner::StateKeyInner, StateKey},
};
use anyhow::{Error, Result};
use aptos_crypto::hash::HashValue;
use move_core_types::language_storage::{ModuleId, StructTag};
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{convert::TryFrom, fmt, fmt::Formatter};

#[derive(Clone, Eq, PartialEq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
pub struct AccessPath {
    pub address: AccountAddress,
    #[serde(with = "serde_bytes")]
    pub path: Vec<u8>,
}

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for AccessPath {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        (any::<AccountAddress>(), any::<Path>())
            .prop_map(|(address, path)| AccessPath {
                address,
                path: bcs::to_bytes(&path).unwrap(),
            })
            .boxed()
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Hash, Serialize, Deserialize, Ord, PartialOrd)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum Path {
    Code(ModuleId),
    Resource(StructTag),
    ResourceGroup(StructTag),
}

impl fmt::Display for Path {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        match self {
            Path::Code(module_id) => {
                write!(f, "Code({})", module_id)
            },
            Path::Resource(struct_tag) => {
                write!(f, "Resource({})", struct_tag.to_canonical_string())
            },
            Path::ResourceGroup(struct_tag) => {
                write!(f, "ResourceGroup({})", struct_tag.to_canonical_string())
            },
        }
    }
}

pub enum PathType {
    Code,
    Resource,
    ResourceGroup,
}

impl AccessPath {
    pub fn new(address: AccountAddress, path: Vec<u8>) -> Self {
        AccessPath { address, path }
    }

    pub fn resource_path_vec(tag: StructTag) -> Result<Vec<u8>> {
        let r = bcs::to_bytes(&Path::Resource(tag))?;
        Ok(r)
    }

    /// 将资源访问转换为存储层可解析的字节路径，用于定位字段所在位置。
    ///
    /// `type_` 会作为 [`StructTag`] 写入 BCS 编码的 [`Path::Resource`]，因此调用方不应
    /// 手工拼接 `path` 字节。
    pub fn resource_access_path(address: AccountAddress, type_: StructTag) -> Result<AccessPath> {
        Ok(AccessPath {
            address,
            path: AccessPath::resource_path_vec(type_)?,
        })
    }

    pub fn resource_group_path_vec(tag: StructTag) -> Vec<u8> {
        bcs::to_bytes(&Path::ResourceGroup(tag)).expect("Unexpected serialization error")
    }

    /// 将资源组访问转换为存储层可解析的字节路径，用于定位字段所在位置。
    ///
    /// `type_` 会作为 [`StructTag`] 写入 BCS 编码的 [`Path::ResourceGroup`]，与普通资源
    /// 路径共享提取 [`StructTag`] 的边界。
    pub fn resource_group_access_path(address: AccountAddress, type_: StructTag) -> AccessPath {
        AccessPath {
            address,
            path: AccessPath::resource_group_path_vec(type_),
        }
    }

    pub fn code_path_vec(key: ModuleId) -> Vec<u8> {
        bcs::to_bytes(&Path::Code(key)).expect("Unexpected serialization error")
    }

    pub fn code_access_path(key: ModuleId) -> Self {
        let address = *key.address();
        let path = AccessPath::code_path_vec(key);
        AccessPath { address, path }
    }

    /// 从 `self` 中提取结构化资源或模块 [`Path`]。
    pub fn get_path(&self) -> Path {
        bcs::from_bytes::<Path>(&self.path).expect("Unexpected serialization error")
    }

    /// 从 `self` 中提取 [`StructTag`]。
    ///
    /// 只有资源或资源组访问路径会返回 [`Some`]；模块访问路径承载 [`ModuleId`]，因此返回
    /// [`None`]。
    pub fn get_struct_tag(&self) -> Option<StructTag> {
        match self.get_path() {
            Path::Resource(s) => Some(s),
            Path::ResourceGroup(s) => Some(s),
            Path::Code(_) => None,
        }
    }

    /// 提取 [`ModuleId`]。如果该路径不是模块访问，则返回 [`None`]。
    pub fn try_get_module_id(&self) -> Option<ModuleId> {
        match self.get_path() {
            Path::Code(module_id) => Some(module_id),
            Path::Resource(_) | Path::ResourceGroup(_) => None,
        }
    }

    pub fn is_code(&self) -> bool {
        matches!(self.get_path(), Path::Code(_))
    }

    pub fn is_resource_group(&self) -> bool {
        matches!(self.get_path(), Path::ResourceGroup(_))
    }

    pub fn size(&self) -> usize {
        self.address.as_ref().len() + self.path.len()
    }
}

impl fmt::Debug for AccessPath {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "AccessPath {{ address: 0x{}, path: {:?} }}",
            self.address.short_str_lossless(),
            bcs::from_bytes::<Path>(&self.path)
                .map_or_else(|_| hex::encode(&self.path), |path| format!("{}", path)),
        )
    }
}

impl fmt::Display for AccessPath {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        if self.path.len() < 1 + HashValue::LENGTH {
            write!(f, "{:?}", self)
        } else {
            write!(f, "AccessPath {{ address: {:x}, ", self.address)?;
            match self.path[0] {
                p if p == PathType::Resource as u8 => write!(f, "type: Resource, ")?,
                p if p == PathType::Code as u8 => write!(f, "type: Module, ")?,
                p if p == PathType::ResourceGroup as u8 => write!(f, "type: ResourceGroup, ")?,
                tag => write!(f, "type: {:?}, ", tag)?,
            };
            write!(
                f,
                "hash: {:?}, ",
                hex::encode(&self.path[1..=HashValue::LENGTH])
            )?;
            write!(
                f,
                "suffix: {:?} }} ",
                String::from_utf8_lossy(&self.path[1 + HashValue::LENGTH..])
            )
        }
    }
}

impl From<&ModuleId> for AccessPath {
    fn from(id: &ModuleId) -> AccessPath {
        AccessPath {
            address: *id.address(),
            path: id.access_vector(),
        }
    }
}

impl TryFrom<StateKey> for AccessPath {
    type Error = Error;

    fn try_from(state_key: StateKey) -> Result<Self> {
        match state_key.inner() {
            StateKeyInner::AccessPath(access_path) => Ok(access_path.clone()),
            _ => anyhow::bail!("Unsupported state key type"),
        }
    }
}

impl TryFrom<&[u8]> for Path {
    type Error = bcs::Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        bcs::from_bytes::<Path>(bytes)
    }
}

impl TryFrom<&Vec<u8>> for Path {
    type Error = bcs::Error;

    fn try_from(bytes: &Vec<u8>) -> Result<Self, Self::Error> {
        bcs::from_bytes::<Path>(bytes)
    }
}
