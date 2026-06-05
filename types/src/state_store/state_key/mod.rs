// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#![allow(clippy::non_canonical_partial_ord_impl)]

pub mod inner;
pub mod prefix;
pub mod registry;
#[cfg(test)]
mod tests;

use crate::{
    access_path,
    access_path::AccessPath,
    on_chain_config::OnChainConfig,
    state_store::{
        state_key::{
            inner::{StateKeyDecodeErr, StateKeyTag},
            registry::{Entry, REGISTRY},
        },
        table::TableHandle,
    },
};
use anyhow::Result;
use aptos_crypto::{
    hash::{CryptoHash, DummyHasher},
    HashValue,
};
use bytes::Bytes;
use inner::StateKeyInner;
use move_core_types::{
    account_address::AccountAddress,
    identifier::IdentStr,
    language_storage::{ModuleId, StructTag},
    move_resource::MoveResource,
};
use num_traits::FromPrimitive;
use serde::{de::Error, Deserialize, Deserializer, Serialize, Serializer};
use std::{
    cmp::Ordering,
    fmt,
    fmt::{Debug, Formatter},
    hash::Hash,
    sync::Arc,
};

/// Aptos 状态存储中的键。
///
/// `StateKey` 对 `StateKeyInner` 做 intern/cache 包装：同一个逻辑键会通过 registry 共享
/// `Arc<Entry>`，其中同时保存反序列化结构、物理存储编码和哈希。序列化边界仍由
/// `StateKeyInner`/`decode` 定义，调用方不应手工拼接字符串路径。
#[derive(Clone)]
pub struct StateKey(Arc<Entry>);

impl Debug for StateKey {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        self.inner().fmt(f)
    }
}

impl StateKey {
    /// 返回物理存储使用的编码字节。
    pub fn encoded(&self) -> &Bytes {
        &self.0.encoded
    }

    /// 从物理存储中的序列化字节恢复 `StateKey`。
    ///
    /// 编码首字节是 `StateKeyTag`，后续内容根据 tag 解析为 access path、table item 或 raw key。
    /// 这是 storage/schema 与类型层之间的边界，解析失败必须作为数据格式错误返回。
    pub fn decode(val: &[u8]) -> Result<StateKey, StateKeyDecodeErr> {
        use access_path::Path;

        if val.is_empty() {
            return Err(StateKeyDecodeErr::EmptyInput);
        }
        let tag = val[0];
        let state_key_tag =
            StateKeyTag::from_u8(tag).ok_or(StateKeyDecodeErr::UnknownTag { unknown_tag: tag })?;
        let myself = match state_key_tag {
            StateKeyTag::AccessPath => {
                let AccessPath { address, path } = bcs::from_bytes(&val[1..])?;
                let path: Path = bcs::from_bytes(&path)?;
                match path {
                    Path::Code(ModuleId { address, name }) => Self::module(&address, &name),
                    Path::Resource(struct_tag) => Self::resource(&address, &struct_tag)?,
                    Path::ResourceGroup(struct_tag) => Self::resource_group(&address, &struct_tag),
                }
            },
            StateKeyTag::TableItem => {
                const HANDLE_SIZE: usize = std::mem::size_of::<TableHandle>();
                if val.len() < 1 + HANDLE_SIZE {
                    return Err(StateKeyDecodeErr::NotEnoughBytes {
                        tag,
                        num_bytes: val.len(),
                    });
                }
                let handle = bcs::from_bytes(&val[1..1 + HANDLE_SIZE])?;
                Self::table_item(&handle, &val[1 + HANDLE_SIZE..])
            },
            StateKeyTag::Raw => Self::raw(&val[1..]),
        };
        Ok(myself)
    }

    /// 返回预先计算的状态键哈希引用。
    pub fn crypto_hash_ref(&self) -> &HashValue {
        &self.0.hash_value
    }

    /// 返回逻辑键大小，不包含 tag 和外层编码开销。
    pub fn size(&self) -> usize {
        match self.inner() {
            StateKeyInner::AccessPath(access_path) => access_path.size(),
            StateKeyInner::TableItem { handle, key } => handle.size() + key.len(),
            StateKeyInner::Raw(bytes) => bytes.len(),
        }
    }

    /// 从已反序列化的内部表示恢复 `StateKey`。
    ///
    /// 该函数公开仅用于 benchmark；生产代码应使用 `resource`、`module`、`table_item` 等强类型构造器。
    pub fn from_deserialized(deserialized: StateKeyInner) -> Result<Self> {
        use access_path::Path;

        let myself = match deserialized {
            StateKeyInner::AccessPath(AccessPath { address, path }) => {
                match bcs::from_bytes::<Path>(&path) {
                    Err(err) => {
                        if cfg!(feature = "fuzzing") {
                            // 为满足 analyze-serde-formats 测试，fuzzing 模式不在这里报错。
                            // 另一种做法是把 `AccessPath::path: Vec<u8>` 包进 enum。
                            Self::raw(&bcs::to_bytes(&(address, path)).unwrap())
                        } else {
                            return Err(err.into());
                        }
                    },
                    Ok(Path::Code(module_id)) => Self::module_id(&module_id),
                    Ok(Path::Resource(struct_tag)) => Self::resource(&address, &struct_tag)?,
                    Ok(Path::ResourceGroup(struct_tag)) => {
                        Self::resource_group(&address, &struct_tag)
                    },
                }
            },
            StateKeyInner::TableItem { handle, key } => Self::table_item(&handle, &key),
            StateKeyInner::Raw(bytes) => Self::raw(&bytes),
        };

        Ok(myself)
    }

    /// 构造账户资源状态键。
    pub fn resource(address: &AccountAddress, struct_tag: &StructTag) -> Result<Self> {
        Ok(Self(REGISTRY.resource(struct_tag, address).get_or_add(
            struct_tag,
            address,
            || {
                Ok(StateKeyInner::AccessPath(AccessPath::resource_access_path(
                    *address,
                    struct_tag.clone(),
                )?))
            },
        )?))
    }

    /// 根据 `MoveResource` 类型构造账户资源状态键。
    pub fn resource_typed<T: MoveResource>(address: &AccountAddress) -> Result<Self> {
        Self::resource(address, &T::struct_tag())
    }

    /// 构造链上配置资源的状态键。
    pub fn on_chain_config<T: OnChainConfig>() -> Result<Self> {
        Self::resource(T::address(), &T::struct_tag())
    }

    /// 构造 resource group 状态键。
    pub fn resource_group(address: &AccountAddress, struct_tag: &StructTag) -> Self {
        Self(
            REGISTRY
                .resource_group(struct_tag, address)
                .get_or_add(struct_tag, address, || {
                    Ok(StateKeyInner::AccessPath(
                        AccessPath::resource_group_access_path(*address, struct_tag.clone()),
                    ))
                })
                .expect("only possible error is resource path serialization"),
        )
    }

    /// 构造模块代码状态键。
    pub fn module(address: &AccountAddress, name: &IdentStr) -> Self {
        Self(
            REGISTRY
                .module(address, name)
                .get_or_add(address, name, || {
                    Ok(StateKeyInner::AccessPath(AccessPath::code_access_path(
                        ModuleId::new(*address, name.to_owned()),
                    )))
                })
                .expect("only possible error is resource path serialization"),
        )
    }

    /// 从 `ModuleId` 构造模块代码状态键。
    pub fn module_id(module_id: &ModuleId) -> Self {
        Self::module(&module_id.address, &module_id.name)
    }

    /// 构造 table item 状态键。
    pub fn table_item(handle: &TableHandle, key: &[u8]) -> Self {
        Self(
            REGISTRY
                .table_item(handle, key)
                .get_or_add(handle, key, || {
                    Ok(StateKeyInner::TableItem {
                        handle: *handle,
                        key: key.to_vec(),
                    })
                })
                .expect("only possible error is resource path serialization"),
        )
    }

    /// 构造 raw 状态键，主要用于测试、fuzzing 或兼容无法解析的历史输入。
    pub fn raw(bytes: &[u8]) -> Self {
        Self(
            REGISTRY
                .raw(bytes)
                .get_or_add(bytes, &(), || Ok(StateKeyInner::Raw(bytes.to_vec())))
                .expect("only possible error is resource path serialization"),
        )
    }

    /// 返回反序列化后的内部键表示。
    pub fn inner(&self) -> &StateKeyInner {
        &self.0.deserialized
    }

    /// 根据键哈希的第一个 nibble 返回 shard id。
    pub fn get_shard_id(&self) -> usize {
        usize::from(self.crypto_hash_ref().nibble(0))
    }

    /// 判断该键是否指向 Aptos framework 代码地址。
    pub fn is_aptos_code(&self) -> bool {
        match self.inner() {
            StateKeyInner::AccessPath(access_path) => {
                access_path.is_code()
                    && (access_path.address == AccountAddress::ONE
                        || access_path.address == AccountAddress::THREE
                        || access_path.address == AccountAddress::FOUR)
            },
            _ => false,
        }
    }
}

impl CryptoHash for StateKey {
    type Hasher = DummyHasher;

    fn hash(&self) -> HashValue {
        *self.crypto_hash_ref()
    }
}

impl Serialize for StateKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.inner().serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for StateKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let inner = StateKeyInner::deserialize(deserializer)?;
        Self::from_deserialized(inner).map_err(Error::custom)
    }
}

impl PartialEq for StateKey {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for StateKey {}

impl Hash for StateKey {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write(self.crypto_hash_ref().as_ref())
    }
}

impl PartialOrd for StateKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        // TODO: 考虑更高效的 `PartialOrd` 和 `Ord`，也许放到另一个 wrapper 类型中，
        //       让 key 能以更低成本存入 `BTreeSet`。
        self.0.deserialized.partial_cmp(&other.0.deserialized)
    }
}

impl Ord for StateKey {
    fn cmp(&self, other: &Self) -> Ordering {
        self.0.deserialized.cmp(&other.0.deserialized)
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl proptest::arbitrary::Arbitrary for StateKey {
    type Parameters = ();
    type Strategy = proptest::strategy::BoxedStrategy<Self>;

    fn arbitrary_with(_args: ()) -> Self::Strategy {
        use proptest::strategy::Strategy;

        proptest::prelude::any::<StateKeyInner>()
            .prop_map(|inner| StateKey::from_deserialized(inner).unwrap())
            .boxed()
    }
}
