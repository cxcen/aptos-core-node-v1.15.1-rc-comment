// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    on_chain_config::CurrentTimeMicroseconds, proof::SparseMerkleRangeProof,
    state_store::state_key::StateKey, transaction::Version,
};
use aptos_crypto::{hash::SPARSE_MERKLE_PLACEHOLDER_HASH, HashValue};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use bytes::Bytes;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::{arbitrary::Arbitrary, collection::vec, prelude::*};
use rapidhash::rapidhash;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// `StateValueMetadata` 的持久化表示。
///
/// V0 只记录旧版 deposit；V1 区分 slot deposit 和 bytes deposit。反序列化后会转换为统一的
/// 内存形态。
#[derive(Deserialize, Serialize)]
#[serde(rename = "StateValueMetadata")]
pub enum PersistedStateValueMetadata {
    V0 {
        deposit: u64,
        creation_time_usecs: u64,
    },
    V1 {
        slot_deposit: u64,
        bytes_deposit: u64,
        creation_time_usecs: u64,
    },
}

impl PersistedStateValueMetadata {
    pub fn into_in_mem_form(self) -> StateValueMetadata {
        match self {
            PersistedStateValueMetadata::V0 {
                deposit,
                creation_time_usecs,
            } => StateValueMetadata::new_impl(deposit, 0, creation_time_usecs),
            PersistedStateValueMetadata::V1 {
                slot_deposit,
                bytes_deposit,
                creation_time_usecs,
            } => StateValueMetadata::new_impl(slot_deposit, bytes_deposit, creation_time_usecs),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
struct StateValueMetadataInner {
    slot_deposit: u64,
    bytes_deposit: u64,
    creation_time_usecs: u64,
}

/// 状态值 metadata。
///
/// `None` 表示旧版无 metadata 状态值；`Some` 表示已升级到包含 deposit 和创建时间的形态。
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StateValueMetadata {
    inner: Option<StateValueMetadataInner>,
}

impl StateValueMetadata {
    pub fn into_persistable(self) -> Option<PersistedStateValueMetadata> {
        self.inner.map(|inner| {
            let StateValueMetadataInner {
                slot_deposit,
                bytes_deposit,
                creation_time_usecs,
            } = inner;
            if bytes_deposit == 0 {
                PersistedStateValueMetadata::V0 {
                    deposit: slot_deposit,
                    creation_time_usecs,
                }
            } else {
                PersistedStateValueMetadata::V1 {
                    slot_deposit,
                    bytes_deposit,
                    creation_time_usecs,
                }
            }
        })
    }

    pub fn new(
        slot_deposit: u64,
        bytes_deposit: u64,
        creation_time_usecs: &CurrentTimeMicroseconds,
    ) -> Self {
        Self::new_impl(
            slot_deposit,
            bytes_deposit,
            creation_time_usecs.microseconds,
        )
    }

    pub fn legacy(slot_deposit: u64, creation_time_usecs: &CurrentTimeMicroseconds) -> Self {
        Self::new(slot_deposit, 0, creation_time_usecs)
    }

    pub fn placeholder(creation_time_usecs: &CurrentTimeMicroseconds) -> Self {
        Self::legacy(0, creation_time_usecs)
    }

    pub fn none() -> Self {
        Self { inner: None }
    }

    fn new_impl(slot_deposit: u64, bytes_deposit: u64, creation_time_usecs: u64) -> Self {
        Self {
            inner: Some(StateValueMetadataInner {
                slot_deposit,
                bytes_deposit,
                creation_time_usecs,
            }),
        }
    }

    pub fn is_none(&self) -> bool {
        self.inner.is_none()
    }

    fn inner(&self) -> Option<&StateValueMetadataInner> {
        self.inner.as_ref()
    }

    pub fn creation_time_usecs(&self) -> u64 {
        self.inner().map_or(0, |v1| v1.creation_time_usecs)
    }

    pub fn slot_deposit(&self) -> u64 {
        self.inner().map_or(0, |v1| v1.slot_deposit)
    }

    pub fn bytes_deposit(&self) -> u64 {
        self.inner().map_or(0, |v1| v1.bytes_deposit)
    }

    pub fn total_deposit(&self) -> u64 {
        self.slot_deposit() + self.bytes_deposit()
    }

    pub fn maybe_upgrade(&mut self) -> &mut Self {
        *self = Self::new_impl(
            self.slot_deposit(),
            self.bytes_deposit(),
            self.creation_time_usecs(),
        );
        self
    }

    fn expect_upgraded(&mut self) -> &mut StateValueMetadataInner {
        self.inner.as_mut().expect("State metadata is None.")
    }

    pub fn set_slot_deposit(&mut self, amount: u64) {
        self.expect_upgraded().slot_deposit = amount;
    }

    pub fn set_bytes_deposit(&mut self, amount: u64) {
        self.expect_upgraded().bytes_deposit = amount;
    }
}

/// `StateValue` 的持久化表示。
///
/// V0 保留旧版裸 bytes 编码；`WithMetadata` 同时持久化值字节和 metadata。内存中的 rapid hash
/// 缓存不会持久化。
#[derive(BCSCryptoHash, CryptoHasher, Deserialize, Serialize)]
#[serde(rename = "StateValue")]
enum PersistedStateValue {
    V0(Bytes),
    WithMetadata {
        data: Bytes,
        metadata: PersistedStateValueMetadata,
    },
}

impl PersistedStateValue {
    fn into_in_mem_form(self) -> StateValue {
        match self {
            PersistedStateValue::V0(data) => StateValue::new_legacy(data),
            PersistedStateValue::WithMetadata { data, metadata } => {
                StateValue::new_with_metadata(data, metadata.into_in_mem_form())
            },
        }
    }
}

/// 状态存储中的值。
///
/// `data` 是 Move 资源、table item 或模块等上层对象的 BCS bytes；`metadata` 记录存储费用相关
/// 信息；`maybe_rapid_hash` 只是较大值相等性比较的快速路径缓存，不参与序列化或共识哈希。
#[derive(Clone, Debug, BCSCryptoHash, CryptoHasher)]
pub struct StateValue {
    data: Bytes,
    metadata: StateValueMetadata,
    maybe_rapid_hash: Option<(u64, usize)>,
}

impl PartialEq for StateValue {
    fn eq(&self, other: &Self) -> bool {
        // 快速路径：如果两边都有 rapid hash 且不同，则值不可能相等。
        if let (Some(hash1), Some(hash2)) = (&self.maybe_rapid_hash, &other.maybe_rapid_hash) {
            if hash1 != hash2 {
                return false;
            }
        }

        // 完整比较仍以 data 和 metadata 为准。
        self.data == other.data && self.metadata == other.metadata
    }
}

impl Eq for StateValue {}

pub const ARB_STATE_VALUE_MAX_SIZE: usize = 100;

/// 为优化相等性检查而计算 rapid hash 的状态值大小阈值。
pub const RAPID_HASH_THRESHOLD: usize = 32;

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for StateValue {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        vec(any::<u8>(), 0..=ARB_STATE_VALUE_MAX_SIZE)
            .prop_map(|bytes| StateValue::new_legacy(bytes.into()))
            .boxed()
    }
}

impl<'de> Deserialize<'de> for StateValue {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        Ok(PersistedStateValue::deserialize(deserializer)?.into_in_mem_form())
    }
}

impl Serialize for StateValue {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        self.to_persistable_form().serialize(serializer)
    }
}

impl StateValue {
    /// 当数据足够大时计算 rapid hash，否则返回 `None`。
    fn compute_rapid_hash(data: &Bytes) -> Option<(u64, usize)> {
        (data.len() >= RAPID_HASH_THRESHOLD).then(|| (rapidhash(data), data.len()))
    }

    fn to_persistable_form(&self) -> PersistedStateValue {
        let Self {
            data,
            metadata,
            maybe_rapid_hash: _,
        } = self.clone();
        let metadata = metadata.into_persistable();
        match metadata {
            None => PersistedStateValue::V0(data),
            Some(metadata) => PersistedStateValue::WithMetadata { data, metadata },
        }
    }

    /// 使用旧版无 metadata 形态构造状态值。
    pub fn new_legacy(bytes: Bytes) -> Self {
        Self::new_with_metadata(bytes, StateValueMetadata::none())
    }

    /// 使用 bytes 和 metadata 构造状态值，并按需初始化 rapid hash 缓存。
    pub fn new_with_metadata(data: Bytes, metadata: StateValueMetadata) -> Self {
        let maybe_rapid_hash = Self::compute_rapid_hash(&data);
        Self {
            data,
            metadata,
            maybe_rapid_hash,
        }
    }

    /// 返回状态值 bytes 大小。
    pub fn size(&self) -> usize {
        self.bytes().len()
    }

    /// 返回状态值原始 bytes。
    pub fn bytes(&self) -> &Bytes {
        &self.data
    }

    /// 对状态值内容执行 bytes-to-bytes 转换，并保持 metadata 不变。
    pub fn map_bytes<F: FnOnce(Bytes) -> anyhow::Result<Bytes>>(
        mut self,
        f: F,
    ) -> anyhow::Result<StateValue> {
        self.data = f(self.data)?;
        self.maybe_rapid_hash = Self::compute_rapid_hash(&self.data);
        Ok(self)
    }

    /// 消耗状态值并返回原始 bytes。
    pub fn into_bytes(self) -> Bytes {
        self.data
    }

    /// 替换状态值 bytes，并重新计算 rapid hash 缓存。
    pub fn set_bytes(&mut self, data: Bytes) {
        self.data = data;
        self.maybe_rapid_hash = Self::compute_rapid_hash(&self.data);
    }

    /// 返回状态值 metadata。
    pub fn metadata(&self) -> &StateValueMetadata {
        &self.metadata
    }

    /// 返回可变 metadata 引用。
    pub fn metadata_mut(&mut self) -> &mut StateValueMetadata {
        &mut self.metadata
    }

    /// 消耗状态值并返回 metadata。
    pub fn into_metadata(self) -> StateValueMetadata {
        self.metadata
    }

    /// 拆出 metadata 和原始 bytes。
    pub fn unpack(self) -> (StateValueMetadata, Bytes) {
        let Self {
            data,
            metadata,
            maybe_rapid_hash: _,
        } = self;

        (metadata, data)
    }
}

// #[cfg(any(test, feature = "fuzzing"))]
impl From<Vec<u8>> for StateValue {
    fn from(bytes: Vec<u8>) -> Self {
        StateValue::new_legacy(bytes.into())
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl From<Bytes> for StateValue {
    fn from(bytes: Bytes) -> Self {
        StateValue::new_legacy(bytes)
    }
}

/// TODO(joshlind): 开始支持该结构后，为它添加证明实现（例如 `verify()`）和单元测试。
///
/// 某个版本下全量状态值的一段 chunk。
///
/// 它类似 `StateSnapshotChunk`，但所有数据都直接包含在结构体内，而不是通过指针或文件位置句柄引用。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
pub struct StateValueChunkWithProof {
    pub first_index: u64,     // chunk 中第一个 hashed state index。
    pub last_index: u64,      // chunk 中最后一个 hashed state index。
    pub first_key: HashValue, // chunk 中第一个 hashed state key。
    pub last_key: HashValue,  // chunk 中最后一个 hashed state key。
    pub raw_values: Vec<(StateKey, StateValue)>, // hashed state key 及其原始状态值。
    pub proof: SparseMerkleRangeProof, // 证明该 chunk 属于 hashed states 的范围证明。
    pub root_hash: HashValue, // 该 chunk 对应 sparse merkle tree 的根哈希。
}

impl StateValueChunkWithProof {
    /// 当且仅当该 chunk 是最后一个 chunk 时返回 true。
    ///
    /// 即该 chunk 之后没有更多状态值需要写入存储。
    pub fn is_last_chunk(&self) -> bool {
        let right_siblings = self.proof.right_siblings();
        right_siblings
            .iter()
            .all(|sibling| *sibling == *SPARSE_MERKLE_PLACEHOLDER_HASH)
    }
}

/// 表示某个状态值自 `stale_since_version` 起变为 stale。
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(proptest_derive::Arbitrary))]
pub struct StaleStateValueByKeyHashIndex {
    /// 节点被覆盖并变为 stale 的起始版本。
    pub stale_since_version: Version,
    /// 该记录关联值的版本；如果这是该 key 的首次写入且没有可裁剪的旧版本，则为
    /// [`Self::NO_PREV_VERSION`]。
    pub version: Version,
    /// 标识该记录关联值的 `StateKey` 哈希。
    pub state_key_hash: HashValue,
}

impl StaleStateValueByKeyHashIndex {
    /// 首次创建 key 且不存在旧版本时用作 `version` 的哨兵值。
    ///
    /// 这允许截断流程发现并清理新建 key；pruner 会通过该哨兵跳过无效删除。
    pub const NO_PREV_VERSION: Version = Version::MAX;

    /// 若该索引项表示首次写入 key（没有可裁剪旧值），则返回 true。
    pub fn is_first_write(&self) -> bool {
        self.version == Self::NO_PREV_VERSION
    }
}
