// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{
    account_config::{
        DepositEvent, NewBlockEvent, NewEpochEvent, WithdrawEvent, NEW_EPOCH_EVENT_MOVE_TYPE_TAG,
        NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG,
    },
    dkg::{chunky_dkg::ChunkyDKGStartEvent, DKGStartEvent},
    event::EventKey,
    jwks::ObservedJWKsUpdated,
    transaction::Version,
};
use anyhow::{bail, ensure, Error, Result};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use move_core_types::{
    ident_str,
    language_storage::{StructTag, TypeTag, CORE_CODE_ADDRESS},
    move_resource::MoveStructType,
};
use once_cell::sync::Lazy;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use std::{convert::TryFrom, ops::Deref};

pub static FEE_STATEMENT_EVENT_TYPE: Lazy<TypeTag> = Lazy::new(|| {
    TypeTag::Struct(Box::new(StructTag {
        address: CORE_CODE_ADDRESS,
        module: ident_str!("transaction_fee").to_owned(),
        name: ident_str!("FeeStatement").to_owned(),
        type_args: vec![],
    }))
});

/// 区块执行器用于抽象表示事件并更新事件数据的 trait。
pub trait TransactionEvent {
    fn get_event_data(&self) -> &[u8];
    fn set_event_data(&mut self, event_data: Vec<u8>);
}

/// 支持事件数据结构版本化。
///
/// V1 是带 `EventKey` 和序列号的 legacy event stream 事件；V2 是 module event，不携带
/// `EventKey`。索引器和 API 需要同时保留这两种形态，不能把 V2 事件强行映射到 V1 key。
#[derive(Hash, Clone, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
pub enum ContractEvent {
    V1(ContractEventV1),
    V2(ContractEventV2),
}

impl TransactionEvent for ContractEvent {
    fn get_event_data(&self) -> &[u8] {
        match self {
            ContractEvent::V1(event) => event.event_data(),
            ContractEvent::V2(event) => event.event_data(),
        }
    }

    fn set_event_data(&mut self, event_data: Vec<u8>) {
        match self {
            ContractEvent::V1(event) => event.event_data = event_data,
            ContractEvent::V2(event) => event.event_data = event_data,
        }
    }
}

impl ContractEvent {
    pub fn new_v1(
        key: EventKey,
        sequence_number: u64,
        type_tag: TypeTag,
        event_data: Vec<u8>,
    ) -> anyhow::Result<Self> {
        Ok(ContractEvent::V1(ContractEventV1::new(
            key,
            sequence_number,
            type_tag,
            event_data,
        )?))
    }

    pub fn new_v2(type_tag: TypeTag, event_data: Vec<u8>) -> anyhow::Result<Self> {
        Ok(ContractEvent::V2(ContractEventV2::new(
            type_tag, event_data,
        )?))
    }

    pub fn event_key(&self) -> Option<&EventKey> {
        match self {
            ContractEvent::V1(event) => Some(event.key()),
            ContractEvent::V2(_event) => None,
        }
    }

    pub fn event_data(&self) -> &[u8] {
        match self {
            ContractEvent::V1(event) => event.event_data(),
            ContractEvent::V2(event) => event.event_data(),
        }
    }

    pub fn type_tag(&self) -> &TypeTag {
        match self {
            ContractEvent::V1(event) => &event.type_tag,
            ContractEvent::V2(event) => &event.type_tag,
        }
    }

    pub fn size(&self) -> usize {
        let result = match self {
            ContractEvent::V1(event) => event.size(),
            ContractEvent::V2(event) => event.size(),
        };
        result.expect("Size of events is computable and is checked at construction time")
    }

    pub fn is_v1(&self) -> bool {
        matches!(self, ContractEvent::V1(_))
    }

    pub fn is_v2(&self) -> bool {
        matches!(self, ContractEvent::V2(_))
    }

    pub fn v1(&self) -> Result<&ContractEventV1> {
        Ok(match self {
            ContractEvent::V1(event) => event,
            ContractEvent::V2(_event) => bail!("This is a module event"),
        })
    }

    pub fn v2(&self) -> Result<&ContractEventV2> {
        Ok(match self {
            ContractEvent::V1(_event) => bail!("This is a instance event"),
            ContractEvent::V2(event) => event,
        })
    }

    pub fn try_v2(&self) -> Option<&ContractEventV2> {
        match self {
            ContractEvent::V1(_event) => None,
            ContractEvent::V2(event) => Some(event),
        }
    }

    pub fn try_v2_typed<T: DeserializeOwned>(&self, event_type: &TypeTag) -> Result<Option<T>> {
        if let Some(v2) = self.try_v2() {
            if &v2.type_tag == event_type {
                return Ok(Some(bcs::from_bytes(&v2.event_data)?));
            }
        }

        Ok(None)
    }

    pub fn is_new_epoch_event(&self) -> bool {
        self.type_tag() == NEW_EPOCH_EVENT_MOVE_TYPE_TAG.deref()
            || self.type_tag() == NEW_EPOCH_EVENT_V2_MOVE_TYPE_TAG.deref()
    }

    pub fn expect_new_block_event(&self) -> Result<NewBlockEvent> {
        NewBlockEvent::try_from_bytes(self.event_data())
    }
}

#[cfg(any(test, feature = "testing"))]
impl ContractEvent {
    /// 从 type tag 字符串构造 V2 事件。仅用于测试或 benchmark。
    /// 如果字符串无法构造 type tag，则会 panic。
    pub fn new_v2_with_type_tag_str(type_tag_str: &str, event_data: Vec<u8>) -> Self {
        use std::str::FromStr;
        ContractEvent::V2(
            ContractEventV2::new(TypeTag::from_str(type_tag_str).unwrap(), event_data).unwrap(),
        )
    }
}

/// 调用 `emit_event` builtin 产生的事件条目。
///
/// V1 事件属于 legacy event stream，必须同时携带唯一 `EventKey` 和该 stream 内的序列号。
#[derive(Hash, Clone, Eq, PartialEq, Serialize, Deserialize, CryptoHasher)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ContractEventV1 {
    /// 事件发出的唯一 stream key。
    key: EventKey,
    /// 此前已向该路径发出的消息数量。
    sequence_number: u64,
    /// 事件数据类型。
    type_tag: TypeTag,
    /// 事件数据载荷。
    #[serde(with = "serde_bytes")]
    event_data: Vec<u8>,
}

impl ContractEventV1 {
    pub fn new(
        key: EventKey,
        sequence_number: u64,
        type_tag: TypeTag,
        event_data: Vec<u8>,
    ) -> anyhow::Result<Self> {
        let event = Self {
            key,
            sequence_number,
            type_tag,
            event_data,
        };

        // 确保事件大小可计算。
        event.size()?;
        Ok(event)
    }

    pub fn key(&self) -> &EventKey {
        &self.key
    }

    pub fn sequence_number(&self) -> u64 {
        self.sequence_number
    }

    pub fn event_data(&self) -> &[u8] {
        &self.event_data
    }

    pub fn type_tag(&self) -> &TypeTag {
        &self.type_tag
    }

    pub fn size(&self) -> anyhow::Result<usize> {
        let size = self.key.size() + 8 /* u64 */ + bcs::serialized_size(&self.type_tag)? + self.event_data.len();
        Ok(size)
    }
}

impl std::fmt::Debug for ContractEventV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ContractEvent {{ key: {:?}, index: {:?}, type: {:?}, event_data: {:?} }}",
            self.key,
            self.sequence_number,
            self.type_tag,
            hex::encode(&self.event_data)
        )
    }
}

/// 调用 `emit` builtin 产生的 module event 条目。
///
/// V2 事件只由 `TypeTag` 和 BCS 数据载荷标识；没有 `EventKey` 或 stream 序列号。
#[derive(Hash, Clone, Eq, PartialEq, Serialize, Deserialize, CryptoHasher)]
pub struct ContractEventV2 {
    /// 事件数据类型。
    type_tag: TypeTag,
    /// 事件数据载荷。
    #[serde(with = "serde_bytes")]
    event_data: Vec<u8>,
}

impl ContractEventV2 {
    pub fn new(type_tag: TypeTag, event_data: Vec<u8>) -> anyhow::Result<Self> {
        let event = Self {
            type_tag,
            event_data,
        };

        // 确保事件大小可计算。
        event.size()?;
        Ok(event)
    }

    pub fn size(&self) -> anyhow::Result<usize> {
        let size = bcs::serialized_size(&self.type_tag)? + self.event_data.len();
        Ok(size)
    }

    pub fn type_tag(&self) -> &TypeTag {
        &self.type_tag
    }

    pub fn event_data(&self) -> &[u8] {
        &self.event_data
    }
}

impl std::fmt::Debug for ContractEventV2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "ModuleEvent {{ type: {:?}, event_data: {:?} }}",
            self.type_tag,
            hex::encode(&self.event_data)
        )
    }
}

impl TryFrom<&ContractEvent> for NewBlockEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        match event {
            ContractEvent::V1(event) => {
                if event.type_tag != TypeTag::Struct(Box::new(Self::struct_tag())) {
                    bail!("Expected NewBlockEvent")
                }
                Self::try_from_bytes(&event.event_data)
            },
            ContractEvent::V2(_) => bail!("This is a module event"),
        }
    }
}

impl TryFrom<&ContractEvent> for DKGStartEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        match event {
            ContractEvent::V1(_) => {
                bail!("conversion to dkg start event failed with wrong contract event version");
            },
            ContractEvent::V2(event) => {
                if event.type_tag != TypeTag::Struct(Box::new(Self::struct_tag())) {
                    bail!("conversion to dkg start event failed with wrong type tag")
                }
                bcs::from_bytes(&event.event_data).map_err(Into::into)
            },
        }
    }
}

impl TryFrom<&ContractEvent> for ChunkyDKGStartEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        let ContractEvent::V2(event) = event else {
            bail!("Only ContractEvent::V2 is supported for ChunkyDKGStartEvent");
        };

        ensure!(
            event.type_tag == TypeTag::Struct(Box::new(Self::struct_tag())),
            "Unexpected event type tag for ChunkyDKGStartEvent: {}",
            event.type_tag.to_canonical_string(),
        );
        Ok(bcs::from_bytes(&event.event_data)?)
    }
}

impl TryFrom<&ContractEvent> for NewEpochEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        if event.is_new_epoch_event() {
            Self::try_from_bytes(event.event_data())
        } else {
            bail!("Expected NewEpochEvent")
        }
    }
}

impl TryFrom<&ContractEvent> for WithdrawEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        match event {
            ContractEvent::V1(event) => {
                if event.type_tag != TypeTag::Struct(Box::new(Self::struct_tag())) {
                    bail!("Expected Sent Payment")
                }
                Self::try_from_bytes(&event.event_data)
            },
            ContractEvent::V2(_) => bail!("This is a module event"),
        }
    }
}

impl TryFrom<&ContractEvent> for DepositEvent {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        match event {
            ContractEvent::V1(event) => {
                if event.type_tag != TypeTag::Struct(Box::new(Self::struct_tag())) {
                    bail!("Expected Received Payment")
                }
                Self::try_from_bytes(&event.event_data)
            },
            ContractEvent::V2(_) => bail!("This is a module event"),
        }
    }
}

impl TryFrom<&ContractEvent> for ObservedJWKsUpdated {
    type Error = Error;

    fn try_from(event: &ContractEvent) -> Result<Self> {
        match event {
            ContractEvent::V1(_) => {
                bail!("conversion to `ObservedJWKsUpdated` failed with wrong event version")
            },
            ContractEvent::V2(v2) => {
                if v2.type_tag != TypeTag::Struct(Box::new(Self::struct_tag())) {
                    bail!("conversion to `ObservedJWKsUpdated` failed with wrong type tag");
                }
                bcs::from_bytes(&v2.event_data).map_err(Into::into)
            },
        }
    }
}

impl std::fmt::Debug for ContractEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ContractEvent::V1(event) => event.fmt(f),
            ContractEvent::V2(event) => event.fmt(f),
        }
    }
}

impl std::fmt::Display for ContractEvent {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if let Ok(payload) = WithdrawEvent::try_from(self) {
            let v1 = self.v1().unwrap();
            write!(
                f,
                "ContractEvent {{ key: {}, index: {:?}, type: {:?}, event_data: {:?} }}",
                v1.key, v1.sequence_number, v1.type_tag, payload,
            )
        } else if let Ok(payload) = DepositEvent::try_from(self) {
            let v1 = self.v1().unwrap();
            write!(
                f,
                "ContractEvent {{ key: {}, index: {:?}, type: {:?}, event_data: {:?} }}",
                v1.key, v1.sequence_number, v1.type_tag, payload,
            )
        } else {
            write!(f, "{:?}", self)
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
/// 带交易版本号的事件。
pub struct EventWithVersion {
    pub transaction_version: Version,
    pub event: ContractEvent,
}

impl std::fmt::Display for EventWithVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "EventWithVersion {{ \n\ttransaction_version: {}, \n\tevent: {} \n}}",
            self.transaction_version, self.event
        )
    }
}

impl EventWithVersion {
    /// 构造带交易版本的事件。
    pub fn new(transaction_version: Version, event: ContractEvent) -> Self {
        Self {
            transaction_version,
            event,
        }
    }
}
