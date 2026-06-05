// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::HumanReadable;
use anyhow::{bail, Result};
use aptos_resource_viewer::AptosValueAnnotator;
use aptos_types::{
    access_path::Path as AccessPath,
    contract_event::ContractEvent,
    state_store::{state_key::inner::StateKeyInner, StateView},
    write_set::{PersistedWriteOp, WriteSet},
};
use move_core_types::language_storage::{StructTag, TypeTag};
use serde_json::json;
use std::{collections::BTreeMap, path::Path};

/// 以便于人工检查的 JSON 形式保存 write set。
///
/// 资源和资源组会尽量借助当前 `state_view` 解码成带字段名的结构；无法解码的状态项保留为十六进制。
///
/// 该格式只用于调试和审阅，不保证可逆，也不能作为恢复生产 ledger 的输入。
pub fn save_write_set(
    state_view: &impl StateView,
    write_set_path: &Path,
    write_set: &WriteSet,
) -> Result<()> {
    let mut entries = BTreeMap::new();

    let annotator = AptosValueAnnotator::new(state_view);

    for (k, v) in write_set.write_op_iter() {
        let key = HumanReadable(k).to_string();

        let encode_data = |data: &[u8]| -> Result<serde_json::Value> {
            let val = match k.inner() {
                StateKeyInner::AccessPath(access_path) => match access_path.get_path() {
                    AccessPath::Resource(struct_tag) => {
                        json!(annotator.view_resource(&struct_tag, data)?)
                    },
                    AccessPath::ResourceGroup(_struct_tag) => {
                        let group: BTreeMap<StructTag, Vec<u8>> = bcs::from_bytes(data)?;

                        let mut group_pretty = BTreeMap::new();

                        for (k, v) in group {
                            group_pretty
                                .insert(k.to_canonical_string(), annotator.view_resource(&k, &v)?);
                        }

                        json!(group_pretty)
                    },
                    _ => json!(hex::encode(data)),
                },
                _ => json!(hex::encode(data)),
            };
            Ok(val)
        };

        let val = match v.to_persistable() {
            PersistedWriteOp::Creation(data) => {
                json!({
                    "create": {
                        "data": encode_data(&data)?,
                    }
                })
            },
            PersistedWriteOp::Modification(data) => {
                json!({
                    "modify": {
                        "data": encode_data(&data)?,
                    }
                })
            },
            PersistedWriteOp::Deletion => {
                json!({
                    "delete": {}
                })
            },
            PersistedWriteOp::CreationWithMetadata { data, metadata } => {
                json!({
                    "create": {
                        "data": encode_data(&data)?,
                        "metadata": metadata,
                    }
                })
            },
            PersistedWriteOp::ModificationWithMetadata { data, metadata } => {
                json!({
                    "modify": {
                        "data": encode_data(&data)?,
                        "metadata": metadata,
                    }
                })
            },
            PersistedWriteOp::DeletionWithMetadata { metadata } => {
                json!({
                    "delete": {
                        "metadata": metadata,
                    }
                })
            },
        };

        entries.insert(key, val);
    }

    std::fs::write(write_set_path, serde_json::to_string_pretty(&entries)?)?;

    Ok(())
}

/// 以便于人工检查的 JSON 形式保存事件。
///
/// 事件 payload 会按其 `type_tag` 解析为 Move 结构，方便对照模拟交易输出。
///
/// 该格式只用于调试和审阅，不保证可逆，也不会被状态同步或存储提交路径消费。
pub fn save_events(
    events_path: &Path,
    state_view: &impl StateView,
    events: &[ContractEvent],
) -> Result<()> {
    let mut entries = vec![];

    let annotator = AptosValueAnnotator::new(state_view);

    fn struct_tag_from_type_tag(type_tag: &TypeTag) -> Result<&StructTag> {
        match type_tag {
            TypeTag::Struct(struct_tag) => Ok(struct_tag),
            _ => bail!("Expected struct type tag, got: {:?}", type_tag),
        }
    }

    for event in events {
        let val = match event {
            ContractEvent::V1(event) => json!({
                "V1": {
                    "key": event.key().clone(),
                    "sequence_number": event.sequence_number(),
                    "type_tag": event.type_tag().to_canonical_string(),
                    "event_data": annotator.view_resource(struct_tag_from_type_tag(event.type_tag())?, event.event_data())?
                }
            }),
            ContractEvent::V2(event) => json!({
                "V2": {
                    "type_tag": event.type_tag().to_canonical_string(),
                    "event_data": annotator.view_resource(struct_tag_from_type_tag(event.type_tag())?, event.event_data())?
                }
            }),
        };

        entries.push(val);
    }

    std::fs::write(events_path, serde_json::to_string_pretty(&entries)?)?;

    Ok(())
}
