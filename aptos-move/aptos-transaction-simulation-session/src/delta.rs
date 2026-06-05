// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::state_store::HumanReadable;
use anyhow::Result;
use aptos_types::state_store::{state_key::StateKey, state_value::StateValue};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

// TODO: 当前 value 仍保存为 BCS 后的十六进制；后续可以按 Move 类型信息输出可读结构。

/// 将本地状态 delta 保存到文件。
///
/// `None` 表示删除，`Some(StateValue)` 表示本地 overlay 中的创建或修改。该文件只用于恢复
/// simulation session，不是生产存储或状态同步使用的格式。
pub fn save_delta(delta_path: &Path, delta: &HashMap<StateKey, Option<StateValue>>) -> Result<()> {
    // 使用 `BTreeMap` 固定输出顺序，避免同一 delta 每次保存时产生无意义 diff。
    let mut delta_str = BTreeMap::new();

    for (k, v) in delta {
        let key_str = HumanReadable(k).to_string();
        let val_str_opt = match v {
            Some(v) => Some(hex::encode(&bcs::to_bytes(&v)?)),
            None => None,
        };
        delta_str.insert(key_str, val_str_opt);
    }

    let json = serde_json::to_string_pretty(&delta_str)?;
    std::fs::write(delta_path, json)?;

    Ok(())
}

/// 从文件加载本地状态 delta。
///
/// 加载后的 delta 会叠加在本地 genesis 或远端 fork 状态之上；它不会校验远端状态是否仍与
/// `network_version` 完全一致。
pub fn load_delta(delta_path: &Path) -> Result<HashMap<StateKey, Option<StateValue>>> {
    let json = std::fs::read_to_string(delta_path)?;
    let delta_str: HashMap<HumanReadable<StateKey>, Option<String>> = serde_json::from_str(&json)?;

    let mut delta = HashMap::new();

    for (k, v) in delta_str {
        let key = k.into_inner();
        let val = match v {
            Some(v) => Some(bcs::from_bytes(&hex::decode(v)?)?),
            None => None,
        };
        delta.insert(key, val);
    }

    Ok(delta)
}

#[test]
fn test_delta_roundtrip() -> Result<()> {
    use aptos_transaction_simulation::{
        DeltaStateStore, EmptyStateView, SimulationStateStore, GENESIS_CHANGE_SET_HEAD,
    };
    use tempfile::NamedTempFile;

    let state_store = DeltaStateStore::new_with_base(EmptyStateView);
    state_store.apply_write_set(GENESIS_CHANGE_SET_HEAD.write_set())?;

    let delta = state_store.delta();

    // 用临时文件验证 delta 的 JSON 往返，不依赖固定路径。
    let temp_file = NamedTempFile::new()?;
    let delta_path = temp_file.path();

    save_delta(delta_path, &delta)?;
    let delta_loaded = load_delta(delta_path)?;
    assert_eq!(delta, delta_loaded);

    Ok(())
}
