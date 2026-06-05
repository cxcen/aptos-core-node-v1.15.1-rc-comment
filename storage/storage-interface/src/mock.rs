// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! 为测试提供最小化的 mock `DbReader`/`DbWriter`。
//!
//! 这里不会模拟真实 AptosDB 的提交、pruner 或证明边界，只提供 state view 测试需要的
//! 可预测返回值。因此不要把该 mock 的版本行为理解为生产读取语义。

use crate::{errors::AptosDbError, DbReader, DbWriter, Result};
use aptos_crypto::HashValue;
use aptos_types::{
    proof::SparseMerkleProofExt,
    state_store::{
        state_key::{inner::StateKeyInner, StateKey},
        state_value::StateValue,
    },
    transaction::Version,
};

/// 测试用的 `DbReader`/`DbWriter` 合并 mock。
pub struct MockDbReaderWriter;

impl DbReader for MockDbReaderWriter {
    fn get_latest_state_checkpoint_version(&self) -> Result<Option<Version>> {
        // 测试里返回固定 checkpoint 版本，避免引入真实 ledger/state store。
        Ok(Some(1))
    }

    fn get_state_proof_by_version_ext(
        &self,
        _key_hash: &HashValue,
        _version: Version,
        _root_depth: usize,
        _use_hot_state: bool,
    ) -> Result<SparseMerkleProofExt> {
        Ok(SparseMerkleProofExt::new(None, vec![]))
    }

    fn get_state_value_by_version(
        &self,
        state_key: &StateKey,
        _: Version,
    ) -> Result<Option<StateValue>> {
        match state_key.inner() {
            StateKeyInner::AccessPath(..) => Ok(None),
            StateKeyInner::Raw(raw_key) => Ok(Some(StateValue::from(raw_key.to_owned()))),
            _ => Err(AptosDbError::Other(format!(
                "Not supported state key type {:?}",
                state_key
            ))),
        }
    }

    fn get_state_value_with_version_by_version(
        &self,
        state_key: &StateKey,
        version: Version,
    ) -> Result<Option<(Version, StateValue)>> {
        Ok(self
            .get_state_value_by_version(state_key, version)?
            .map(|value| (version, value)))
    }
}

impl DbWriter for MockDbReaderWriter {}
