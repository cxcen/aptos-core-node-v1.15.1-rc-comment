// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::DbReader;
use aptos_crypto::HashValue;
use aptos_types::{
    ledger_info::LedgerInfo,
    state_store::{
        errors::StateViewError, state_key::StateKey, state_slot::StateSlot,
        state_storage_usage::StateStorageUsage, state_value::StateValue, StateViewId,
        StateViewResult, TStateView,
    },
    transaction::Version,
};
use std::sync::Arc;

#[derive(Clone)]
pub struct DbStateView {
    db: Arc<dyn DbReader>,
    version: Option<Version>,
    /// 可选的 state root hash 校验。
    ///
    /// DB 目前不能为 buffered state 返回 proof，因此这里只在指定版本可取到 proof 时做校验。
    /// TODO: 支持为 buffered state 返回 state proof。
    maybe_verify_against_state_root_hash: Option<HashValue>,
}

impl DbStateView {
    fn get(&self, key: &StateKey) -> StateViewResult<Option<(Version, StateValue)>> {
        if let Some(version) = self.version {
            if let Some(root_hash) = self.maybe_verify_against_state_root_hash {
                // TODO(aldenhu): 把抽样 proof 校验下沉到 DB 内部。
                // DB 目前不能为 buffered state 返回 proof，因此这里只在可取到 proof 时校验。
                // TODO: 支持为 buffered state 返回 state proof。
                if let Ok((value, proof)) =
                    self.db.get_state_value_with_proof_by_version(key, version)
                {
                    proof.verify(root_hash, *key.crypto_hash_ref(), value.as_ref())?;
                }
            }
            Ok(self
                .db
                .get_state_value_with_version_by_version(key, version)?)
        } else {
            Ok(None)
        }
    }
}

impl TStateView for DbStateView {
    type Key = StateKey;

    fn id(&self) -> StateViewId {
        if let Some(version) = self.version {
            StateViewId::TransactionValidation {
                base_version: version,
            }
        } else {
            StateViewId::Miscellaneous
        }
    }

    fn get_state_slot(&self, state_key: &StateKey) -> StateViewResult<StateSlot> {
        Ok(StateSlot::from_db_get(
            state_key.clone(),
            self.get(state_key)?,
        ))
    }

    fn get_usage(&self) -> StateViewResult<StateStorageUsage> {
        self.db
            .get_state_storage_usage(self.version)
            .map_err(Into::into)
    }

    fn next_version(&self) -> Version {
        self.version.map_or(0, |v| v + 1)
    }
}

pub trait LatestDbStateCheckpointView {
    /// 返回最新 state checkpoint 上的 DB 视图。
    ///
    /// 该视图只覆盖 checkpoint 版本，不保证能读取 checkpoint 之后尚未形成 root hash
    /// 的最新交易状态。
    fn latest_state_checkpoint_view(&self) -> StateViewResult<DbStateView>;
}

impl LatestDbStateCheckpointView for Arc<dyn DbReader> {
    fn latest_state_checkpoint_view(&self) -> StateViewResult<DbStateView> {
        Ok(DbStateView {
            db: self.clone(),
            version: self
                .get_latest_state_checkpoint_version()
                .map_err(Into::<StateViewError>::into)?,
            maybe_verify_against_state_root_hash: None,
        })
    }
}

pub trait DbStateViewAtVersion {
    /// 返回指定版本的 DB state view。
    ///
    /// `None` 表示 genesis 前空状态；`Some(version)` 的读取受 state pruner 边界限制。
    fn state_view_at_version(&self, version: Option<Version>) -> StateViewResult<DbStateView>;
}

impl DbStateViewAtVersion for Arc<dyn DbReader> {
    fn state_view_at_version(&self, version: Option<Version>) -> StateViewResult<DbStateView> {
        Ok(DbStateView {
            db: self.clone(),
            version,
            maybe_verify_against_state_root_hash: None,
        })
    }
}

pub trait VerifiedStateViewAtVersion {
    /// 用 `LedgerInfo` 验证指定版本交易证明后创建 state view。
    ///
    /// 只有当目标交易包含 state checkpoint hash 时，才能把 root hash 绑定到该 view。
    /// 如果版本对应的数据已被 ledger/state pruner 清理，底层 reader 会返回相应错误。
    fn verified_state_view_at_version(
        &self,
        version: Option<Version>,
        ledger_info: &LedgerInfo,
    ) -> StateViewResult<DbStateView>;
}

impl VerifiedStateViewAtVersion for Arc<dyn DbReader> {
    fn verified_state_view_at_version(
        &self,
        version: Option<Version>,
        ledger_info: &LedgerInfo,
    ) -> StateViewResult<DbStateView> {
        let db = self.clone();

        if let Some(version) = version {
            let txn_with_proof =
                db.get_transaction_by_version(version, ledger_info.version(), false)?;
            txn_with_proof.verify(ledger_info)?;

            let state_root_hash = txn_with_proof
                .proof
                .transaction_info
                .state_checkpoint_hash()
                .ok_or_else(|| StateViewError::NotFound("state_checkpoint_hash".to_string()))?;

            Ok(DbStateView {
                db,
                version: Some(version),
                maybe_verify_against_state_root_hash: Some(state_root_hash),
            })
        } else {
            Ok(DbStateView {
                db,
                version: None,
                maybe_verify_against_state_root_hash: None,
            })
        }
    }
}
