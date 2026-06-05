// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! light client 的可信账本状态。
//!
//! `TrustedState` 用 waypoint 或 epoch state 记录客户端当前可信任的 ledger view。
//! 新状态只能通过 epoch change proof、ledger info 签名和 accumulator consistency
//! proof 推进；过期或跨 epoch 不一致的响应必须拒绝。

#![allow(clippy::arc_with_non_send_sync)]

use crate::{
    epoch_change::{EpochChangeProof, Verifier},
    epoch_state::EpochState,
    ledger_info::{LedgerInfo, LedgerInfoWithSignatures},
    proof::TransactionAccumulatorSummary,
    state_proof::StateProof,
    transaction::Version,
    waypoint::Waypoint,
};
use anyhow::{bail, ensure, format_err, Result};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};

/// light client 当前最新可信 ledger state。
///
/// light client 可使用 state proof 中的证明把该状态单调推进到更新版本。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize, CryptoHasher, BCSCryptoHash)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub enum TrustedState {
    /// 当前可信状态是 epoch waypoint，即对 epoch change ledger info 的承诺。
    /// 大多数 light client 初次同步会从这里开始。
    EpochWaypoint(Waypoint),
    /// 当前可信状态位于已验证 epoch 内，并携带该 epoch 的 validator set。
    EpochState {
        /// 当前可信版本，以及对当前可信 epoch 内某个 ledger info 的承诺。
        waypoint: Waypoint,
        /// 当前 epoch 及该 epoch 内的 validator set。
        epoch_state: EpochState,
    },
}

/// 尝试推进到新可信状态后的结果。
///
/// 为减少重复错误检查，该 enum 同时保留推进过程中用到的相关引用。
#[derive(Clone, Debug)]
pub enum TrustedStateChange<'a> {
    /// 已得到更新的 `TrustedState`，但仍在同一 epoch，因此只更新可信版本。
    Version { new_state: TrustedState },
    /// 已得到更新的 `TrustedState`，且至少发生一次 epoch change，因此同时更新
    /// 可信版本和可信 validator set。
    Epoch {
        new_state: TrustedState,
        latest_epoch_change_li: &'a LedgerInfoWithSignatures,
    },
    /// 最新 ledger info 与当前可信状态版本相同，且 hash 匹配。
    NoChange,
}

impl TrustedState {
    /// 从可信 epoch waypoint 创建初始可信状态。
    ///
    /// 注意：类型本身无法保证该 waypoint 一定来自 epoch boundary；如果不是，
    /// 后续同步验证会失败。
    pub fn from_epoch_waypoint(epoch_waypoint: Waypoint) -> Self {
        Self::EpochWaypoint(epoch_waypoint)
    }

    /// 尝试从 epoch-change ledger info 和同版本 accumulator summary 创建可信状态。
    ///
    /// 如果 ledger info 并非 epoch-change ledger info，或 accumulator summary 与
    /// ledger info 不一致，则失败。
    pub fn try_from_epoch_change_li(
        epoch_change_li: &LedgerInfo,
        accumulator: TransactionAccumulatorSummary,
    ) -> Result<Self> {
        // 确认 accumulator 与 ledger info 位于同一版本/root hash。
        accumulator.verify_consistency(epoch_change_li)?;

        let epoch_state = epoch_change_li.next_epoch_state().cloned().ok_or_else(|| {
            format_err!("No EpochState in LedgerInfo; it must not be on an epoch boundary")
        })?;

        Ok(Self::EpochState {
            waypoint: Waypoint::new_epoch_boundary(epoch_change_li)?,
            epoch_state,
        })
    }

    pub fn is_epoch_waypoint(&self) -> bool {
        matches!(self, Self::EpochWaypoint(_))
    }

    pub fn version(&self) -> Version {
        self.waypoint().version()
    }

    pub fn waypoint(&self) -> Waypoint {
        match self {
            Self::EpochWaypoint(waypoint) => *waypoint,
            Self::EpochState { waypoint, .. } => *waypoint,
        }
    }

    /// 使用 state proof 验证并推进可信状态。
    ///
    /// 该过程使用 [`EpochChangeProof`] 把客户端推进到最新 epoch，使用该 epoch 内的
    /// [`LedgerInfoWithSignatures`] 验证最新 ledger info，并使用从当前版本到目标
    /// ledger info 的 accumulator consistency proof 保证版本连续。
    ///
    /// 如果当前可信状态还没有 accumulator summary（例如客户端从 epoch waypoint
    /// 开始），调用方需要在 state proof 中提供可验证的初始摘要。
    ///
    /// 典型场景：客户端向上游 FullNode 发送 `GetStateProof`，收到 epoch change
    /// proof 和最新 ledger info。若证明把客户端推进到新 epoch，或在当前 epoch 内
    /// 推进到更新 ledger info，本函数会更新可信状态。
    ///
    /// - proof 无效等验证错误返回 `Err`；
    /// - 响应格式正确但 stale（目标版本落后于当前可信版本）也返回 `Err`；
    /// - 响应新鲜且没有 epoch change 时，仅推进可信版本；
    /// - 存在新 epoch 且证明正确时，同时推进可信版本并更新 validator set。
    ///
    pub fn verify_and_ratchet<'a>(
        &self,
        state_proof: &'a StateProof,
    ) -> Result<TrustedStateChange<'a>> {
        self.verify_and_ratchet_inner(
            state_proof.latest_ledger_info_w_sigs(),
            state_proof.epoch_changes(),
        )
    }

    pub fn verify_and_ratchet_inner<'a>(
        &self,
        latest_li: &'a LedgerInfoWithSignatures,
        epoch_change_proof: &'a EpochChangeProof,
    ) -> Result<TrustedStateChange<'a>> {
        // 如果响应 stale，尽早拒绝。
        let curr_version = self.version();
        let target_version = latest_li.ledger_info().version();
        ensure!(
            target_version >= curr_version,
            "The target latest ledger info version is stale ({}) and behind our current trusted version ({})",
            target_version, curr_version,
        );

        if self.epoch_change_verification_required(latest_li.ledger_info().next_block_epoch()) {
            // 验证 EpochChangeProof，把可信状态推进到最新 epoch。
            let epoch_change_li = epoch_change_proof.verify(self)?;
            let new_epoch_state = epoch_change_li
                .ledger_info()
                .next_epoch_state()
                .cloned()
                .ok_or_else(|| {
                    format_err!(
                        "A valid EpochChangeProof will never return a non-epoch change ledger info"
                    )
                })?;

            // 如果 latest ledger info 与新 verifier 位于同一 epoch，则验证并使用它；
            // 否则回退使用 epoch change ledger info。
            let new_epoch = new_epoch_state.epoch;

            let verified_ledger_info = if epoch_change_li == latest_li {
                latest_li
            } else if latest_li.ledger_info().epoch() == new_epoch {
                new_epoch_state.verify(latest_li)?;
                latest_li
            } else if latest_li.ledger_info().epoch() > new_epoch && epoch_change_proof.more {
                epoch_change_li
            } else {
                bail!("Inconsistent epoch change proof and latest ledger info");
            };
            let new_waypoint = Waypoint::new_any(verified_ledger_info.ledger_info());

            let new_state = TrustedState::EpochState {
                waypoint: new_waypoint,
                epoch_state: new_epoch_state,
            };

            Ok(TrustedStateChange::Epoch {
                new_state,
                latest_epoch_change_li: epoch_change_li,
            })
        } else {
            let (curr_waypoint, curr_epoch_state) = match self {
                Self::EpochWaypoint(_) => {
                    bail!("EpochWaypoint can only verify an epoch change ledger info")
                },
                Self::EpochState {
                    waypoint,
                    epoch_state,
                    ..
                } => (waypoint, epoch_state),
            };

            // EpochChangeProof 为空、stale，或最多推进到当前 epoch；接着验证
            // latest ledger info 是否位于当前 epoch 内。
            let new_waypoint = Waypoint::new_any(latest_li.ledger_info());
            if new_waypoint.version() == curr_waypoint.version() {
                ensure!(
                    &new_waypoint == curr_waypoint,
                    "LedgerInfo doesn't match verified state"
                );
                Ok(TrustedStateChange::NoChange)
            } else {
                // 验证目标 ledger info，它应位于当前 epoch 内。
                curr_epoch_state.verify(latest_li)?;

                let new_state = Self::EpochState {
                    waypoint: new_waypoint,
                    epoch_state: curr_epoch_state.clone(),
                };

                Ok(TrustedStateChange::Version { new_state })
            }
        }
    }
}

impl Verifier for TrustedState {
    fn verify(&self, ledger_info: &LedgerInfoWithSignatures) -> Result<()> {
        match self {
            Self::EpochWaypoint(waypoint) => Verifier::verify(waypoint, ledger_info),
            Self::EpochState { epoch_state, .. } => Verifier::verify(epoch_state, ledger_info),
        }
    }

    fn epoch_change_verification_required(&self, epoch: u64) -> bool {
        match self {
            Self::EpochWaypoint(waypoint) => {
                Verifier::epoch_change_verification_required(waypoint, epoch)
            },
            Self::EpochState { epoch_state, .. } => {
                Verifier::epoch_change_verification_required(epoch_state, epoch)
            },
        }
    }

    fn is_ledger_info_stale(&self, ledger_info: &LedgerInfo) -> bool {
        match self {
            Self::EpochWaypoint(waypoint) => Verifier::is_ledger_info_stale(waypoint, ledger_info),
            Self::EpochState { epoch_state, .. } => {
                Verifier::is_ledger_info_stale(epoch_state, ledger_info)
            },
        }
    }
}

impl TrustedStateChange<'_> {
    pub fn new_state(self) -> Option<TrustedState> {
        match self {
            Self::Version { new_state } | Self::Epoch { new_state, .. } => Some(new_state),
            Self::NoChange => None,
        }
    }

    pub fn is_epoch_change(&self) -> bool {
        matches!(self, Self::Epoch { .. })
    }

    pub fn is_no_change(&self) -> bool {
        matches!(self, Self::NoChange)
    }
}
