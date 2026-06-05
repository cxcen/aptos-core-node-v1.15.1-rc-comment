// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! `0x1::stake::ValidatorSet` 的 Rust 表示。
//!
//! validator set 是共识签名信任根。`active_validators` 与 `pending_inactive`
//! 共同构成当前 epoch 仍可参与验证的集合；`pending_active` 表示下一阶段待加入
//! 的 validator。`ValidatorVerifier` 会从这里提取账户、共识公钥、validator index
//! 和 voting power，因此顺序与投票权不能被调用方随意重排。

use crate::{on_chain_config::OnChainConfig, validator_info::ValidatorInfo};
use move_core_types::account_address::AccountAddress;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{
    fmt,
    iter::{Chain, IntoIterator},
    vec,
    vec::IntoIter,
};

/// 当前支持的共识签名方案。
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
#[repr(u8)]
pub enum ConsensusScheme {
    BLS12381 = 0,
}

/// 链上 validator set。
///
/// `total_voting_power` 和 `total_joining_power` 是 Move 侧维护的聚合信息；
/// Rust 验证路径仍会从 validator 明细构造 verifier 并计算 quorum。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ValidatorSet {
    pub scheme: ConsensusScheme,
    pub active_validators: Vec<ValidatorInfo>,
    pub pending_inactive: Vec<ValidatorInfo>,
    pub pending_active: Vec<ValidatorInfo>,
    pub total_voting_power: u128,
    pub total_joining_power: u128,
}

impl fmt::Display for ValidatorSet {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "[")?;
        for validator in self.payload() {
            write!(f, "{} ", validator)?;
        }
        write!(f, "]")
    }
}

impl ValidatorSet {
    /// 构造一个只包含 active validator 的 `ValidatorSet` 资源。
    pub fn new(payload: Vec<ValidatorInfo>) -> Self {
        Self {
            scheme: ConsensusScheme::BLS12381,
            active_validators: payload,
            pending_inactive: vec![],
            pending_active: vec![],
            total_voting_power: 0,
            total_joining_power: 0,
        }
    }

    pub fn payload(&self) -> impl Iterator<Item = &ValidatorInfo> {
        self.active_validators
            .iter()
            .chain(self.pending_inactive.iter())
    }

    pub fn empty() -> Self {
        ValidatorSet::new(Vec::new())
    }

    pub fn num_validators(&self) -> usize {
        self.active_validators.len() + self.pending_inactive.len()
    }

    pub fn active_validators(&self) -> Vec<AccountAddress> {
        self.active_validators
            .iter()
            .map(|v| v.account_address)
            .collect()
    }

    pub fn pending_active_validators(&self) -> Vec<AccountAddress> {
        self.pending_active
            .iter()
            .map(|v| v.account_address)
            .collect()
    }

    pub fn pending_inactive_validators(&self) -> Vec<AccountAddress> {
        self.pending_inactive
            .iter()
            .map(|v| v.account_address)
            .collect()
    }
}

impl OnChainConfig for ValidatorSet {
    // validator_set_address
    const MODULE_IDENTIFIER: &'static str = "stake";
    const TYPE_IDENTIFIER: &'static str = "ValidatorSet";
}

impl IntoIterator for ValidatorSet {
    type IntoIter = Chain<IntoIter<Self::Item>, IntoIter<Self::Item>>;
    type Item = ValidatorInfo;

    fn into_iter(self) -> Self::IntoIter {
        self.active_validators
            .into_iter()
            .chain(self.pending_inactive)
    }
}
