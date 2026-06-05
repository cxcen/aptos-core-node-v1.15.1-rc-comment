// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(any(test, feature = "fuzzing"))]
use crate::network_address::NetworkAddress;
use crate::{account_address::AccountAddress, validator_config::ValidatorConfig};
use aptos_crypto::bls12381;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::fmt;

/// 执行表示进入下一 epoch 的特殊交易后，共识和网络层会获得新的验证者列表、密钥和投票权重。
///
/// 共识使用公钥验证签名消息，网络层使用公开身份密钥在验证者之间建立安全通信通道。验证者、
/// 其公钥和投票权重在不同 epoch 之间可能变化，也可能保持不变。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ValidatorInfo {
    // 验证者账户地址。AccountAddress 最初由账户 auth pubkey 派生；但 auth key 可轮换，
    // 因此不能依赖该初始属性。
    pub account_address: AccountAddress,
    // 该验证者的投票权重。
    consensus_voting_power: u64,
    // 验证者配置。
    config: ValidatorConfig,
}

impl fmt::Display for ValidatorInfo {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        write!(
            f,
            "account_address: {}",
            self.account_address.short_str_lossless()
        )
    }
}

impl ValidatorInfo {
    pub fn new(
        account_address: AccountAddress,
        consensus_voting_power: u64,
        config: ValidatorConfig,
    ) -> Self {
        ValidatorInfo {
            account_address,
            consensus_voting_power,
            config,
        }
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn new_with_test_network_keys(
        account_address: AccountAddress,
        consensus_public_key: bls12381::PublicKey,
        consensus_voting_power: u64,
        validator_index: u64,
    ) -> Self {
        let addr = NetworkAddress::mock();
        let config = ValidatorConfig::new(
            consensus_public_key,
            bcs::to_bytes(&vec![addr.clone()]).unwrap(),
            bcs::to_bytes(&vec![addr]).unwrap(),
            validator_index,
        );

        Self {
            account_address,
            consensus_voting_power,
            config,
        }
    }

    /// 返回该验证者的 ID（与验证者关联账户地址对应的当前公钥哈希）。
    pub fn account_address(&self) -> &AccountAddress {
        &self.account_address
    }

    /// 返回用于验证该验证者签名消息的公钥。
    pub fn consensus_public_key(&self) -> &bls12381::PublicKey {
        &self.config.consensus_public_key
    }

    /// 返回该验证者的投票权重。
    pub fn consensus_voting_power(&self) -> u64 {
        self.consensus_voting_power
    }

    /// 返回验证者配置。
    pub fn config(&self) -> &ValidatorConfig {
        &self.config
    }

    /// 消耗 self 并返回验证者配置。
    pub fn into_config(self) -> ValidatorConfig {
        self.config
    }
}
