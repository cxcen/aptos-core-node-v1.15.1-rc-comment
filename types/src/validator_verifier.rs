// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

//! validator 签名验证与 quorum 计算。
//!
//! `ValidatorVerifier` 是当前 epoch 的共识信任根：它只接受已知 author 的 BLS
//! 签名，并按链上 voting power 计算 quorum。签名本身正确但 author 未知、或投票权
//! 未达阈值，都不能被视为有效共识证明。

#[cfg(any(test, feature = "fuzzing"))]
use crate::validator_signer::ValidatorSigner;
use crate::{
    account_address::AccountAddress, aggregate_signature::AggregateSignature,
    ledger_info::SignatureWithStatus, on_chain_config::ValidatorSet,
};
use anyhow::{ensure, Result};
use aptos_bitvec::BitVec;
use aptos_crypto::{
    bls12381,
    bls12381::{bls12381_keys, PublicKey},
    hash::CryptoHash,
    Signature, VerifyingKey,
};
use dashmap::DashSet;
use derivative::Derivative;
use itertools::Itertools;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use rayon::iter::{IndexedParallelIterator, IntoParallelIterator, ParallelIterator};
use serde::{Deserialize, Deserializer, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fmt,
};
use thiserror::Error;

/// 签名验证过程中可能出现的错误。
#[derive(Debug, Error, PartialEq, Eq)]
pub enum VerifyError {
    #[error("Author is unknown")]
    /// 该签名的 author 不在当前 verifier 的 validator set 中。
    UnknownAuthor,
    #[error(
        "The voting power ({}) is less than expected voting power ({})",
        voting_power,
        expected_voting_power
    )]
    TooLittleVotingPower {
        voting_power: u128,
        expected_voting_power: u128,
    },
    #[error("Signature is empty")]
    /// 签名为空。
    EmptySignature,
    #[error("Multi signature is invalid")]
    /// multi-signature 无效。
    InvalidMultiSignature,
    #[error("Aggregated signature is invalid")]
    /// aggregate signature 无效。
    InvalidAggregatedSignature,
    #[error("Inconsistent Block Info")]
    InconsistentBlockInfo,
    #[error("Failed to aggregate public keys")]
    FailedToAggregatePubKey,
    #[error("Failed to aggregate signatures")]
    FailedToAggregateSignature,
    #[error("Failed to verify multi-signature")]
    FailedToVerifyMultiSignature,
    #[error("Invalid bitvec from the multi-signature")]
    InvalidBitVec,
    #[error("Failed to verify aggreagated signature")]
    FailedToVerifyAggregatedSignature,
}

/// 验证共识签名所需的单个 validator 信息。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct ValidatorConsensusInfo {
    pub address: AccountAddress,
    pub public_key: PublicKey,
    pub voting_power: u64,
}

impl ValidatorConsensusInfo {
    pub fn new(address: AccountAddress, public_key: PublicKey, voting_power: u64) -> Self {
        ValidatorConsensusInfo {
            address,
            public_key,
            voting_power,
        }
    }

    pub fn public_key(&self) -> &PublicKey {
        &self.public_key
    }
}

/// `0x1::types::ValidatorConsensusInfo` 的 Rust 映射。
///
/// Move 侧以字节保存 BLS public key；转回 Rust 时必须完成公钥材料反序列化校验。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ValidatorConsensusInfoMoveStruct {
    pub addr: AccountAddress,
    pub pk_bytes: Vec<u8>,
    pub voting_power: u64,
}

impl From<ValidatorConsensusInfo> for ValidatorConsensusInfoMoveStruct {
    fn from(value: ValidatorConsensusInfo) -> Self {
        let ValidatorConsensusInfo {
            address,
            public_key,
            voting_power,
        } = value;
        Self {
            addr: address,
            pk_bytes: public_key.to_bytes().to_vec(),
            voting_power,
        }
    }
}

impl TryFrom<ValidatorConsensusInfoMoveStruct> for ValidatorConsensusInfo {
    type Error = anyhow::Error;

    fn try_from(value: ValidatorConsensusInfoMoveStruct) -> Result<Self, Self::Error> {
        let ValidatorConsensusInfoMoveStruct {
            addr,
            pk_bytes,
            voting_power,
        } = value;
        let public_key = bls12381_keys::PublicKey::try_from(pk_bytes.as_slice())?;
        Ok(Self::new(addr, public_key, voting_power))
    }
}

/// 已知 validator author 的签名验证器。
///
/// 该结构可用于 block、vote、batch info 等共识签名验证。它缓存 validator 顺序、
/// public key 和 voting power，并用 `2f + 1` voting power 作为默认 quorum。
// 注意：故意不为 ValidatorVerifier 实现 Clone，确保系统内共享同一 verifier 视图。
// 如需共享，请使用 Arc<ValidatorVerifier>。
#[derive(Debug, Derivative, Serialize)]
#[derivative(PartialEq, Eq)]
pub struct ValidatorVerifier {
    /// 按 validator index 排列的链上账户地址、公钥和 voting power。
    pub validator_infos: Vec<ValidatorConsensusInfo>,
    /// 达到 quorum 所需的最小 voting power。
    #[serde(skip)]
    quorum_voting_power: u128,
    /// 全部 validator 的 voting power 总和。
    #[serde(skip)]
    total_voting_power: u128,
    /// 账户地址到 validator index 的内存索引，不参与 serde。
    #[serde(skip)]
    address_to_validator_index: HashMap<AccountAddress, usize>,
    /// optimistic signature verification 的回退集合。
    ///
    /// 优化路径会把同一消息上的投票聚合后一次验证，适用于 vote、order vote、
    /// commit vote 和 signed batch info。若聚合验证失败，会逐票验证并把提交坏票的
    /// validator 放入该集合；后续这些 validator 的票会绕过乐观聚合，直接单独验证。
    #[serde(skip)]
    #[derivative(PartialEq = "ignore")]
    pessimistic_verify_set: DashSet<AccountAddress>,
    /// 是否启用 optimistic signature verification 的本地 feature flag。
    #[serde(skip)]
    #[derivative(PartialEq = "ignore")]
    optimistic_sig_verification: bool,
}

/// 反序列化时从原始 validator 列表重建缓存字段。
impl<'de> Deserialize<'de> for ValidatorVerifier {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        #[derive(Deserialize)]
        #[serde(rename = "ValidatorVerifier")]
        struct RawValidatorVerifier {
            validator_infos: Vec<ValidatorConsensusInfo>,
        }

        let RawValidatorVerifier { validator_infos } =
            RawValidatorVerifier::deserialize(deserializer)?;

        Ok(ValidatorVerifier::new(validator_infos))
    }
}

impl ValidatorVerifier {
    /// 私有构造器，同时计算内存索引。
    fn build_index(
        validator_infos: Vec<ValidatorConsensusInfo>,
        quorum_voting_power: u128,
        total_voting_power: u128,
    ) -> Self {
        let address_to_validator_index = validator_infos
            .iter()
            .enumerate()
            .map(|(index, info)| (info.address, index))
            .collect();
        Self {
            validator_infos,
            quorum_voting_power,
            total_voting_power,
            address_to_validator_index,
            pessimistic_verify_set: DashSet::new(),
            optimistic_sig_verification: false,
        }
    }

    /// 使用 validator 信息初始化 verifier，并设置默认 quorum 为 `2f + 1`。
    ///
    /// 若 validator 集合为空，quorum 设为 0，仅供测试/空状态路径使用。
    pub fn new(validator_infos: Vec<ValidatorConsensusInfo>) -> Self {
        let total_voting_power = sum_voting_power(&validator_infos);
        let quorum_voting_power = if validator_infos.is_empty() {
            0
        } else {
            total_voting_power * 2 / 3 + 1
        };
        Self::build_index(validator_infos, quorum_voting_power, total_voting_power)
    }

    /// 使用指定 quorum voting power 初始化 verifier。
    pub fn new_with_quorum_voting_power(
        validator_infos: Vec<ValidatorConsensusInfo>,
        quorum_voting_power: u128,
    ) -> Result<Self> {
        let total_voting_power = sum_voting_power(&validator_infos);
        ensure!(
            quorum_voting_power <= total_voting_power,
            "Quorum voting power is greater than the sum of all voting power of authors: {}, \
             quorum_size: {}.",
            quorum_voting_power,
            total_voting_power
        );
        Ok(Self::build_index(
            validator_infos,
            quorum_voting_power,
            total_voting_power,
        ))
    }

    pub fn set_optimistic_sig_verification_flag(&mut self, flag: bool) {
        self.optimistic_sig_verification = flag;
    }

    pub fn add_pessimistic_verify_set(&self, author: AccountAddress) {
        self.pessimistic_verify_set.insert(author);
    }

    pub fn pessimistic_verify_set(&self) -> &DashSet<AccountAddress> {
        &self.pessimistic_verify_set
    }

    /// 使用单个 author 和 public key 初始化 verifier，quorum voting power 为 1。
    pub fn new_single(author: AccountAddress, public_key: PublicKey) -> Self {
        let validator_infos = vec![ValidatorConsensusInfo::new(author, public_key, 1)];
        Self::new(validator_infos)
    }

    /// 验证已知 author 对消息的结构化签名。
    ///
    /// 该函数只验证单签名，不检查 quorum voting power。
    pub fn verify<T: Serialize + CryptoHash>(
        &self,
        author: AccountAddress,
        message: &T,
        signature: &bls12381::Signature,
    ) -> std::result::Result<(), VerifyError> {
        match self.get_public_key(&author) {
            Some(public_key) => public_key
                .verify_struct_signature(message, signature)
                .map_err(|_| VerifyError::InvalidMultiSignature),
            None => Err(VerifyError::UnknownAuthor),
        }
    }

    pub fn optimistic_verify<T: Serialize + CryptoHash>(
        &self,
        author: AccountAddress,
        message: &T,
        signature_with_status: &SignatureWithStatus,
    ) -> std::result::Result<(), VerifyError> {
        if self.get_public_key(&author).is_none() {
            return Err(VerifyError::UnknownAuthor);
        }
        if (!self.optimistic_sig_verification || self.pessimistic_verify_set.contains(&author))
            && !signature_with_status.is_verified()
        {
            self.verify(author, message, signature_with_status.signature())?;
            signature_with_status.set_verified();
        }
        Ok(())
    }

    pub fn filter_invalid_signatures<T: Send + Sync + Serialize + CryptoHash>(
        &self,
        message: &T,
        signatures: BTreeMap<AccountAddress, SignatureWithStatus>,
    ) -> BTreeMap<AccountAddress, SignatureWithStatus> {
        signatures
            .into_iter()
            .collect_vec()
            .into_par_iter()
            .with_min_len(4) // 每个 rayon task 至少验证 4 个签名。
            .filter_map(|(account_address, signature)| {
                if signature.is_verified()
                    || self
                        .verify(account_address, message, signature.signature())
                        .is_ok()
                {
                    signature.set_verified();
                    Some((account_address, signature))
                } else {
                    self.add_pessimistic_verify_set(account_address);
                    None
                }
            })
            .collect()
    }

    // 从 partial signatures 生成 multi/aggregate signature，并记录 bitvec signer 集合。
    pub fn aggregate_signatures<'a>(
        &self,
        signatures: impl Iterator<Item = (&'a AccountAddress, &'a bls12381::Signature)>,
    ) -> Result<AggregateSignature, VerifyError> {
        let mut sigs = vec![];
        let mut masks = BitVec::with_num_bits(self.len() as u16);
        for (addr, sig) in signatures {
            let index = *self
                .address_to_validator_index
                .get(addr)
                .ok_or(VerifyError::UnknownAuthor)?;
            masks.set(index as u16);
            sigs.push(sig.clone());
        }
        // 先执行不带逐签名验证的乐观聚合；调用方仍需后续验证聚合签名与 voting power。
        let aggregated_sig = bls12381::Signature::aggregate(sigs)
            .map_err(|_| VerifyError::FailedToAggregateSignature)?;

        Ok(AggregateSignature::new(masks, Some(aggregated_sig)))
    }

    pub fn get_ordered_account_addresses(&self) -> Vec<AccountAddress> {
        self.get_ordered_account_addresses_iter().collect_vec()
    }

    /// 验证 multi-signature 是否由足够 voting power 的已知 author 产生。
    ///
    /// 函数会根据签名 bitvec 聚合 public key，先检查 signer 数量和 quorum voting power，
    /// 再验证聚合签名本身。
    pub fn verify_multi_signatures<T: CryptoHash + Serialize>(
        &self,
        message: &T,
        multi_signature: &AggregateSignature,
    ) -> std::result::Result<(), VerifyError> {
        // 验证 bitvec 没有超出 validator 集合范围。
        Self::check_num_of_voters(self.len() as u16, multi_signature.get_signers_bitvec())?;
        let mut pub_keys = vec![];
        let mut authors = vec![];
        for index in multi_signature.get_signers_bitvec().iter_ones() {
            let validator = self
                .validator_infos
                .get(index)
                .ok_or(VerifyError::UnknownAuthor)?;
            authors.push(validator.address);
            pub_keys.push(validator.public_key());
        }
        // 验证 signer 集合达到 quorum voting power。
        self.check_voting_power(authors.iter(), true)?;
        #[cfg(any(test, feature = "fuzzing"))]
        {
            if self.quorum_voting_power == 0 {
                // 只应发生在测试路径。
                // TODO(skedia): 清理依赖空签名验证的测试行为。
                return Ok(());
            }
        }
        // 拒绝空 multi-signature。
        let multi_sig = multi_signature
            .sig()
            .as_ref()
            .ok_or(VerifyError::EmptySignature)?;
        // 验证聚合签名。
        let aggregated_key =
            PublicKey::aggregate(pub_keys).map_err(|_| VerifyError::FailedToAggregatePubKey)?;

        multi_sig
            .verify(message, &aggregated_key)
            .map_err(|_| VerifyError::InvalidMultiSignature)?;
        Ok(())
    }

    pub fn verify_aggregate_signatures<T: CryptoHash + Serialize>(
        &self,
        messages: &[&T],
        aggregated_signature: &AggregateSignature,
    ) -> std::result::Result<(), VerifyError> {
        // 验证 bitvec 没有超出 validator 集合范围。
        Self::check_num_of_voters(self.len() as u16, aggregated_signature.get_signers_bitvec())?;
        let mut pub_keys = vec![];
        let mut authors = vec![];
        for index in aggregated_signature.get_signers_bitvec().iter_ones() {
            let validator = self
                .validator_infos
                .get(index)
                .ok_or(VerifyError::UnknownAuthor)?;
            authors.push(validator.address);
            pub_keys.push(validator.public_key());
        }
        // 验证 signer 集合达到 quorum voting power。
        self.check_voting_power(authors.iter(), true)?;
        // 拒绝空 aggregate signature。
        let aggregated_sig = aggregated_signature
            .sig()
            .as_ref()
            .ok_or(VerifyError::EmptySignature)?;

        aggregated_sig
            .verify_aggregate(messages, &pub_keys)
            .map_err(|_| VerifyError::InvalidAggregatedSignature)?;
        Ok(())
    }

    /// 确认 bitvec 表示的 signer 数不超过 validator 集合大小。
    fn check_num_of_voters(
        num_validators: u16,
        bitvec: &BitVec,
    ) -> std::result::Result<(), VerifyError> {
        if bitvec.num_buckets() != BitVec::required_buckets(num_validators) {
            return Err(VerifyError::InvalidBitVec);
        }
        if let Some(last_bit) = bitvec.last_set_bit() {
            if last_bit >= num_validators {
                return Err(VerifyError::InvalidBitVec);
            }
        }
        Ok(())
    }

    /// 对已知 author 的 voting power 求和；遇到未知 author 立即失败。
    pub fn sum_voting_power<'a>(
        &self,
        authors: impl Iterator<Item = &'a AccountAddress>,
    ) -> std::result::Result<u128, VerifyError> {
        let mut aggregated_voting_power = 0;
        for account_address in authors {
            match self.get_voting_power(account_address) {
                Some(voting_power) => aggregated_voting_power += voting_power as u128,
                None => return Err(VerifyError::UnknownAuthor),
            }
        }
        Ok(aggregated_voting_power)
    }

    /// 确认 author 集合只包含已知 validator，且达到所需 voting power。
    ///
    /// `check_super_majority = true` 使用 quorum voting power；否则使用能阻止
    /// super-majority 的最小 voting power。无效公钥不会进入 verifier。
    pub fn check_voting_power<'a>(
        &self,
        authors: impl Iterator<Item = &'a AccountAddress>,
        check_super_majority: bool,
    ) -> std::result::Result<u128, VerifyError> {
        let aggregated_voting_power = self.sum_voting_power(authors)?;
        self.check_aggregated_voting_power(aggregated_voting_power, check_super_majority)
    }

    pub fn check_aggregated_voting_power(
        &self,
        aggregated_voting_power: u128,
        check_super_majority: bool,
    ) -> std::result::Result<u128, VerifyError> {
        let target = if check_super_majority {
            self.quorum_voting_power
        } else {
            self.total_voting_power - self.quorum_voting_power + 1
        };

        if aggregated_voting_power < target {
            return Err(VerifyError::TooLittleVotingPower {
                voting_power: aggregated_voting_power,
                expected_voting_power: target,
            });
        }
        Ok(aggregated_voting_power)
    }

    pub fn aggregate_signature_authors(
        &self,
        aggregated_signature: &AggregateSignature,
    ) -> Vec<&AccountAddress> {
        let mut authors = vec![];
        for index in aggregated_signature.get_signers_bitvec().iter_ones() {
            if let Some(validator) = self.validator_infos.get(index) {
                authors.push(&validator.address);
            }
        }
        authors
    }

    /// 返回指定 author 的共识公钥。
    pub fn get_public_key(&self, author: &AccountAddress) -> Option<PublicKey> {
        self.address_to_validator_index
            .get(author)
            .map(|index| self.validator_infos[*index].public_key().clone())
    }

    /// 返回指定 author 的 voting power。
    pub fn get_voting_power(&self, author: &AccountAddress) -> Option<u64> {
        self.address_to_validator_index
            .get(author)
            .map(|index| self.validator_infos[*index].voting_power)
    }

    /// 按 validator index 顺序返回账户地址迭代器。
    pub fn get_ordered_account_addresses_iter(&self) -> impl Iterator<Item = AccountAddress> + '_ {
        self.validator_infos.iter().map(|info| info.address)
    }

    /// 返回 verifier 覆盖的 author 数量。
    pub fn len(&self) -> usize {
        self.validator_infos.len()
    }

    /// 是否没有任何 author。
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// 返回 quorum voting power。
    pub fn quorum_voting_power(&self) -> u128 {
        self.quorum_voting_power
    }

    /// 返回总 voting power。
    pub fn total_voting_power(&self) -> u128 {
        self.total_voting_power
    }

    pub fn address_to_validator_index(&self) -> &HashMap<AccountAddress, usize> {
        &self.address_to_validator_index
    }
}

/// 计算 validator consensus info 列表的总 voting power。
fn sum_voting_power(address_to_validator_info: &[ValidatorConsensusInfo]) -> u128 {
    address_to_validator_info.iter().fold(0, |sum, x| {
        sum.checked_add(x.voting_power as u128)
            .expect("sum of all voting power is greater than u64::max")
    })
}

impl fmt::Display for ValidatorVerifier {
    fn fmt(&self, f: &mut fmt::Formatter) -> std::fmt::Result {
        write!(f, "ValidatorSet: [")?;
        for info in &self.validator_infos {
            write!(
                f,
                "{}: {}, ",
                info.address.short_str_lossless(),
                info.voting_power
            )?;
        }
        write!(f, "]")
    }
}

/// 将链上 `ValidatorSet` 转换成 Rust verifier。
///
/// 转换时按 `validator_index` 排序，确保 aggregate signature bitvec 与 validator 顺序一致。
impl From<&ValidatorSet> for ValidatorVerifier {
    fn from(validator_set: &ValidatorSet) -> Self {
        let sorted_validator_infos: BTreeMap<u64, ValidatorConsensusInfo> = validator_set
            .payload()
            .map(|info| {
                (
                    info.config().validator_index,
                    ValidatorConsensusInfo::new(
                        info.account_address,
                        info.consensus_public_key().clone(),
                        info.consensus_voting_power(),
                    ),
                )
            })
            .collect();
        let validator_infos: Vec<_> = sorted_validator_infos.values().cloned().collect();
        for info in validator_set.payload() {
            assert_eq!(
                validator_infos[info.config().validator_index as usize].address,
                info.account_address
            );
        }
        ValidatorVerifier::new(validator_infos)
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl From<&ValidatorVerifier> for ValidatorSet {
    fn from(verifier: &ValidatorVerifier) -> Self {
        ValidatorSet::new(
            verifier
                .get_ordered_account_addresses_iter()
                .enumerate()
                .map(|(index, addr)| {
                    crate::validator_info::ValidatorInfo::new_with_test_network_keys(
                        addr,
                        verifier.get_public_key(&addr).unwrap(),
                        verifier.get_voting_power(&addr).unwrap(),
                        index as u64,
                    )
                })
                .collect(),
        )
    }
}

/// 测试辅助函数：从 validator signer 集合生成对应 verifier。
#[cfg(any(test, feature = "fuzzing"))]
pub fn generate_validator_verifier(validators: &[ValidatorSigner]) -> ValidatorVerifier {
    let validator_consensus_info = validators
        .iter()
        .map(|signer| ValidatorConsensusInfo::new(signer.author(), signer.public_key(), 1))
        .collect();

    ValidatorVerifier::new_with_quorum_voting_power(
        validator_consensus_info,
        validators.len() as u128 / 2,
    )
    .expect("Incorrect quorum size.")
}

/// 测试辅助函数：生成随机 validator signer 及其 verifier。
///
/// 若 `custom_voting_power_quorum` 不为 `None`，使用自定义 quorum。启用
/// `pseudo_random_account_address` 后，日志中地址形如 `0 -> [0000]`、`1 -> [1000]`。
#[cfg(any(test, feature = "fuzzing"))]
pub fn random_validator_verifier(
    count: usize,
    custom_voting_power_quorum: Option<u128>,
    pseudo_random_account_address: bool,
) -> (Vec<ValidatorSigner>, ValidatorVerifier) {
    random_validator_verifier_with_voting_power(
        count,
        custom_voting_power_quorum,
        pseudo_random_account_address,
        &[],
    )
}

/// 测试辅助函数：生成随机 validator signer 及其 verifier，并可指定 voting power。
///
/// 若 `custom_voting_power_quorum` 不为 `None`，使用自定义 quorum。启用
/// `pseudo_random_account_address` 后，日志中地址形如 `0 -> [0000]`、`1 -> [1000]`。
/// `voting_power` 可为空；为空时每个 validator 使用 voting power 1。
#[cfg(any(test, feature = "fuzzing"))]
pub fn random_validator_verifier_with_voting_power(
    count: usize,
    custom_voting_power_quorum: Option<u128>,
    pseudo_random_account_address: bool,
    voting_power: &[u64],
) -> (Vec<ValidatorSigner>, ValidatorVerifier) {
    let mut signers = Vec::new();
    let mut validator_infos = vec![];
    for i in 0..count {
        let random_signer = if pseudo_random_account_address {
            ValidatorSigner::from_int(i as u8)
        } else {
            ValidatorSigner::random([i as u8; 32])
        };
        validator_infos.push(ValidatorConsensusInfo::new(
            random_signer.author(),
            random_signer.public_key(),
            *voting_power.get(i).unwrap_or(&1),
        ));
        signers.push(random_signer);
    }
    (signers, match custom_voting_power_quorum {
        Some(custom_voting_power_quorum) => ValidatorVerifier::new_with_quorum_voting_power(
            validator_infos,
            custom_voting_power_quorum,
        )
        .expect("Unable to create testing validator verifier"),
        None => ValidatorVerifier::new(validator_infos),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{aggregate_signature::PartialSignatures, validator_signer::ValidatorSigner};
    use aptos_crypto::test_utils::{TestAptosCrypto, TEST_SEED};
    use proptest::{collection::vec, prelude::*};
    use std::collections::BTreeMap;

    #[test]
    fn test_check_voting_power() {
        let total = 10;
        let minority = (total - 1) / 3 + 1;
        let majority = total * 2 / 3 + 1;
        let (validator_signers, validator_verifier) = random_validator_verifier(total, None, false);
        let mut author_to_signature_map = BTreeMap::new();

        let dummy_struct = TestAptosCrypto("Hello, World".to_string());
        for (i, validator) in validator_signers.iter().enumerate() {
            if i < minority {
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), false),
                    Err(VerifyError::TooLittleVotingPower {
                        voting_power: i as u128,
                        expected_voting_power: minority as u128,
                    }),
                );
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), true),
                    Err(VerifyError::TooLittleVotingPower {
                        voting_power: i as u128,
                        expected_voting_power: majority as u128,
                    })
                );
            } else if i < majority {
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), false),
                    Ok(i as u128),
                );
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), true),
                    Err(VerifyError::TooLittleVotingPower {
                        voting_power: i as u128,
                        expected_voting_power: majority as u128,
                    })
                );
            } else {
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), false),
                    Ok(i as u128),
                );
                assert_eq!(
                    validator_verifier.check_voting_power(author_to_signature_map.keys(), true),
                    Ok(i as u128),
                );
            }
            author_to_signature_map
                .insert(validator.author(), validator.sign(&dummy_struct).unwrap());
        }
    }

    proptest! {
        #[test]
        fn test_check_num_of_voters(
            num_validator in any::<u16>(),
            bits in vec(any::<bool>(), 0..u16::MAX as usize),
        ) {
            let bitvec = BitVec::from(bits);
            if BitVec::required_buckets(num_validator) == bitvec.num_buckets() && num_validator > bitvec.last_set_bit().unwrap_or(0) {
                assert_eq!(ValidatorVerifier::check_num_of_voters(num_validator, &bitvec), Ok(()));
            } else {
                assert_eq!(ValidatorVerifier::check_num_of_voters(num_validator, &bitvec), Err(VerifyError::InvalidBitVec));
            }
        }
    }

    #[test]
    fn test_validator() {
        let validator_signer = ValidatorSigner::random(TEST_SEED);
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());
        let signature = validator_signer.sign(&dummy_struct).unwrap();
        let validator =
            ValidatorVerifier::new_single(validator_signer.author(), validator_signer.public_key());
        assert_eq!(
            validator.verify(validator_signer.author(), &dummy_struct, &signature),
            Ok(())
        );
        let unknown_validator_signer = ValidatorSigner::random([1; 32]);
        let unknown_signature = unknown_validator_signer.sign(&dummy_struct).unwrap();
        assert_eq!(
            validator.verify(
                unknown_validator_signer.author(),
                &dummy_struct,
                &unknown_signature
            ),
            Err(VerifyError::UnknownAuthor)
        );
        assert_eq!(
            validator.verify(validator_signer.author(), &dummy_struct, &unknown_signature),
            Err(VerifyError::InvalidMultiSignature)
        );
    }

    #[test]
    fn test_invalid_multi_signatures() {
        let validator_signer = ValidatorSigner::random(TEST_SEED);
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());
        let validator =
            ValidatorVerifier::new_single(validator_signer.author(), validator_signer.public_key());

        // Generate a multi-sig from invalid signer and ensure verify_mutli_signatures fails.
        let unknown_validator_signer = ValidatorSigner::random([1; 32]);
        let unknown_signature = unknown_validator_signer.sign(&dummy_struct).unwrap();
        let unknown_validator = ValidatorVerifier::new_single(
            unknown_validator_signer.author(),
            unknown_validator_signer.public_key(),
        );
        let mut partial_sig = PartialSignatures::empty();
        partial_sig.add_signature(unknown_validator_signer.author(), unknown_signature);

        let multi_sig = unknown_validator
            .aggregate_signatures(partial_sig.signatures().iter())
            .unwrap();

        assert_eq!(
            validator.verify_multi_signatures(&dummy_struct, &multi_sig),
            Err(VerifyError::InvalidMultiSignature)
        );
    }

    #[test]
    fn test_verify_empty_signature() {
        let validator_signer = ValidatorSigner::random(TEST_SEED);
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());
        let validator =
            ValidatorVerifier::new_single(validator_signer.author(), validator_signer.public_key());

        assert_eq!(
            validator.verify_multi_signatures(
                &dummy_struct,
                &AggregateSignature::new(BitVec::from(vec![true]), None)
            ),
            Err(VerifyError::EmptySignature)
        );
    }

    #[test]
    fn test_insufficient_voting_power() {
        let validator_signer = ValidatorSigner::random(TEST_SEED);
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());
        let validator =
            ValidatorVerifier::new_single(validator_signer.author(), validator_signer.public_key());

        assert_eq!(
            // This should fail with insufficient quorum voting power.
            validator.verify_multi_signatures(
                &dummy_struct,
                &AggregateSignature::new(BitVec::from(vec![false]), None)
            ),
            Err(VerifyError::TooLittleVotingPower {
                voting_power: 0,
                expected_voting_power: 1
            })
        );
    }

    #[test]
    fn test_equal_vote_quorum_validators() {
        const NUM_SIGNERS: u8 = 7;
        // 生成 NUM_SIGNERS 个随机 signer。
        let validator_signers: Vec<ValidatorSigner> = (0..NUM_SIGNERS)
            .map(|i| ValidatorSigner::random([i; 32]))
            .collect();
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());

        // 构造 author 到 public key 的映射，并给每个 validator 相同 voting power。
        let mut validator_infos = vec![];
        for validator in validator_signers.iter() {
            validator_infos.push(ValidatorConsensusInfo::new(
                validator.author(),
                validator.public_key(),
                1,
            ));
        }

        // 构造 author 到 signature 的映射。
        let mut partial_signature = PartialSignatures::empty();
        for validator in validator_signers.iter() {
            partial_signature
                .add_signature(validator.author(), validator.sign(&dummy_struct).unwrap());
        }

        // 假设 verifier 需要从原始 NUM_SIGNERS 中至少收集 5 个签名。
        let validator_verifier =
            ValidatorVerifier::new_with_quorum_voting_power(validator_infos, 5)
                .expect("Incorrect quorum size.");

        let mut aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();
        assert_eq!(
            aggregated_signature.get_signers_bitvec().num_buckets(),
            BitVec::required_buckets(validator_verifier.validator_infos.len() as u16)
        );
        // Check against signatures == N; this will pass.
        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Ok(())
        );

        // Add an extra unknown signer, signatures > N; this will fail.
        let unknown_validator_signer = ValidatorSigner::random([NUM_SIGNERS + 1; 32]);
        let unknown_signature = unknown_validator_signer.sign(&dummy_struct).unwrap();
        partial_signature
            .add_signature(unknown_validator_signer.author(), unknown_signature.clone());

        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );

        // Add 5 valid signers only (quorum threshold is met); this will pass.
        partial_signature = PartialSignatures::empty();
        for validator in validator_signers.iter().take(5) {
            partial_signature
                .add_signature(validator.author(), validator.sign(&dummy_struct).unwrap());
        }
        aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();
        assert_eq!(
            aggregated_signature.get_signers_bitvec().num_buckets(),
            BitVec::required_buckets(validator_verifier.validator_infos.len() as u16)
        );
        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Ok(())
        );

        // Add an unknown signer, but quorum is satisfied and signatures <= N; this will fail as we
        // don't tolerate invalid signatures.
        partial_signature
            .add_signature(unknown_validator_signer.author(), unknown_signature.clone());

        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );

        // Add 4 valid signers only (quorum threshold is NOT met); this will fail.
        partial_signature = PartialSignatures::empty();
        for validator in validator_signers.iter().take(4) {
            partial_signature
                .add_signature(validator.author(), validator.sign(&dummy_struct).unwrap());
        }
        aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();
        assert_eq!(
            aggregated_signature.get_signers_bitvec().num_buckets(),
            BitVec::required_buckets(validator_verifier.validator_infos.len() as u16)
        );
        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Err(VerifyError::TooLittleVotingPower {
                voting_power: 4,
                expected_voting_power: 5
            })
        );

        // Add an unknown signer, we have 5 signers, but one of them is invalid; this will fail.
        partial_signature.add_signature(unknown_validator_signer.author(), unknown_signature);
        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );
    }

    #[test]
    fn test_unequal_vote_quorum_validators() {
        const NUM_SIGNERS: u8 = 4;
        // 生成 NUM_SIGNERS 个随机 signer。
        let validator_signers: Vec<ValidatorSigner> = (0..NUM_SIGNERS)
            .map(|i| ValidatorSigner::random([i; 32]))
            .collect();
        let dummy_struct = TestAptosCrypto("Hello, World".to_string());

        // 构造 author 到 public key 的映射，权重递增为 (0, 1, 2, 3)，并构造 author 到 signature 的映射。
        let mut validator_infos = vec![];
        let mut partial_signature = PartialSignatures::empty();
        for (i, validator_signer) in validator_signers.iter().enumerate() {
            validator_infos.push(ValidatorConsensusInfo::new(
                validator_signer.author(),
                validator_signer.public_key(),
                i as u64,
            ));
            partial_signature.add_signature(
                validator_signer.author(),
                validator_signer.sign(&dummy_struct).unwrap(),
            );
        }

        // Let's assume our verifier needs to satisfy at least 5 quorum voting power
        let validator_verifier =
            ValidatorVerifier::new_with_quorum_voting_power(validator_infos, 5)
                .expect("Incorrect quorum size.");

        let mut aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();

        // Check against all signatures (6 voting power); this will pass.
        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Ok(())
        );

        // Add an extra unknown signer, signatures > N; this will fail.
        let unknown_validator_signer = ValidatorSigner::random([NUM_SIGNERS + 1; 32]);
        let unknown_signature = unknown_validator_signer.sign(&dummy_struct).unwrap();
        partial_signature
            .add_signature(unknown_validator_signer.author(), unknown_signature.clone());

        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );

        // Add 5 voting power signers only (quorum threshold is met) with (2, 3) ; this will pass.
        let mut partial_signature = PartialSignatures::empty();
        for validator in validator_signers.iter().skip(2) {
            partial_signature
                .add_signature(validator.author(), validator.sign(&dummy_struct).unwrap());
        }

        aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();

        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Ok(())
        );

        // Add an unknown signer, but quorum is satisfied and signatures <= N; this will fail as we
        // don't tolerate invalid signatures.
        partial_signature
            .add_signature(unknown_validator_signer.author(), unknown_signature.clone());
        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );

        // Add first 3 valid signers only (quorum threshold is NOT met); this will fail.
        let mut partial_signature = PartialSignatures::empty();
        for validator in validator_signers.iter().take(3) {
            partial_signature
                .add_signature(validator.author(), validator.sign(&dummy_struct).unwrap());
        }
        aggregated_signature = validator_verifier
            .aggregate_signatures(partial_signature.signatures_iter())
            .unwrap();
        assert_eq!(
            validator_verifier.verify_multi_signatures(&dummy_struct, &aggregated_signature),
            Err(VerifyError::TooLittleVotingPower {
                voting_power: 3,
                expected_voting_power: 5
            })
        );

        // Add an unknown signer, we have 5 signers, but one of them is invalid; this will fail.
        partial_signature.add_signature(unknown_validator_signer.author(), unknown_signature);
        assert_eq!(
            validator_verifier.aggregate_signatures(partial_signature.signatures_iter()),
            Err(VerifyError::UnknownAuthor)
        );
    }
}
