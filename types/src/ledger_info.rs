// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

#[cfg(any(test, feature = "fuzzing"))]
use crate::validator_signer::ValidatorSigner;
use crate::{
    account_address::AccountAddress,
    block_info::{BlockInfo, Round},
    epoch_state::EpochState,
    on_chain_config::ValidatorSet,
    transaction::Version,
    validator_verifier::{ValidatorVerifier, VerifyError},
};
use aptos_crypto::{
    bls12381,
    hash::{CryptoHash, HashValue},
};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use derivative::Derivative;
#[cfg(any(test, feature = "fuzzing"))]
use proptest_derive::Arbitrary;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fmt::{Display, Formatter},
    mem,
    ops::{Deref, DerefMut},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
};

/// 账本信息，同时承担两个职责。
///
/// 首先，当该结构获得 2f+1 validator 签名时，它表示 `version` 处的账本状态。
/// 其中包含该版本的交易 accumulator root，间接承诺了从创世到该版本的全部历史交易。
/// 未来如果需要减少客户端额外获取的证明数量，也可以在这里加入由 accumulator 派生出的其它信息，
/// 例如时间合约认定的当前时间。
///
/// 其次，结构中还携带 `consensus_data_hash`。这是共识内部投票数据结构的哈希，
/// 对应某个正在 Consensus 中被投票的 block。如果同一个 `LedgerInfo` 收集到
/// 2f+1 签名，这些签名不仅证明提交到 `version` 的账本状态，也在共识层形成该投票数据的
/// Quorum Certificate (QC)。
///
/// 因此，validator 对 block `B` 投票时，实际签署的是一个 `LedgerInfo`：
/// `version` 表示 `B` 获得 2f+1 票后会提交到的最新版本，`consensus_data_hash`
/// 则表示 `B` 自身。只有签名验证和投票权检查都通过后，外部组件才能把它当作可信提交证明使用。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize, CryptoHasher, BCSCryptoHash)]
#[cfg_attr(any(test, feature = "fuzzing"), derive(Arbitrary))]
pub struct LedgerInfo {
    commit_info: BlockInfo,

    /// 共识专用数据的哈希；除 consensus 外，其它系统组件只应把它视为 opaque 值。
    consensus_data_hash: HashValue,
}

impl Display for LedgerInfo {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "LedgerInfo: [commit_info: {}] [Consensus data hash: {}]",
            self.commit_info(),
            self.consensus_data_hash()
        )
    }
}

impl LedgerInfo {
    pub fn dummy() -> Self {
        Self {
            commit_info: BlockInfo::empty(),
            consensus_data_hash: HashValue::zero(),
        }
    }

    pub fn is_dummy(&self) -> bool {
        self.commit_info.is_empty() && self.consensus_data_hash == HashValue::zero()
    }

    /// 根据提交信息和共识投票数据哈希构造 `LedgerInfo`；此步骤本身不附带任何签名信任。
    pub fn new(commit_info: BlockInfo, consensus_data_hash: HashValue) -> Self {
        Self {
            commit_info,
            consensus_data_hash,
        }
    }

    /// 使用创世状态 root 和初始 validator set 构造创世 `LedgerInfo`。
    pub fn genesis(genesis_state_root_hash: HashValue, validator_set: ValidatorSet) -> Self {
        Self::new(
            BlockInfo::genesis(genesis_state_root_hash, validator_set),
            HashValue::zero(),
        )
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn mock_genesis(validator_set: Option<ValidatorSet>) -> Self {
        Self::new(BlockInfo::mock_genesis(validator_set), HashValue::zero())
    }

    /// 已提交 block 的 `BlockInfo`；其可信度来自外层签名或 waypoint 验证。
    pub fn commit_info(&self) -> &BlockInfo {
        &self.commit_info
    }

    /// 以下是一组访问 `commit_info` 内字段的薄包装；字段语义以 `BlockInfo` 为准。
    pub fn epoch(&self) -> u64 {
        self.commit_info.epoch()
    }

    pub fn next_block_epoch(&self) -> u64 {
        self.commit_info.next_block_epoch()
    }

    pub fn round(&self) -> Round {
        self.commit_info.round()
    }

    pub fn consensus_block_id(&self) -> HashValue {
        self.commit_info.id()
    }

    pub fn transaction_accumulator_hash(&self) -> HashValue {
        self.commit_info.executed_state_id()
    }

    pub fn version(&self) -> Version {
        self.commit_info.version()
    }

    pub fn timestamp_usecs(&self) -> u64 {
        self.commit_info.timestamp_usecs()
    }

    pub fn next_epoch_state(&self) -> Option<&EpochState> {
        self.commit_info.next_epoch_state()
    }

    pub fn ends_epoch(&self) -> bool {
        self.next_epoch_state().is_some()
    }

    /// 返回该 `LedgerInfo` 中的共识投票数据哈希。
    pub fn consensus_data_hash(&self) -> HashValue {
        self.consensus_data_hash
    }

    pub fn set_consensus_data_hash(&mut self, consensus_data_hash: HashValue) {
        self.consensus_data_hash = consensus_data_hash;
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn set_executed_state_id(&mut self, id: HashValue) {
        self.commit_info.set_executed_state_id(id)
    }
}

/// 支持未来升级的 `LedgerInfoWith...` 包装层，也是当前持久化存储使用的数据形态。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum LedgerInfoWithSignatures {
    V0(LedgerInfoWithV0),
}

impl Display for LedgerInfoWithSignatures {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        match self {
            LedgerInfoWithSignatures::V0(ledger) => write!(f, "{}", ledger),
        }
    }
}

// 兼容入口：当前版本统一创建 `LedgerInfoWithV0`。
impl LedgerInfoWithSignatures {
    pub fn new(ledger_info: LedgerInfo, signatures: AggregateSignature) -> Self {
        LedgerInfoWithSignatures::V0(LedgerInfoWithV0::new(ledger_info, signatures))
    }

    pub fn genesis(genesis_state_root_hash: HashValue, validator_set: ValidatorSet) -> Self {
        LedgerInfoWithSignatures::V0(LedgerInfoWithV0::genesis(
            genesis_state_root_hash,
            validator_set,
        ))
    }
}

/// 测试辅助函数：从一组 validator signer 生成带聚合签名的 `LedgerInfoWithSignatures`。
#[cfg(any(test, feature = "fuzzing"))]
pub fn generate_ledger_info_with_sig(
    validators: &[ValidatorSigner],
    ledger_info: LedgerInfo,
) -> LedgerInfoWithSignatures {
    let partial_sig = PartialSignatures::new(
        validators
            .iter()
            .map(|signer| (signer.author(), signer.sign(&ledger_info).unwrap()))
            .collect(),
    );

    let validator_verifier = generate_validator_verifier(validators);

    LedgerInfoWithSignatures::new(
        ledger_info,
        validator_verifier
            .aggregate_signatures(partial_sig.signatures_iter())
            .unwrap(),
    )
}

// 临时兼容：避免当前大量调用点迁移；新增变体后这里必须改为显式分发。
impl Deref for LedgerInfoWithSignatures {
    type Target = LedgerInfoWithV0;

    fn deref(&self) -> &LedgerInfoWithV0 {
        match &self {
            LedgerInfoWithSignatures::V0(ledger) => ledger,
        }
    }
}

impl DerefMut for LedgerInfoWithSignatures {
    fn deref_mut(&mut self) -> &mut LedgerInfoWithV0 {
        match self {
            LedgerInfoWithSignatures::V0(ledger) => ledger,
        }
    }
}

/// validator 节点返回给客户端的账本信息，包含用于确认状态的 validator 聚合签名。
///
/// 客户端使用这些签名验证状态可信度；后续向 validator 节点发起查询时通常只需要带回
/// `LedgerInfo` 本体，因为节点不需要再次看到客户端已经用过的签名材料。
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct LedgerInfoWithV0 {
    ledger_info: LedgerInfo,
    /// 对该消息签名的 validator 的聚合 BLS 签名；聚合签名中的 bitmask 可反查具体签名者。
    signatures: AggregateSignature,
}

impl Display for LedgerInfoWithV0 {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self.ledger_info)
    }
}

impl LedgerInfoWithV0 {
    pub fn new(ledger_info: LedgerInfo, signatures: AggregateSignature) -> Self {
        LedgerInfoWithV0 {
            ledger_info,
            signatures,
        }
    }

    pub fn dummy() -> Self {
        Self {
            ledger_info: LedgerInfo::dummy(),
            signatures: AggregateSignature::empty(),
        }
    }

    /// 使用创世状态和初始 validator set 构造创世 `LedgerInfoWithSignatures`。
    ///
    /// 注意：创世 `LedgerInfoWithSignatures` 没有签名。Validator 和 FullNode
    /// 通过相同创世交易配置独立生成完全一致的创世值；客户端通常使用由创世 `LedgerInfo`
    /// 生成的 waypoint 建立初始信任锚。
    pub fn genesis(genesis_state_root_hash: HashValue, validator_set: ValidatorSet) -> Self {
        Self::new(
            LedgerInfo::genesis(genesis_state_root_hash, validator_set),
            AggregateSignature::empty(),
        )
    }

    pub fn ledger_info(&self) -> &LedgerInfo {
        &self.ledger_info
    }

    pub fn commit_info(&self) -> &BlockInfo {
        self.ledger_info.commit_info()
    }

    pub fn get_voters(&self, validator_addresses: &[AccountAddress]) -> Vec<AccountAddress> {
        self.signatures.get_signers_addresses(validator_addresses)
    }

    pub fn get_num_voters(&self) -> usize {
        self.signatures.get_num_voters()
    }

    pub fn get_voters_bitvec(&self) -> &BitVec {
        self.signatures.get_signers_bitvec()
    }

    pub fn verify_signatures(
        &self,
        validator: &ValidatorVerifier,
    ) -> ::std::result::Result<(), VerifyError> {
        validator.verify_multi_signatures(self.ledger_info(), &self.signatures)
    }

    pub fn check_voting_power(
        &self,
        validator: &ValidatorVerifier,
    ) -> ::std::result::Result<u128, VerifyError> {
        validator.check_voting_power(
            self.get_voters(&validator.get_ordered_account_addresses_iter().collect_vec())
                .iter(),
            true,
        )
    }

    pub fn signatures(&self) -> &AggregateSignature {
        &self.signatures
    }
}

/// 包含账本信息以及来自一组 validator 的部分签名。
///
/// 该结构只在聚合不同 validator 投票的过程中使用，不作为 `LedgerInfoWithSignatures`
/// 持久化到 DB。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerInfoWithVerifiedSignatures {
    ledger_info: LedgerInfo,
    partial_sigs: PartialSignatures,
}

impl Display for LedgerInfoWithVerifiedSignatures {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self.ledger_info)
    }
}

impl LedgerInfoWithVerifiedSignatures {
    pub fn new(ledger_info: LedgerInfo, signatures: PartialSignatures) -> Self {
        Self {
            ledger_info,
            partial_sigs: signatures,
        }
    }

    pub fn commit_info(&self) -> &BlockInfo {
        self.ledger_info.commit_info()
    }

    pub fn remove_signature(&mut self, validator: AccountAddress) {
        self.partial_sigs.remove_signature(validator);
    }

    pub fn add_signature(&mut self, validator: AccountAddress, signature: bls12381::Signature) {
        self.partial_sigs.add_signature(validator, signature);
    }

    pub fn signatures(&self) -> &BTreeMap<AccountAddress, bls12381::Signature> {
        self.partial_sigs.signatures()
    }

    pub fn aggregate_signatures(
        &self,
        verifier: &ValidatorVerifier,
    ) -> Result<LedgerInfoWithSignatures, VerifyError> {
        let aggregated_sig = verifier.aggregate_signatures(self.partial_sigs.signatures_iter())?;
        Ok(LedgerInfoWithSignatures::new(
            self.ledger_info.clone(),
            aggregated_sig,
        ))
    }

    pub fn ledger_info(&self) -> &LedgerInfo {
        &self.ledger_info
    }

    pub fn partial_sigs(&self) -> &PartialSignatures {
        &self.partial_sigs
    }
}

#[derive(Clone, Debug, Derivative)]
#[derivative(PartialEq, Eq)]
pub struct SignatureWithStatus {
    signature: bls12381::Signature,
    #[derivative(PartialEq = "ignore")]
    // `false` 表示该签名尚未单独验证，`true` 表示已经验证。
    // 所有读写都使用 `SeqCst`，为 optimistic verification 中共享状态位的切换提供单一全局顺序。
    verification_status: Arc<AtomicBool>,
}

impl SignatureWithStatus {
    pub(crate) fn set_verified(&self) {
        self.verification_status.store(true, Ordering::SeqCst);
    }

    pub fn signature(&self) -> &bls12381::Signature {
        &self.signature
    }

    pub fn from(signature: bls12381::Signature) -> Self {
        Self {
            signature,
            verification_status: Arc::new(AtomicBool::new(false)),
        }
    }

    pub fn is_verified(&self) -> bool {
        self.verification_status.load(Ordering::SeqCst)
    }
}

impl Serialize for SignatureWithStatus {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        self.signature.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for SignatureWithStatus {
    fn deserialize<D>(deserializer: D) -> Result<SignatureWithStatus, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let signature = bls12381::Signature::deserialize(deserializer)?;
        Ok(SignatureWithStatus::from(signature))
    }
}

/// 支持 optimistic signature verification 的签名聚合器。
///
/// 该结构保存待验证数据以及不同 validator 对该数据提交的签名。有些签名插入前已经单独验证，
/// 有些仍是未验证状态。为降低开销，流程会优先聚合全部签名并一次性验证聚合签名；如果聚合签名无效，
/// 再回退到逐个验证未验证签名，并移除无效签名。
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SignatureAggregator<T> {
    data: T,
    signatures: BTreeMap<AccountAddress, SignatureWithStatus>,
}

impl<T: Display + Serialize> Display for SignatureAggregator<T> {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(f, "{}", self.data)
    }
}

impl<T: Clone + Send + Sync + Serialize + CryptoHash> SignatureAggregator<T> {
    pub fn new(data: T) -> Self {
        Self {
            data,
            signatures: BTreeMap::default(),
        }
    }

    pub fn add_signature(&mut self, validator: AccountAddress, signature: &SignatureWithStatus) {
        self.signatures.insert(validator, signature.clone());
    }

    pub fn verified_voters(&self) -> impl Iterator<Item = &AccountAddress> {
        self.signatures.iter().filter_map(|(voter, signature)| {
            if signature.is_verified() {
                Some(voter)
            } else {
                None
            }
        })
    }

    pub fn unverified_voters(&self) -> impl Iterator<Item = &AccountAddress> {
        self.signatures.iter().filter_map(|(voter, signature)| {
            if signature.is_verified() {
                None
            } else {
                Some(voter)
            }
        })
    }

    pub fn all_voters(&self) -> impl Iterator<Item = &AccountAddress> {
        self.signatures.keys()
    }

    pub fn check_voting_power(
        &self,
        verifier: &ValidatorVerifier,
        check_super_majority: bool,
    ) -> std::result::Result<u128, VerifyError> {
        let all_voters = self.all_voters();
        verifier.check_voting_power(all_voters, check_super_majority)
    }

    fn try_aggregate(
        &mut self,
        verifier: &ValidatorVerifier,
    ) -> Result<AggregateSignature, VerifyError> {
        self.check_voting_power(verifier, true)?;

        let all_signatures = self
            .signatures
            .iter()
            .map(|(voter, sig)| (voter, sig.signature()));
        verifier.aggregate_signatures(all_signatures)
    }

    fn filter_invalid_signatures(&mut self, verifier: &ValidatorVerifier) {
        let signatures = mem::take(&mut self.signatures);
        self.signatures = verifier.filter_invalid_signatures(&self.data, signatures);
    }

    /// 在投票权足够时尝试聚合所有签名。
    ///
    /// 如果聚合签名有效，则返回聚合签名；如果第一次聚合验证失败，则过滤无效签名后再次尝试。
    /// 只有被单独验证过的签名才会被标记为 verified。
    pub fn aggregate_and_verify(
        &mut self,
        verifier: &ValidatorVerifier,
    ) -> Result<(T, AggregateSignature), VerifyError> {
        let aggregated_sig = self.try_aggregate(verifier)?;

        match verifier.verify_multi_signatures(&self.data, &aggregated_sig) {
            Ok(_) => {
                // 这里不把所有签名都标记为 verified：两个恶意 voter 可能合谋构造有效聚合签名，
                // 但这并不能证明每个未验证的单签名都独立有效。
                Ok((self.data.clone(), aggregated_sig))
            },
            Err(_) => {
                self.filter_invalid_signatures(verifier);

                let aggregated_sig = self.try_aggregate(verifier)?;
                Ok((self.data.clone(), aggregated_sig))
            },
        }
    }

    pub fn data(&self) -> &T {
        &self.data
    }
}

//
// `LedgerInfoWithV0` 的 `Arbitrary` 实现，仅用于 fuzzing。
//

use crate::aggregate_signature::{AggregateSignature, PartialSignatures};
#[cfg(any(test, feature = "fuzzing"))]
use crate::validator_verifier::generate_validator_verifier;
#[cfg(any(test, feature = "fuzzing"))]
use crate::validator_verifier::random_validator_verifier;
use aptos_bitvec::BitVec;
use itertools::Itertools;
#[cfg(any(test, feature = "fuzzing"))]
use proptest::prelude::*;

#[cfg(any(test, feature = "fuzzing"))]
impl Arbitrary for LedgerInfoWithV0 {
    type Parameters = ();
    type Strategy = BoxedStrategy<Self>;

    fn arbitrary_with(_args: Self::Parameters) -> Self::Strategy {
        let dummy_signature = bls12381::Signature::dummy_signature();
        (any::<LedgerInfo>(), (1usize..100))
            .prop_map(move |(ledger_info, num_validators)| {
                let (signers, verifier) = random_validator_verifier(num_validators, None, true);
                let mut partial_sig = PartialSignatures::empty();
                for signer in signers {
                    let signature = dummy_signature.clone();
                    partial_sig.add_signature(signer.author(), signature);
                }
                let aggregated_sig = verifier
                    .aggregate_signatures(partial_sig.signatures_iter())
                    .unwrap();
                Self {
                    ledger_info,
                    signatures: aggregated_sig,
                }
            })
            .boxed()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{validator_signer::ValidatorSigner, validator_verifier::ValidatorConsensusInfo};
    // 验证 `SignatureWithStatus` 的 BCS 序列化与反序列化行为。
    #[test]
    fn test_signature_with_status_bcs() {
        let signature = bls12381::Signature::dummy_signature();
        let signature_with_status_1 = SignatureWithStatus {
            signature: signature.clone(),
            verification_status: Arc::new(AtomicBool::new(true)),
        };
        let signature_with_status_2 = SignatureWithStatus {
            signature: signature.clone(),
            verification_status: Arc::new(AtomicBool::new(false)),
        };
        let serialized_signature_with_status_1 =
            bcs::to_bytes(&signature_with_status_1).expect("Failed to serialize signature");
        let serialized_signature_with_status_2 =
            bcs::to_bytes(&signature_with_status_2).expect("Failed to serialize signature");
        assert!(serialized_signature_with_status_1 == serialized_signature_with_status_2);

        let deserialized_signature_with_status: SignatureWithStatus =
            bcs::from_bytes(&serialized_signature_with_status_1)
                .expect("Failed to deserialize signature");
        assert_eq!(*deserialized_signature_with_status.signature(), signature);
        assert!(!deserialized_signature_with_status.is_verified());
    }

    #[test]
    fn test_signature_with_status_serde() {
        let signature = bls12381::Signature::dummy_signature();
        let signature_with_status_1 = SignatureWithStatus {
            signature: signature.clone(),
            verification_status: Arc::new(AtomicBool::new(true)),
        };
        let signature_with_status_2 = SignatureWithStatus {
            signature: signature.clone(),
            verification_status: Arc::new(AtomicBool::new(false)),
        };
        let serialized_signature_with_status_1 =
            serde_json::to_string(&signature_with_status_1).expect("Failed to serialize signature");
        let serialized_signature_with_status_2 =
            serde_json::to_string(&signature_with_status_2).expect("Failed to serialize signature");
        assert!(serialized_signature_with_status_1 == serialized_signature_with_status_2);

        let deserialized_signature_with_status: SignatureWithStatus =
            serde_json::from_str(&serialized_signature_with_status_1)
                .expect("Failed to deserialize signature");
        assert_eq!(*deserialized_signature_with_status.signature(), signature);
        assert!(!deserialized_signature_with_status.is_verified());
    }

    #[test]
    fn test_signatures_hash() {
        let ledger_info = LedgerInfo::new(BlockInfo::empty(), HashValue::random());

        const NUM_SIGNERS: u8 = 7;
        // 生成 `NUM_SIGNERS` 个随机 signer。
        let validator_signers: Vec<ValidatorSigner> = (0..NUM_SIGNERS)
            .map(|i| ValidatorSigner::random([i; 32]))
            .collect();
        let mut partial_sig = PartialSignatures::empty();
        let mut validator_infos = vec![];

        for validator in validator_signers.iter() {
            validator_infos.push(ValidatorConsensusInfo::new(
                validator.author(),
                validator.public_key(),
                1,
            ));
            partial_sig.add_signature(validator.author(), validator.sign(&ledger_info).unwrap());
        }

        // 构造一个至少需要 5 个投票权才能达到 quorum 的 verifier。
        let validator_verifier =
            ValidatorVerifier::new_with_quorum_voting_power(validator_infos, 5)
                .expect("Incorrect quorum size.");

        let mut aggregated_signature = validator_verifier
            .aggregate_signatures(partial_sig.signatures_iter())
            .unwrap();

        let ledger_info_with_signatures =
            LedgerInfoWithV0::new(ledger_info.clone(), aggregated_signature);

        // 以反向顺序加入签名，确认聚合后序列化结果保持一致。
        partial_sig = PartialSignatures::empty();
        for validator in validator_signers.iter().rev() {
            partial_sig.add_signature(validator.author(), validator.sign(&ledger_info).unwrap());
        }

        aggregated_signature = validator_verifier
            .aggregate_signatures(partial_sig.signatures_iter())
            .unwrap();

        let ledger_info_with_signatures_reversed =
            LedgerInfoWithV0::new(ledger_info, aggregated_signature);

        let ledger_info_with_signatures_bytes =
            bcs::to_bytes(&ledger_info_with_signatures).expect("block serialization failed");
        let ledger_info_with_signatures_reversed_bytes =
            bcs::to_bytes(&ledger_info_with_signatures_reversed)
                .expect("block serialization failed");

        assert_eq!(
            ledger_info_with_signatures_bytes,
            ledger_info_with_signatures_reversed_bytes
        );
    }

    #[test]
    fn test_signature_aggregator() {
        let ledger_info = LedgerInfo::new(BlockInfo::empty(), HashValue::random());
        const NUM_SIGNERS: u8 = 7;
        // 生成 `NUM_SIGNERS` 个随机 signer。
        let validator_signers: Vec<ValidatorSigner> = (0..NUM_SIGNERS)
            .map(|i| ValidatorSigner::random([i; 32]))
            .collect();
        let mut validator_infos = vec![];

        for validator in validator_signers.iter() {
            validator_infos.push(ValidatorConsensusInfo::new(
                validator.author(),
                validator.public_key(),
                1,
            ));
        }

        let validator_verifier =
            ValidatorVerifier::new_with_quorum_voting_power(validator_infos, 5)
                .expect("Incorrect quorum size.");

        let mut signature_aggregator = SignatureAggregator::new(ledger_info.clone());

        let mut partial_sig = PartialSignatures::empty();

        let sig = SignatureWithStatus::from(validator_signers[0].sign(&ledger_info).unwrap());
        sig.set_verified();
        signature_aggregator.add_signature(validator_signers[0].author(), &sig);

        partial_sig.add_signature(
            validator_signers[0].author(),
            validator_signers[0].sign(&ledger_info).unwrap(),
        );

        signature_aggregator.add_signature(
            validator_signers[1].author(),
            &SignatureWithStatus::from(validator_signers[1].sign(&ledger_info).unwrap()),
        );
        partial_sig.add_signature(
            validator_signers[1].author(),
            validator_signers[1].sign(&ledger_info).unwrap(),
        );

        let sig2 = SignatureWithStatus::from(validator_signers[2].sign(&ledger_info).unwrap());
        sig2.set_verified();
        signature_aggregator.add_signature(validator_signers[2].author(), &sig2);
        partial_sig.add_signature(
            validator_signers[2].author(),
            validator_signers[2].sign(&ledger_info).unwrap(),
        );

        signature_aggregator.add_signature(
            validator_signers[3].author(),
            &SignatureWithStatus::from(validator_signers[3].sign(&ledger_info).unwrap()),
        );
        partial_sig.add_signature(
            validator_signers[3].author(),
            validator_signers[3].sign(&ledger_info).unwrap(),
        );

        assert_eq!(signature_aggregator.all_voters().count(), 4);
        assert_eq!(signature_aggregator.unverified_voters().count(), 2);
        assert_eq!(signature_aggregator.verified_voters().count(), 2);
        assert_eq!(
            signature_aggregator.check_voting_power(&validator_verifier, true),
            Err(VerifyError::TooLittleVotingPower {
                voting_power: 4,
                expected_voting_power: 5
            })
        );

        signature_aggregator.add_signature(
            validator_signers[4].author(),
            &SignatureWithStatus::from(bls12381::Signature::dummy_signature()),
        );

        assert_eq!(signature_aggregator.all_voters().count(), 5);
        assert_eq!(signature_aggregator.unverified_voters().count(), 3);
        assert_eq!(signature_aggregator.verified_voters().count(), 2);
        assert_eq!(
            signature_aggregator
                .check_voting_power(&validator_verifier, true)
                .unwrap(),
            5
        );
        assert_eq!(
            signature_aggregator.aggregate_and_verify(&validator_verifier),
            Err(VerifyError::TooLittleVotingPower {
                voting_power: 4,
                expected_voting_power: 5
            })
        );
        assert_eq!(signature_aggregator.unverified_voters().count(), 0);
        assert_eq!(signature_aggregator.verified_voters().count(), 4);
        assert_eq!(signature_aggregator.all_voters().count(), 4);
        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 1);

        signature_aggregator.add_signature(
            validator_signers[5].author(),
            &SignatureWithStatus::from(validator_signers[5].sign(&ledger_info).unwrap()),
        );
        partial_sig.add_signature(
            validator_signers[5].author(),
            validator_signers[5].sign(&ledger_info).unwrap(),
        );

        assert_eq!(signature_aggregator.all_voters().count(), 5);
        assert_eq!(signature_aggregator.unverified_voters().count(), 1);
        assert_eq!(signature_aggregator.verified_voters().count(), 4);
        assert_eq!(
            signature_aggregator
                .check_voting_power(&validator_verifier, true)
                .unwrap(),
            5
        );
        let aggregate_sig = validator_verifier
            .aggregate_signatures(partial_sig.signatures_iter())
            .unwrap();
        assert_eq!(
            signature_aggregator
                .aggregate_and_verify(&validator_verifier)
                .unwrap(),
            (ledger_info.clone(), aggregate_sig.clone())
        );
        assert_eq!(signature_aggregator.unverified_voters().count(), 1);
        assert_eq!(signature_aggregator.verified_voters().count(), 4);
        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 1);

        signature_aggregator.add_signature(
            validator_signers[6].author(),
            &SignatureWithStatus::from(bls12381::Signature::dummy_signature()),
        );

        assert_eq!(signature_aggregator.all_voters().count(), 6);
        assert_eq!(
            signature_aggregator
                .check_voting_power(&validator_verifier, true)
                .unwrap(),
            6
        );
        assert_eq!(
            signature_aggregator
                .aggregate_and_verify(&validator_verifier)
                .unwrap(),
            (ledger_info.clone(), aggregate_sig)
        );
        assert_eq!(signature_aggregator.unverified_voters().count(), 0);
        assert_eq!(signature_aggregator.verified_voters().count(), 5);
        assert_eq!(signature_aggregator.all_voters().count(), 5);
        assert_eq!(validator_verifier.pessimistic_verify_set().len(), 2);
    }
}
