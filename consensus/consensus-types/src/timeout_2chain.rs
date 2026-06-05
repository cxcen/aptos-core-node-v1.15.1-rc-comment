// Copyright (c) Aptos Foundation
// Licensed pursuant to the Innovation-Enabling Source Code License, available at https://github.com/aptos-labs/aptos-core/blob/main/LICENSE

use crate::{common::Author, quorum_cert::QuorumCert};
use anyhow::ensure;
use aptos_crypto::{bls12381, CryptoMaterialError};
use aptos_crypto_derive::{BCSCryptoHash, CryptoHasher};
use aptos_types::{
    account_address::AccountAddress,
    aggregate_signature::{AggregateSignature, PartialSignatures},
    block_info::Round,
    validator_signer::ValidatorSigner,
    validator_verifier::{ValidatorVerifier, VerifyError},
};
use itertools::Itertools;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, HashMap},
    fmt::{Display, Formatter},
};

/// 构造 AptosBFT v4 等价 timeout 签名所需的数据。
/// 签名覆盖 epoch、timeout round 和投票者看到的最高 QC round。
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct TwoChainTimeout {
    /// 当前 round 所属 epoch，对应活跃 validator set。
    epoch: u64,
    /// 共识 round，在单个 epoch 内单调递增。
    round: Round,
    /// 签名者在 timeout 时看到的最高 QC。
    quorum_cert: QuorumCert,
}

impl TwoChainTimeout {
    pub fn new(epoch: u64, round: Round, quorum_cert: QuorumCert) -> Self {
        Self {
            epoch,
            round,
            quorum_cert,
        }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn round(&self) -> Round {
        self.round
    }

    pub fn hqc_round(&self) -> Round {
        self.quorum_cert.certified_block().round()
    }

    pub fn quorum_cert(&self) -> &QuorumCert {
        &self.quorum_cert
    }

    pub fn sign(
        &self,
        signer: &ValidatorSigner,
    ) -> Result<bls12381::Signature, CryptoMaterialError> {
        signer.sign(&self.signing_format())
    }

    pub fn signing_format(&self) -> TimeoutSigningRepr {
        TimeoutSigningRepr {
            epoch: self.epoch(),
            round: self.round(),
            hqc_round: self.hqc_round(),
        }
    }

    pub fn verify(&self, validators: &ValidatorVerifier) -> anyhow::Result<()> {
        ensure!(
            self.hqc_round() < self.round(),
            "Timeout round should be larger than the QC round"
        );
        self.quorum_cert.verify(validators)?;
        Ok(())
    }
}

impl Display for TwoChainTimeout {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "Timeout: [epoch: {}, round: {}, hqc_round: {}]",
            self.epoch,
            self.round,
            self.hqc_round(),
        )
    }
}

/// 验证者实际签名的 timeout 表示。
/// 证书只需为每个签名者记录其 `hqc_round`，而不必在签名集合里重复存储完整 QC。
#[derive(Serialize, Deserialize, Debug, CryptoHasher, BCSCryptoHash)]
pub struct TimeoutSigningRepr {
    pub epoch: u64,
    pub round: Round,
    pub hqc_round: Round,
}

/// `TwoChainTimeoutCertificate` 证明 epoch i 中至少 2f+1 投票权的验证者在 round r 超时，
/// 因而协议可以推进到 r+1。
/// AptosBFT v4 要求签名覆盖 `TimeoutSigningRepr`，证书本体携带这些签名者中最高的 QC。
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct TwoChainTimeoutCertificate {
    timeout: TwoChainTimeout,
    signatures_with_rounds: AggregateSignatureWithRounds,
}

impl Display for TwoChainTimeoutCertificate {
    fn fmt(&self, f: &mut Formatter) -> std::fmt::Result {
        write!(
            f,
            "TimeoutCertificate[epoch: {}, round: {}, hqc_round: {}]",
            self.timeout.epoch(),
            self.timeout.round(),
            self.timeout.hqc_round(),
        )
    }
}

impl TwoChainTimeoutCertificate {
    /// 创建空的 timeout certificate，随后通过聚合部分签名填充签名集合。
    pub fn new(timeout: TwoChainTimeout) -> Self {
        Self {
            timeout,
            signatures_with_rounds: AggregateSignatureWithRounds::empty(),
        }
    }

    /// 校验每个验证者在 `TimeoutSigningRepr` 上的签名。
    /// `hqc_round` 从签名集合旁路保存的 round map 中恢复。
    /// 校验内容包括：
    /// 1. 证书携带的最高 QC 有效。
    /// 2. 所有签名都覆盖一致的 `(timeout.epoch, timeout.round, hqc_round)` 结构。
    /// 3. `timeout.hqc_round == max(signed hqc_round)`。
    pub fn verify(&self, validators: &ValidatorVerifier) -> anyhow::Result<()> {
        let hqc_round = self.timeout.hqc_round();
        // 校验证书携带的最高 timeout/QC 本身有效。
        let (timeout_result, sig_result) = rayon::join(
            || self.timeout.verify(validators),
            || {
                let timeout_messages: Vec<_> = self
                    .signatures_with_rounds
                    .get_voters_and_rounds(
                        &validators
                            .get_ordered_account_addresses_iter()
                            .collect_vec(),
                    )
                    .into_iter()
                    .map(|(_, round)| TimeoutSigningRepr {
                        epoch: self.timeout.epoch(),
                        round: self.timeout.round(),
                        hqc_round: round,
                    })
                    .collect();
                let timeout_messages_ref: Vec<_> = timeout_messages.iter().collect();
                validators.verify_aggregate_signatures(
                    &timeout_messages_ref,
                    self.signatures_with_rounds.sig(),
                )
            },
        );
        timeout_result?;
        sig_result?;
        let signed_hqc = self
            .signatures_with_rounds
            .rounds()
            .iter()
            .max()
            .ok_or_else(|| anyhow::anyhow!("Empty rounds"))?;
        ensure!(
            hqc_round == *signed_hqc,
            "Inconsistent hqc round, qc has round {}, highest signed round {}",
            hqc_round,
            *signed_hqc
        );
        Ok(())
    }

    /// timeout 所属 epoch。
    pub fn epoch(&self) -> u64 {
        self.timeout.epoch()
    }

    /// timeout 所属 round。
    pub fn round(&self) -> Round {
        self.timeout.round()
    }

    /// 2f+1 参与者中最高的 HQC round。
    pub fn highest_hqc_round(&self) -> Round {
        self.timeout.hqc_round()
    }

    pub fn signatures_with_rounds(&self) -> &AggregateSignatureWithRounds {
        &self.signatures_with_rounds
    }
}

/// 携带验证者部分签名的 2-chain timeout 聚合状态。
/// 该结构只在本地聚合签名时使用，不通过网络发送。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct TwoChainTimeoutWithPartialSignatures {
    timeout: TwoChainTimeout,
    signatures: PartialSignaturesWithRound,
}

impl TwoChainTimeoutWithPartialSignatures {
    pub fn new(timeout: TwoChainTimeout) -> Self {
        Self {
            timeout,
            signatures: PartialSignaturesWithRound::empty(),
        }
    }

    /// timeout 所属 epoch。
    pub fn epoch(&self) -> u64 {
        self.timeout.epoch()
    }

    /// timeout 所属 round。
    pub fn round(&self) -> Round {
        self.timeout.round()
    }

    /// 当前已收集签名中最高的 HQC round。
    pub fn highest_hqc_round(&self) -> Round {
        self.timeout.hqc_round()
    }

    /// 返回已为该 timeout round 提供签名的作者集合。
    pub fn signers(&self) -> impl Iterator<Item = &Author> {
        self.signatures.signatures().keys()
    }

    /// 加入某个作者的新 timeout 签名；上层应已完成该 timeout 的基础校验。
    pub fn add(
        &mut self,
        author: Author,
        timeout: TwoChainTimeout,
        signature: bls12381::Signature,
    ) {
        debug_assert_eq!(
            self.timeout.epoch(),
            timeout.epoch(),
            "Timeout should have the same epoch as TimeoutCert"
        );
        debug_assert_eq!(
            self.timeout.round(),
            timeout.round(),
            "Timeout should have the same round as TimeoutCert"
        );
        let hqc_round = timeout.hqc_round();
        if timeout.hqc_round() > self.timeout.hqc_round() {
            self.timeout = timeout;
        }
        self.signatures.add_signature(author, hqc_round, signature);
    }

    /// 在部分签名达到 quorum 投票权后，将其聚合为 `TwoChainTimeoutCertificate`。
    pub fn aggregate_signatures(
        &self,
        verifier: &ValidatorVerifier,
    ) -> Result<TwoChainTimeoutCertificate, VerifyError> {
        let (partial_sig, ordered_rounds) = self
            .signatures
            .get_partial_sig_with_rounds(verifier.address_to_validator_index());
        let aggregated_sig = verifier.aggregate_signatures(partial_sig.signatures_iter())?;
        Ok(TwoChainTimeoutCertificate {
            timeout: self.timeout.clone(),
            signatures_with_rounds: AggregateSignatureWithRounds::new(
                aggregated_sig,
                ordered_rounds,
            ),
        })
    }
}

/// timeout 聚合过程中收集的部分签名及其对应 HQC round。
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct PartialSignaturesWithRound {
    signatures: BTreeMap<AccountAddress, (Round, bls12381::Signature)>,
}

impl PartialSignaturesWithRound {
    pub fn new(signatures: BTreeMap<AccountAddress, (Round, bls12381::Signature)>) -> Self {
        Self { signatures }
    }

    pub fn empty() -> Self {
        Self::new(BTreeMap::new())
    }

    pub fn signatures(&self) -> &BTreeMap<AccountAddress, (Round, bls12381::Signature)> {
        &self.signatures
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn replace_signature(
        &mut self,
        validator: AccountAddress,
        round: Round,
        signature: bls12381::Signature,
    ) {
        self.signatures.insert(validator, (round, signature));
    }

    #[cfg(any(test, feature = "fuzzing"))]
    pub fn remove_signature(&mut self, validator: &AccountAddress) {
        self.signatures.remove(validator);
    }

    pub fn add_signature(
        &mut self,
        validator: AccountAddress,
        round: Round,
        signature: bls12381::Signature,
    ) {
        self.signatures
            .entry(validator)
            .or_insert((round, signature));
    }

    /// 返回部分签名，以及按 validator verifier 索引顺序排列的 HQC round 列表。
    pub fn get_partial_sig_with_rounds(
        &self,
        address_to_validator_index: &HashMap<AccountAddress, usize>,
    ) -> (PartialSignatures, Vec<Round>) {
        let mut partial_sig = PartialSignatures::empty();
        let mut index_to_rounds = BTreeMap::new();
        self.signatures.iter().for_each(|(address, (round, sig))| {
            if let Some(index) = address_to_validator_index.get(address) {
                partial_sig.add_signature(*address, sig.clone());
                index_to_rounds.insert(index, *round);
            }
        });
        (partial_sig, index_to_rounds.into_values().collect_vec())
    }
}

/// 保存 timeout 消息的聚合签名及对应 HQC round。
/// `rounds` 的顺序必须与聚合签名 bitmask 中置位的 validator 顺序一致：
/// 第一个 round 对应 bitmask 中第一个置位的 validator，依此类推。
/// 该顺序是后续还原每个签名消息并验证聚合签名的关键不变量。
#[derive(Debug, Clone, Serialize, Deserialize, Eq, PartialEq)]
pub struct AggregateSignatureWithRounds {
    sig: AggregateSignature,
    rounds: Vec<Round>,
}

impl AggregateSignatureWithRounds {
    pub fn new(sig: AggregateSignature, rounds: Vec<Round>) -> Self {
        assert_eq!(sig.get_num_voters(), rounds.len());
        Self { sig, rounds }
    }

    pub fn empty() -> Self {
        Self {
            sig: AggregateSignature::empty(),
            rounds: vec![],
        }
    }

    pub fn get_voters(
        &self,
        ordered_validator_addresses: &[AccountAddress],
    ) -> Vec<AccountAddress> {
        self.sig.get_signers_addresses(ordered_validator_addresses)
    }

    pub fn get_voters_and_rounds(
        &self,
        ordered_validator_addresses: &[AccountAddress],
    ) -> Vec<(AccountAddress, Round)> {
        self.sig
            .get_signers_addresses(ordered_validator_addresses)
            .into_iter()
            .zip(self.rounds.clone())
            .collect()
    }

    pub fn sig(&self) -> &AggregateSignature {
        &self.sig
    }

    pub fn rounds(&self) -> &Vec<Round> {
        &self.rounds
    }
}

#[cfg(test)]
mod tests {
    use crate::{
        quorum_cert::QuorumCert,
        timeout_2chain::{TwoChainTimeout, TwoChainTimeoutWithPartialSignatures},
    };
    use aptos_crypto::bls12381;

    #[test]
    fn test_2chain_timeout_certificate() {
        use crate::vote_data::VoteData;
        use aptos_crypto::hash::CryptoHash;
        use aptos_types::{
            aggregate_signature::PartialSignatures,
            block_info::BlockInfo,
            ledger_info::{LedgerInfo, LedgerInfoWithVerifiedSignatures},
            validator_verifier::random_validator_verifier,
        };

        let num_nodes = 4;
        let (signers, validators) = random_validator_verifier(num_nodes, None, false);
        let quorum_size = validators.quorum_voting_power() as usize;
        let generate_quorum = |round, num_of_signature| {
            let vote_data = VoteData::new(BlockInfo::random(round), BlockInfo::random(0));
            let mut ledger_info = LedgerInfoWithVerifiedSignatures::new(
                LedgerInfo::new(BlockInfo::empty(), vote_data.hash()),
                PartialSignatures::empty(),
            );
            for signer in &signers[0..num_of_signature] {
                let signature = signer.sign(ledger_info.ledger_info()).unwrap();
                ledger_info.add_signature(signer.author(), signature);
            }
            QuorumCert::new(
                vote_data,
                ledger_info.aggregate_signatures(&validators).unwrap(),
            )
        };
        let generate_timeout = |round, qc_round| {
            TwoChainTimeout::new(1, round, generate_quorum(qc_round, quorum_size))
        };

        let timeouts: Vec<_> = (1..=3)
            .map(|qc_round| generate_timeout(4, qc_round))
            .collect();
        // 构造 (round, hqc round) = (4, 1), (4, 2), (4, 3) 的 timeout cert。
        let mut tc_with_partial_sig =
            TwoChainTimeoutWithPartialSignatures::new(timeouts[0].clone());
        for (timeout, signer) in timeouts.iter().zip(&signers) {
            tc_with_partial_sig.add(
                signer.author(),
                timeout.clone(),
                timeout.sign(signer).unwrap(),
            );
        }

        let tc_with_sig = tc_with_partial_sig
            .aggregate_signatures(&validators)
            .unwrap();
        tc_with_sig.verify(&validators).unwrap();

        // timeout round 小于 hqc round。
        let mut invalid_tc_with_partial_sig = tc_with_partial_sig.clone();
        invalid_tc_with_partial_sig.timeout.round = 1;

        let invalid_tc_with_sig = invalid_tc_with_partial_sig
            .aggregate_signatures(&validators)
            .unwrap();
        invalid_tc_with_sig.verify(&validators).unwrap_err();

        // 无效签名。
        let mut invalid_timeout_cert = invalid_tc_with_partial_sig.clone();
        invalid_timeout_cert.signatures.replace_signature(
            signers[0].author(),
            0,
            bls12381::Signature::dummy_signature(),
        );

        let invalid_tc_with_sig = invalid_timeout_cert
            .aggregate_signatures(&validators)
            .unwrap();
        invalid_tc_with_sig.verify(&validators).unwrap_err();

        // 签名数量不足。
        let mut invalid_timeout_cert = invalid_tc_with_partial_sig.clone();
        invalid_timeout_cert
            .signatures
            .remove_signature(&signers[0].author());
        let invalid_tc_with_sig = invalid_timeout_cert
            .aggregate_signatures(&validators)
            .unwrap();

        invalid_tc_with_sig.verify(&validators).unwrap_err();

        // 证书 hqc round 与签名中的 hqc round 不匹配。
        let mut invalid_timeout_cert = invalid_tc_with_partial_sig.clone();
        invalid_timeout_cert.timeout.quorum_cert = generate_quorum(2, quorum_size);

        let invalid_tc_with_sig = invalid_timeout_cert
            .aggregate_signatures(&validators)
            .unwrap();
        invalid_tc_with_sig.verify(&validators).unwrap_err();

        // 无效 QC。
        let mut invalid_timeout_cert = invalid_tc_with_partial_sig;
        invalid_timeout_cert.timeout.quorum_cert = generate_quorum(3, quorum_size - 1);
        let invalid_tc_with_sig = invalid_timeout_cert
            .aggregate_signatures(&validators)
            .unwrap();

        invalid_tc_with_sig.verify(&validators).unwrap_err();
    }
}
